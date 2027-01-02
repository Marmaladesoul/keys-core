//! The account's friendships over the fake network: each account's devices
//! open, read, serve and end the document it shares with a Person.

mod common;

use std::cell::Cell;
use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use common::{
    Account, Device, FakeNet, Pair, Peer, SETTLE, config, cut_short_by_the_background,
    devices_seen, enrol, fleet_key, lock, pair, ticket_for, tunables, until,
};
use keys_account::fleet::{
    DeviceId, FleetRecord, FriendshipLink, PERSON_ID_BYTES, PERSON_SALT_BYTES, PersonId, PersonPin,
    PersonSalt, PersonState, Tombstone, Verified, person_id_of,
};
use keys_account::friendship::{FriendRecord, Friendship, FriendshipPlace, seal_friend_record};
use keys_pairing::{AccountKeys, FleetKey, FriendshipKey};
use keys_sync::friends::UNKNOWN_WRITERS_PER_READ;
use keys_sync::state_file::{
    self, FriendshipRecord, FriendshipState, Loaded, PersistedState, load, store,
};
use keys_sync::{
    AccountConfig, AuthorId, DocId, FriendshipPhase, FriendshipProblem, FriendshipRefused,
    FriendshipStatus, KeysReplacedBy, LostOrStolen, NodeId, RemoveDevice, RemoveDeviceError,
    Tended, Tunables, VerbError,
};
use tokio::sync::Notify;
use zeroize::Zeroizing;

/// The salts of the ids the other account has in the pair's account, and the
/// pair's in the other's.
const BOB: PersonSalt = [0xb0; PERSON_SALT_BYTES];
const ALICE: PersonSalt = [0xa1; PERSON_SALT_BYTES];
/// Bob, verified anew after he was removed.
const BOB_AGAIN: PersonSalt = [0xb1; PERSON_SALT_BYTES];
const ALICE_AGAIN: PersonSalt = [0xa2; PERSON_SALT_BYTES];
/// The invite each verification came of.
const INVITED_AS: PersonId = [0x11; PERSON_ID_BYTES];

/// `other`'s id under `salt`.
fn known_as(salt: PersonSalt, other: &Account) -> PersonId {
    person_id_of(&salt, &other.keys().public_keys())
}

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

/// `peer`, a device of `account`, pins `other` under the id `salt` gives,
/// which it returns.
async fn pin(
    peer: &Peer,
    account: &Account,
    device: &Device,
    salt: PersonSalt,
    other: &Account,
) -> PersonId {
    pin_dated(peer, account, device, salt, other, 1).await
}

async fn pin_dated(
    peer: &Peer,
    account: &Account,
    device: &Device,
    salt: PersonSalt,
    other: &Account,
    verified_at: u64,
) -> PersonId {
    let verified = Verified {
        keys: other.keys().public_keys(),
        salt,
        invited_as: INVITED_AS,
        at: verified_at,
    };
    let pin = PersonPin::sign(&account.keys(), &device.sync_keys(), verified).expect("pin");
    asked(|| {
        peer.service
            .write_fleet(FleetRecord::PersonPin(pin.clone()))
    })
    .await
    .expect("pinned");
    pin.person_id()
}

/// `peer`, a device of `account`, links `person` to a document made
/// elsewhere, which it gives.
async fn link_elsewhere(
    net: &FakeNet,
    peer: &Peer,
    account: &Account,
    device: &Device,
    person: PersonId,
) -> DocId {
    let doc = net.new_doc();
    let place =
        FriendshipPlace::first(doc.0, Zeroizing::new(ticket_for(doc).into_bytes())).expect("rng");
    let link =
        FriendshipLink::sign(&account.keys(), &device.sync_keys(), &person, place).expect("link");
    peer.service
        .write_fleet(FleetRecord::FriendshipLink(link))
        .await
        .expect("linked");
    doc
}

/// Alice's device links somebody it has just verified to `doc` with
/// `ticket`: her other doesn't take that up, nor remember it.
async fn is_never_taken_up(alice: &Pair, doc: DocId, ticket: String) {
    let bob = pin(&alice.b, &alice.account, &alice.db, BOB, &Account::new()).await;
    let place = FriendshipPlace::first(doc.0, Zeroizing::new(ticket.into_bytes())).expect("rng");
    let link = FriendshipLink::sign(&alice.account.keys(), &alice.db.sync_keys(), &bob, place)
        .expect("link");
    alice
        .b
        .service
        .write_fleet(FleetRecord::FriendshipLink(link))
        .await
        .expect("linked");
    until("the link not to be followed", || {
        friendship(&alice.a, bob).is_some_and(|f| f.phase == FriendshipPhase::Elsewhere)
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
    is_never_taken_up(&alice, doc, ticket_for(doc)).await;
}

/// Waits until each of `peers` has read the fleet document with everything
/// written so far, which `marker`, a Person pinned by the first, follows.
async fn all_read_on(peers: &[&Peer], account: &Account, device: &Device, marker: PersonSalt) {
    let marker = pin(peers[0], account, device, marker, &Account::new()).await;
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
async fn joins(bob: &Solo, alice: PersonId, place: FriendshipPlace) -> Result<(), VerbError> {
    let service = &bob.peer.service;
    asked(|| service.join_friendship(alice, bob.account.keys(), place.clone())).await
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
    /// Bob in Alice's account, and Alice in his.
    bob_id: PersonId,
    alice_id: PersonId,
}

/// Alice's first device and Bob's have verified each other: she made the
/// friendship, he joined it, and both have said who they are.
async fn befriended(net: &FakeNet, tuned: Tunables) -> Friends {
    let alice = pair(net, tuned.clone()).await;
    let bob = solo(net, tuned).await;
    let bob_id = pin(&alice.a, &alice.account, &alice.da, BOB, &bob.account).await;
    let alice_id = pin(&bob.peer, &bob.account, &bob.device, ALICE, &alice.account).await;
    let place = asked(|| {
        alice
            .a
            .service
            .start_friendship(bob_id, alice.account.keys())
    })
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
            .join_friendship(alice_id, bob.account.keys(), place.clone())
    })
    .await
    .expect("joined");
    tend(&alice.a, &alice.account, "Alice").await;
    tend(&bob.peer, &bob.account, "Bob").await;
    reads(&alice.a, bob_id, 1, "Bob").await;
    reads(&bob.peer, alice_id, 2, "Alice").await;
    Friends {
        alice,
        bob,
        place,
        bob_id,
        alice_id,
    }
}

/// An open of a friendship's document begun before the app went to the
/// background, and ending because that node was shut down, says nothing of
/// the node now: the node stays down until the foreground.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_friendship_open_cut_short_by_the_background_binds_nothing() {
    let net = FakeNet::default();
    let f = befriended(&net, tunables()).await;
    let bob = &f.bob.peer;
    let friendship = Some((&net, DocId(f.place.doc_id)));
    let hang = &bob.faults().hang_open;
    cut_short_by_the_background(bob, hang, friendship, "a friendship's open").await;
}

/// Where the connection with `person` stands, as `peer` reads it.
fn state_in(peer: &Peer, person: PersonId) -> Option<PersonState> {
    let read = peer.service.account_status().read?;
    let mut people = read.view.people.people.iter();
    people
        .find(|p| p.person_id == person)
        .map(|p| p.state.clone())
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
    reads(&f.alice.b, f.bob_id, 1, "Bob").await;
    let status = friendship(&f.alice.b, f.bob_id).expect("status");
    assert_eq!(status.phase, FriendshipPhase::Open);
    assert!(!status.owed);
    assert_eq!(status.problems, Vec::new());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn asked_again_it_gives_the_same_place_and_joins_no_other() {
    let net = FakeNet::default();
    let f = befriended(&net, tunables()).await;
    let alice = &f.alice;
    reads(&alice.a, f.bob_id, 1, "Bob").await;
    assert_eq!(
        alice
            .a
            .service
            .start_friendship(f.bob_id, alice.account.keys())
            .await
            .expect("the place"),
        f.place
    );
    // Only the device that made it, while it runs on: to any other, the
    // fleet's link is another device's word.
    reads(&alice.b, f.bob_id, 1, "Bob").await;
    alice.a.service.shutdown().await;
    let relaunched = alice.a.relaunch();
    let service = &relaunched.service;
    service.set_desired(Vec::new()).await.expect("desired");
    service
        .set_account(Some(config(&alice.account, &alice.key, alice.fleet)))
        .await
        .expect("account");
    reads(&relaunched, f.bob_id, 1, "Bob").await;
    for (peer, device) in [(&alice.b, &alice.db), (&relaunched, &alice.da)] {
        let start = || {
            asked(|| {
                peer.service
                    .start_friendship(f.bob_id, alice.account.keys())
            })
        };
        assert_eq!(start().await, Err(FriendshipRefused::VerifyAgain.into()));
        // Verified there too, Bob is known to be who it hears from.
        pin(peer, &alice.account, device, BOB, &f.bob.account).await;
        assert_eq!(start().await, Err(FriendshipRefused::AlreadyFriends.into()));
    }
    let bob = &f.bob;
    bob.peer
        .service
        .join_friendship(f.alice_id, bob.account.keys(), f.place.clone())
        .await
        .expect("joined already");
    let other = net.new_doc();
    let place = FriendshipPlace::first(other.0, Zeroizing::new(ticket_for(other).into_bytes()))
        .expect("rng");
    assert_eq!(
        bob.peer
            .service
            .join_friendship(f.alice_id, bob.account.keys(), place)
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
    alice_as: PersonSalt,
) -> DocId {
    let bob_id = pin(peer, &alice.account, device, BOB_AGAIN, &bob.account).await;
    let alice_id = pin(
        &bob.peer,
        &bob.account,
        &bob.device,
        alice_as,
        &alice.account,
    )
    .await;
    let place = asked(|| peer.service.start_friendship(bob_id, alice.account.keys()))
        .await
        .expect("made");
    asked(|| {
        bob.peer
            .service
            .join_friendship(alice_id, bob.account.keys(), place.clone())
    })
    .await
    .expect("joined");
    tend(peer, &alice.account, "Alice").await;
    tend(&bob.peer, &bob.account, "Bob").await;
    for peer in [&alice.a, &alice.b] {
        reads(peer, bob_id, 1, "Bob").await;
    }
    reads(&bob.peer, alice_id, 2, "Alice").await;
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
    let bob_id = known_as(BOB, &bob.account);
    let mut elsewhere =
        vec![link_elsewhere(&net, &alice.b, &alice.account, &alice.db, bob_id).await];
    pin(&alice.a, &alice.account, &alice.da, BOB, &bob.account).await;
    for peer in both {
        until("the link to be read", || friendship(peer, bob_id).is_some()).await;
    }
    let start = |peer: &Peer| {
        let (service, keys) = (peer.service.clone(), alice.account.keys());
        async move { asked(|| service.start_friendship(bob_id, Arc::clone(&keys))).await }
    };
    assert_eq!(
        start(&alice.a).await,
        Err(FriendshipRefused::VerifyAgain.into())
    );

    // One more while she removes him, one after, and one once the first is
    // forgotten.
    let (removed, during) = tokio::join!(
        asked(|| alice.a.service.end_friendship(bob_id, alice.account.keys())),
        link_elsewhere(&net, &alice.b, &alice.account, &alice.db, bob_id),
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
        elsewhere.push(link_elsewhere(&net, &alice.b, &alice.account, &alice.db, bob_id).await);
        all_read_on(&[&alice.b, &alice.a], &alice.account, &alice.db, marker).await;
        for peer in both {
            until("him to be gone", || friendship(peer, bob_id).is_none()).await;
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

/// Nobody only another device has verified is befriended here, until this
/// one has verified them too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_pin_this_device_did_not_make_befriends_nobody() {
    let net = FakeNet::default();
    let alice = pair(&net, tunables()).await;
    let bob = solo(&net, tunables()).await;
    let bob_id = pin(&alice.b, &alice.account, &alice.db, BOB, &bob.account).await;
    until("the pin to be read", || {
        state_in(&alice.a, bob_id).is_some()
    })
    .await;
    let made = net.docs_made();
    let start = || {
        asked(|| {
            alice
                .a
                .service
                .start_friendship(bob_id, alice.account.keys())
        })
    };
    assert_eq!(start().await, Err(FriendshipRefused::VerifyAgain.into()));
    assert_eq!(net.docs_made(), made);
    pin(&alice.a, &alice.account, &alice.da, BOB, &bob.account).await;
    start().await.expect("made");
}

/// The session is cut before Bob hears where the friendship is, and run
/// again on Alice's other device: that one makes nothing, and says so.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_cut_on_one_device_is_not_finished_on_another() {
    let net = FakeNet::default();
    let alice = pair(&net, tunables()).await;
    let bob = solo(&net, tunables()).await;
    let bob_id = pin(&alice.a, &alice.account, &alice.da, BOB, &bob.account).await;
    let place = asked(|| {
        alice
            .a
            .service
            .start_friendship(bob_id, alice.account.keys())
    })
    .await
    .expect("made");
    until("the other device to read the link", || {
        friendship(&alice.b, bob_id).is_some()
    })
    .await;
    let made = net.docs_made();
    pin_dated(&alice.b, &alice.account, &alice.db, BOB, &bob.account, 2).await;
    assert_eq!(
        asked(|| alice
            .b
            .service
            .start_friendship(bob_id, alice.account.keys()))
        .await,
        Err(FriendshipRefused::VerifyAgain.into())
    );
    assert_eq!(net.docs_made(), made);
    for peer in [&alice.a, &alice.b] {
        let kept = &state_of(peer).fleet.expect("fleet").friendships[&bob_id];
        assert_eq!(kept.doc, DocId(place.doc_id));
    }
    asked(|| alice.b.service.end_friendship(bob_id, alice.account.keys()))
        .await
        .expect("removed");
    befriended_anew(&alice, &alice.b, &alice.db, &bob, ALICE).await;
    for peer in [&alice.a, &alice.b] {
        assert!(friendship(peer, bob_id).is_none());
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
    reads(&f.bob.peer, f.alice_id, 1, "Alice").await;
    until("alice's device to read it too", || {
        friendship(&alice.a, f.bob_id)
            .and_then(|f| f.read)
            .is_some_and(|read| read.ours.next_devices_counter().is_none())
    })
    .await;
    assert!(!friendship(&alice.a, f.bob_id).expect("status").owed);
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
        .and_then(|fleet| fleet.friendships.get_mut(&f.bob_id))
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
            people.any(|p| p.person_id == f.bob_id && p.friendship.is_some())
        })
    })
    .await;
    until("it to be served", || net.opens(node, doc) > before).await;
    tokio::time::sleep(SERVING_WATCHED).await;
    assert_eq!(net.opens(node, doc), before + 1);
    assert!(friendship(&relaunched, f.bob_id).is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_place_whose_ticket_or_document_is_wrong_is_refused() {
    let net = FakeNet::default();
    let bob = solo(&net, tunables()).await;
    let alice = pin(&bob.peer, &bob.account, &bob.device, ALICE, &Account::new()).await;
    let (one, two) = (net.new_doc(), net.new_doc());
    let anothers =
        FriendshipPlace::first(one.0, Zeroizing::new(ticket_for(two).into_bytes())).expect("rng");
    assert_eq!(
        joins(&bob, alice, anothers).await,
        Err(FriendshipRefused::BadPlace.into())
    );
    let the_fleets = FriendshipPlace::first(
        bob.fleet.0,
        Zeroizing::new(ticket_for(bob.fleet).into_bytes()),
    )
    .expect("rng");
    assert_eq!(
        joins(&bob, alice, the_fleets).await,
        Err(FriendshipRefused::BadPlace.into())
    );
    let mut later =
        FriendshipPlace::first(one.0, Zeroizing::new(ticket_for(one).into_bytes())).expect("rng");
    later.epoch = 1;
    assert_eq!(
        joins(&bob, alice, later).await,
        Err(FriendshipRefused::BadPlace.into())
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_relaunch_reads_on_from_what_it_kept() {
    let net = FakeNet::default();
    let f = befriended(&net, tunables()).await;
    until("what was read to be kept", || {
        state_of(&f.bob.peer).fleet.is_some_and(|fleet| {
            fleet.friendships.get(&f.alice_id).is_some_and(|r| {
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
    reads(&bob, f.alice_id, 2, "Alice").await;
    assert!(!friendship(&bob, f.alice_id).expect("status").owed);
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
        friendship(&f.bob.peer, f.alice_id)
            .is_some_and(|status| status.problems.contains(&FriendshipProblem::Incomplete))
    })
    .await;
    reads(&f.bob.peer, f.alice_id, 2, "Alice").await;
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
        friendship(&f.alice.a, f.bob_id).is_some_and(|f| f.owed)
    })
    .await;
    // Nothing is written without the account's keys.
    assert_eq!(
        friendship(&f.bob.peer, f.alice_id)
            .and_then(|f| f.read)
            .expect("read")
            .theirs
            .devices
            .len(),
        2
    );
    tend(&f.alice.a, &f.alice.account, "Alice").await;
    reads(&f.bob.peer, f.alice_id, 3, "Alice").await;
    assert!(!friendship(&f.alice.a, f.bob_id).expect("status").owed);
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
        a.end_friendship(f.bob_id, bobs).await,
        Err(VerbError::Unsealable)
    );
    assert_eq!(
        a.end_friendship(f.alice_id, f.alice.account.keys()).await,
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
    reads(&alice.b, f.bob_id, 1, "Bob").await;
    let doc = DocId(f.place.doc_id);
    let ended = asked(|| {
        alice
            .a
            .service
            .end_friendship(f.bob_id, alice.account.keys())
    })
    .await
    .expect("ended");
    assert!(ended.told);
    until("bob to hear of the end", || {
        friendship(&bob.peer, f.alice_id)
            .and_then(|f| f.read)
            .is_some_and(|read| read.theirs.ended)
    })
    .await;
    for peer in [&alice.a, &alice.b] {
        until("alice's devices to stop reading it", || {
            friendship(peer, f.bob_id).is_none()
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
            asked(|| peer
                .service
                .start_friendship(f.bob_id, alice.account.keys()))
            .await,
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
    assert!(friendship(&bob.peer, f.alice_id).is_some());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_second_device_writes_a_removal_again() {
    let net = FakeNet::default();
    let f = befriended(&net, tunables()).await;
    let alice = &f.alice;
    asked(|| {
        alice
            .a
            .service
            .end_friendship(f.bob_id, alice.account.keys())
    })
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

/// Alice's device that linked the friendship links it at `forged` instead:
/// checks that neither device follows that, and both read Bob on.
async fn is_not_followed(net: &FakeNet, f: &Friends, forged: FriendshipPlace) {
    let alice = &f.alice;
    reads(&alice.a, f.bob_id, 1, "Bob").await;
    reads(&alice.b, f.bob_id, 1, "Bob").await;
    let (keys, device) = (alice.account.keys(), alice.da.sync_keys());
    let link = FriendshipLink::sign(&keys, &device, &f.bob_id, forged.clone()).expect("link");
    alice
        .a
        .service
        .write_fleet(FleetRecord::FriendshipLink(link))
        .await
        .expect("written");
    for peer in [&alice.a, &alice.b] {
        until("the link not to be followed", || {
            friendship(peer, f.bob_id).is_some_and(|f| f.phase == FriendshipPhase::Elsewhere)
        })
        .await;
        let kept = &state_of(peer).fleet.expect("fleet").friendships[&f.bob_id];
        assert_eq!(kept.doc, DocId(f.place.doc_id));
        assert_eq!(kept.place, f.place.fingerprint());
        if forged.doc_id != f.place.doc_id {
            assert!(!net.in_store(peer.node().expect("node"), DocId(forged.doc_id)));
        }
    }
    // What he writes from now on still arrives.
    tend(&f.bob.peer, &f.bob.account, "Robert").await;
    for peer in [&alice.a, &alice.b] {
        reads(peer, f.bob_id, 1, "Robert").await;
        let status = friendship(peer, f.bob_id).expect("status");
        assert_eq!(status.phase, FriendshipPhase::Elsewhere);
        assert_eq!(status.problems, Vec::new());
    }
}

/// Alice's friendship with Bob, and a link to the same document changed by
/// `forge`.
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
    asked(|| {
        alice
            .a
            .service
            .end_friendship(f.bob_id, alice.account.keys())
    })
    .await
    .expect("ended");
    until("it to be gone", || friendship(&alice.a, f.bob_id).is_none()).await;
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
        friendship(&third, f.bob_id).is_some_and(|f| f.last_read_ms.is_some())
    })
    .await;
    // Bob writes again, and it reads what is there once more.
    tend(&f.bob.peer, &f.bob.account, "Bobby").await;
    reads(&f.alice.a, f.bob_id, 1, "Bobby").await;
    let status = friendship(&third, f.bob_id).expect("status");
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
    reads(&third, f.bob_id, 1, "Bob").await;
    enrol(&third, &device).await;
    let service = &third.service;
    let account = &f.alice.account;
    let tended = asked(|| service.tend_friendships(account.keys(), Some("Alice".to_owned()))).await;
    assert_ne!(tended, Ok(Tended::default()));
    reads(&f.bob.peer, f.alice_id, 3, "Alice").await;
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
    reads(&third, f.bob_id, 1, "Bob").await;
    // As far as it has read, the account has two devices, as Bob knows.
    tend(&third, &f.alice.account, "Alice").await;
    assert!(!friendship(&third, f.bob_id).expect("status").owed);
    let client = client(&third, &f.alice.account, "Alice");
    enrol(&third, &device).await;
    reads(&f.bob.peer, f.alice_id, 3, "Alice").await;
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
    reads(&third, f.bob_id, 1, "Bob").await;
    // Nor does Bob's know the new device, which is the one that says so.
    tend(&third, &f.alice.account, "Alice").await;
    reads(&f.bob.peer, f.alice_id, 3, "Alice").await;
    more.abort();
    // Once each stranger has been looked at, that is said to be over.
    for (peer, person) in [(&third, f.bob_id), (&f.bob.peer, f.alice_id)] {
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
    let bob_id = pin(&alice.a, &alice.account, &alice.da, BOB, &bob.account).await;
    let alice_id = pin(&bob.peer, &bob.account, &bob.device, ALICE, &alice.account).await;
    let place = asked(|| {
        alice
            .a
            .service
            .start_friendship(bob_id, alice.account.keys())
    })
    .await
    .expect("made");
    let failing = bob.peer.faults();
    failing.fail_set_entry.store(true, Ordering::SeqCst);
    assert!(matches!(
        joins(&bob, alice_id, place.clone()).await,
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
    let join = || asked(|| service.join_friendship(alice_id, bob.account.keys(), place.clone()));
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
    reads(&relaunched, alice_id, 2, "Alice").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nobody_unverified_is_befriended() {
    let net = FakeNet::default();
    let alice = pair(&net, tunables()).await;
    assert_eq!(
        asked(|| alice
            .a
            .service
            .start_friendship(known_as(BOB, &Account::new()), alice.account.keys()))
        .await,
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
        friendship(&f.alice.a, f.bob_id)
            .is_some_and(|f| f.problems.contains(&FriendshipProblem::TooManyEntries))
    })
    .await;
    tend(&f.bob.peer, &f.bob.account, "Robert").await;
    reads(&f.alice.a, f.bob_id, 1, "Robert").await;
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
        friendship(bob, f.alice_id).is_some_and(|f| f.read.is_some())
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
        friendship(bob, f.alice_id)
            .is_some_and(|f| f.problems.contains(&FriendshipProblem::Incomplete))
    })
    .await;
    net.lose(bob.node().expect("bound"));
    until("a rebind", || bob.binds.load(Ordering::SeqCst) == bound + 1).await;
    for author in alice {
        net.unstall_fetches_by(author);
    }
    // What she writes next is read on the next node.
    tend(&f.alice.a, &f.alice.account, "Alice").await;
    reads(bob, f.alice_id, 2, "Alice").await;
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
        friendship(&f.bob.peer, f.alice_id)
            .and_then(|f| f.read)
            .is_some_and(|read| read.theirs.devices.len() == 3)
    };
    let reading = until("the new device", read);
    let done = tokio::time::timeout(THROUGH_THE_STRANGERS, reading).await;
    assert!(
        done.is_ok(),
        "never read: {:?}",
        friendship(&f.bob.peer, f.alice_id)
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
        friendship(&f.alice.a, f.bob_id)
            .is_some_and(|f| f.problems.contains(&FriendshipProblem::TooManyEntries))
    };
    until("the strangers to wait", waiting).await;
    tend(&f.bob.peer, &f.bob.account, "Robert").await;
    reads(&f.alice.a, f.bob_id, 1, "Robert").await;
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
        friendship(alice, f.bob_id).is_some_and(|f| f.read.is_some())
    })
    .await;
    net.crowd(DocId(f.place.doc_id), 0, STRANGERS_PAST_ALLOWANCE);
    until("the strangers to wait", || {
        friendship(alice, f.bob_id)
            .is_some_and(|f| f.problems.contains(&FriendshipProblem::TooManyEntries))
    })
    .await;
    let bobs = f.bob.device.author;
    net.stall_fetches_by(bobs);
    tend(&f.bob.peer, &f.bob.account, "Robert").await;
    until("Alice's read to miss Bob's entry", || {
        friendship(alice, f.bob_id)
            .is_some_and(|f| f.problems.contains(&FriendshipProblem::Incomplete))
    })
    .await;
    net.unstall_fetches_by(bobs);
    reads(alice, f.bob_id, 1, "Robert").await;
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
        friendship(alice, f.bob_id).is_some_and(|f| f.read.is_some())
    })
    .await;
    net.crowd(DocId(f.place.doc_id), 0, STRANGERS_PAST_ALLOWANCE);
    until("the strangers to wait", || {
        friendship(alice, f.bob_id)
            .is_some_and(|f| f.problems.contains(&FriendshipProblem::TooManyEntries))
    })
    .await;
    asked(|| {
        alice
            .service
            .end_friendship(f.bob_id, f.alice.account.keys())
    })
    .await
    .expect("ended");
    let node = NodeId(f.alice.da.enrolment.endpoint_id());
    let doc = DocId(f.place.doc_id);
    tokio::time::sleep(AFTER_THE_END).await;
    let before = net.key_lists(node, doc);
    tokio::time::sleep(SERVING_WATCHED).await;
    assert!(net.key_lists(node, doc) > before, "never tried again");
}

/// What strangers spent of a friendship's allowance stays spent once it ends:
/// serving it fetches no more than was left of it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_ended_friendship_is_served_on_the_allowance_it_had() {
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
        friendship(alice, f.bob_id).is_some_and(|f| f.read.is_some())
    })
    .await;
    let node = NodeId(f.alice.da.enrolment.endpoint_id());
    let doc = DocId(f.place.doc_id);
    let held = |strangers: &[AuthorId]| {
        (strangers.iter())
            .flat_map(|stranger| net.hashes_by(doc, *stranger))
            .filter(|hash| net.holds(node, *hash))
            .count()
    };
    let first = net.crowd(doc, 0, STRANGERS_MOST_OF_ALLOWANCE);
    until("the first strangers' entries to be fetched", || {
        held(&first) > 0
    })
    .await;
    let later = net.crowd(
        doc,
        STRANGERS_MOST_OF_ALLOWANCE,
        STRANGERS_MOST_OF_ALLOWANCE,
    );
    until("the later ones to wait", || {
        friendship(alice, f.bob_id)
            .is_some_and(|f| f.problems.contains(&FriendshipProblem::TooManyEntries))
    })
    .await;
    let before = net.key_lists(node, doc);
    asked(|| {
        alice
            .service
            .end_friendship(f.bob_id, f.alice.account.keys())
    })
    .await
    .expect("ended");
    until("it to be served", || net.key_lists(node, doc) > before).await;
    tokio::time::sleep(AFTER_THE_END).await;
    // Serving may still spend what little was left.
    let fetched = held(&first) + held(&later);
    assert!(
        fetched <= usize::try_from(STRANGERS_ALLOWANCE_UNITS).expect("fits"),
        "{fetched} entries fetched, on an allowance made afresh"
    );
}

/// More strangers than one read looks at, whose entries, a unit each, take
/// most of the allowance above.
const STRANGERS_MOST_OF_ALLOWANCE: u32 = 10;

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
    let waiting = || friendship(&f.alice.a, f.bob_id).is_some_and(|f| !f.problems.is_empty());
    for read in 0..READS_OVER_HELD_STRANGERS {
        let name = format!("Robert {read}");
        tend(&f.bob.peer, &f.bob.account, &name).await;
        reads(&f.alice.a, f.bob_id, 1, &name).await;
        assert!(
            !waiting(),
            "read {read}: {:?}",
            friendship(&f.alice.a, f.bob_id)
        );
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
    reads(&third, f.bob_id, 1, "Bob").await;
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
    let bob_id = pin(&alice.a, &alice.account, &alice.da, BOB, &bob.account).await;
    let unlinked = net.new_doc();
    let place = FriendshipPlace::first(
        unlinked.0,
        Zeroizing::new(ticket_for(unlinked).into_bytes()),
    )
    .expect("rng");
    let stranded = relaunched_having(&alice, &alice.a, |fleet| {
        fleet.friendships.insert(
            bob_id,
            FriendshipRecord {
                place: place.fingerprint(),
                doc: unlinked,
                state: FriendshipState::Kept(BTreeSet::new()),
            },
        );
    })
    .await;
    pin_dated(&alice.b, &alice.account, &alice.db, BOB, &bob.account, 2).await;
    let alice_id = pin(&bob.peer, &bob.account, &bob.device, ALICE, &alice.account).await;
    let made = asked(|| {
        alice
            .b
            .service
            .start_friendship(bob_id, alice.account.keys())
    })
    .await
    .expect("made");
    joins(&bob, alice_id, made).await.expect("joined");
    tend(&bob.peer, &bob.account, "Bob").await;
    reads(&alice.b, bob_id, 1, "Bob").await;
    until("the stranded device to say so", || {
        friendship(&stranded, bob_id).is_some_and(|f| f.phase == FriendshipPhase::Elsewhere)
    })
    .await;
    assert!(
        friendship(&stranded, bob_id)
            .expect("status")
            .read
            .is_none()
    );
    // The way out, taken on the stranded device itself.
    asked(|| {
        stranded
            .service
            .end_friendship(bob_id, alice.account.keys())
    })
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
    reads(&again, f.bob_id, 1, "Bob").await;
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
    until("the link to be read", || {
        friendship(&again, f.bob_id).is_some()
    })
    .await;
    tokio::time::sleep(SETTLE).await;
    let status = friendship(&again, f.bob_id).expect("status");
    assert_eq!(status.phase, FriendshipPhase::Elsewhere);
    let kept = &state_of(&again).fleet.expect("fleet").friendships[&f.bob_id];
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
        fleet
            .friendships
            .get_mut(&f.bob_id)
            .expect("recorded")
            .state = ended.clone();
        as_after_a_move(moved)(fleet);
        opened.set(net.opens(node, doc));
    })
    .await;
    until("it to be served", || net.opens(node, doc) > opened.get()).await;
    tokio::time::sleep(SERVING_WATCHED).await;
    assert!(friendship(&again, f.bob_id).is_none());
    let kept = &state_of(&again).fleet.expect("fleet").friendships[&f.bob_id];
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
        assert!(friendship(&again, f.bob_id).is_none());
    }
}

/// A client that couldn't store a move to a new recovery code names the
/// document it left again, and keeps what it remembers of its friendships.
/// The new document has nobody in it, as everyone is to be verified again, so
/// they are kept only while the move is recent: no window, as other tests
/// have, would forget them at the first read there.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_new_recovery_code_not_stored_leaves_the_friendships() {
    let net = FakeNet::default();
    let tuned = Tunables {
        previous_doc_serve_window: Duration::from_secs(3600),
        ..tunables()
    };
    let f = befriended(&net, tuned).await;
    let alice = &f.alice;
    let (keys, new_code) = AccountKeys::generate().expect("rng");
    let (keys, new_code) = (Arc::new(keys), Arc::new(new_code));
    let change = || {
        alice.a.service.lost_or_stolen(LostOrStolen {
            survivors: vec![alice.db.fleet_id()],
            account: alice.account.keys(),
            new_account: Arc::clone(&keys),
            by: KeysReplacedBy::NewCode {
                old: alice.account.recovery_secret(),
                new: Arc::clone(&new_code),
            },
            my_enrolment: alice.da.enrolment.clone(),
            rekeyed: Vec::new(),
        })
    };
    let moved = loop {
        match change().await {
            Err(RemoveDeviceError::Verb(VerbError::FleetUnread)) => {
                tokio::time::sleep(SETTLE).await;
            }
            moved => break moved.expect("changed"),
        }
    };
    let old = config(&alice.account, &alice.key, alice.fleet);
    let new = AccountConfig {
        identity: keys.identity_public_key(),
        recovery: new_code.public_key(),
        fleet_key: moved.fleet_key,
        doc: moved.doc,
    };
    for named in [new, old] {
        alice
            .a
            .service
            .set_account(Some(named))
            .await
            .expect("named");
        let known = state_of(&alice.a).fleet.expect("fleet").friendships;
        assert!(known.contains_key(&f.bob_id));
        // What reading the new one forgot would be on disk once the old one
        // is named, and looked for before reading that links it again.
        until("the document named to be read", || {
            alice.a.service.account_status().read.is_some()
        })
        .await;
    }
}

/// Alice's second device removes her first, which made the friendship with
/// Bob, and takes up the move: her account then, with that device first.
async fn without_her_first_device(alice: Pair) -> Pair {
    let removal = || {
        alice.b.service.remove_device(RemoveDevice {
            removed: alice.da.fleet_id(),
            account: alice.account.keys(),
            rekeyed: Vec::new(),
            written_off: Vec::new(),
        })
    };
    let moved = loop {
        match removal().await {
            Err(RemoveDeviceError::Verb(VerbError::FleetUnread)) => {
                tokio::time::sleep(SETTLE).await;
            }
            moved => break moved.expect("removed"),
        }
    };
    let named = config(&alice.account, &moved.fleet_key, moved.doc);
    alice
        .b
        .service
        .set_account(Some(named))
        .await
        .expect("moved");
    Pair {
        key: moved.fleet_key,
        fleet: moved.doc,
        da: alice.db,
        db: alice.da,
        a: alice.b,
        b: alice.a,
        account: alice.account,
    }
}

/// The device whose link `peer` goes by for `person`'s friendship.
fn linked_by(peer: &Peer, person: PersonId) -> Option<DeviceId> {
    let read = peer.service.account_status().read?;
    let mut people = read.view.people.people.iter();
    let known = people.find(|p| p.person_id == person)?;
    known.friendship.as_ref().map(FriendshipLink::linked_by)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_friend_another_device_verified_too_stays_one_once_the_device_that_linked_them_is_removed()
 {
    let net = FakeNet::default();
    let f = befriended(&net, tunables()).await;
    pin(
        &f.alice.b,
        &f.alice.account,
        &f.alice.db,
        BOB,
        &f.bob.account,
    )
    .await;
    let alice = without_her_first_device(f.alice).await;
    until("a link to be owed", || {
        friendship(&alice.a, f.bob_id).is_some_and(|f| f.owed)
    })
    .await;
    assert_eq!(linked_by(&alice.a, f.bob_id), None);
    reads(&alice.a, f.bob_id, 1, "Bob").await;

    // A device that never had the friendship has nobody's word for where it is.
    let device = alice.account.device();
    let third = a_device_not_enrolled(&net, &alice, &device, tunables()).await;
    enrol(&third, &device).await;
    devices_seen(&third, 2).await;
    until("him to be read", || state_in(&third, f.bob_id).is_some()).await;
    tokio::time::sleep(SETTLE).await;
    assert!(friendship(&third, f.bob_id).is_none());
    // Nor is another made once it has verified him itself.
    pin(&third, &alice.account, &device, BOB, &f.bob.account).await;
    let start = || {
        asked(|| {
            third
                .service
                .start_friendship(f.bob_id, alice.account.keys())
        })
    };
    let refused = Err(FriendshipRefused::OnAnotherDevice.into());
    assert_eq!(start().await, refused);

    tend(&alice.a, &alice.account, "Alice").await;
    until("the link to be read", || {
        linked_by(&third, f.bob_id) == Some(alice.da.fleet_id())
    })
    .await;
    assert!(!friendship(&alice.a, f.bob_id).expect("status").owed);
    tend(&f.bob.peer, &f.bob.account, "Robert").await;
    for peer in [&alice.a, &third] {
        reads(peer, f.bob_id, 1, "Robert").await;
    }
    // The place names the device removed, so it asked the one that is left.
    let joins = net.joins_of(DocId(f.place.doc_id));
    let left = NodeId(alice.da.enrolment.endpoint_id());
    assert_eq!(joins.last(), Some(&vec![left]));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_friend_only_a_removed_device_verified_is_read_again_once_verified_again() {
    let net = FakeNet::default();
    let f = befriended(&net, tunables()).await;
    reads(&f.alice.b, f.bob_id, 1, "Bob").await;
    let alice = without_her_first_device(f.alice).await;
    until("him to need verifying again", || {
        matches!(
            state_in(&alice.a, f.bob_id),
            Some(PersonState::VerifyAgain(_))
        )
    })
    .await;
    tend(&f.bob.peer, &f.bob.account, "Robert").await;
    tokio::time::sleep(SETTLE).await;
    assert!(friendship(&alice.a, f.bob_id).is_none());
    let start = || {
        asked(|| {
            alice
                .a
                .service
                .start_friendship(f.bob_id, alice.account.keys())
        })
    };
    assert_eq!(start().await, Err(FriendshipRefused::NoSuchPerson.into()));
    let doc = DocId(f.place.doc_id);
    let kept = state_of(&alice.a).fleet.expect("fleet").friendships[&f.bob_id].clone();
    assert!(matches!(kept.state, FriendshipState::Kept(_)));
    assert!(net.in_store(alice.a.node().expect("node"), doc));

    let again = pin(&alice.a, &alice.account, &alice.da, BOB, &f.bob.account).await;
    assert_eq!(again, f.bob_id);
    assert_eq!(start().await, Err(FriendshipRefused::AlreadyFriends.into()));
    reads(&alice.a, f.bob_id, 1, "Robert").await;
    tend(&alice.a, &alice.account, "Alice").await;
    assert_eq!(linked_by(&alice.a, f.bob_id), Some(alice.da.fleet_id()));
}

/// Somebody only a removed device had verified can be removed on a device
/// that never had their friendship.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn somebody_to_verify_again_can_be_removed() {
    let net = FakeNet::default();
    let alice = pair(&net, tunables()).await;
    let bob = pin(&alice.a, &alice.account, &alice.da, BOB, &Account::new()).await;
    until("him to be verified", || {
        matches!(state_in(&alice.b, bob), Some(PersonState::Connected(_)))
    })
    .await;
    let alice = without_her_first_device(alice).await;
    until("him to need verifying again", || {
        matches!(state_in(&alice.a, bob), Some(PersonState::VerifyAgain(_)))
    })
    .await;
    let ended = asked(|| alice.a.service.end_friendship(bob, alice.account.keys())).await;
    assert_eq!(ended.map(|ended| ended.told), Ok(false));
    until("him to be gone", || state_in(&alice.a, bob).is_none()).await;
}

/// A removal cut short after it took the device out of the account, before
/// the account moved.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_friendship_pauses_as_the_device_that_verified_them_leaves_the_account() {
    let net = FakeNet::default();
    let f = befriended(&net, tunables()).await;
    let (b, first) = (&f.alice.b, f.alice.da.fleet_id());
    reads(b, f.bob_id, 1, "Bob").await;
    let tombstone = Tombstone::sign(&f.alice.account.keys(), &first);
    b.service
        .write_fleet(FleetRecord::Tombstone(tombstone))
        .await
        .expect("written");
    until("the friendship to pause", || {
        friendship(b, f.bob_id).is_none()
    })
    .await;
    assert!(matches!(
        state_in(b, f.bob_id),
        Some(PersonState::VerifyAgain(_))
    ));
    pin(b, &f.alice.account, &f.alice.db, BOB, &f.bob.account).await;
    reads(b, f.bob_id, 1, "Bob").await;
}

/// A Person the account's document has nothing of was removed before it moved
/// here, or is yet to be read: which, the time since the move says.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_friendship_of_somebody_gone_is_forgotten_once_the_move_is_old() {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("after the epoch");
    let now_ms = u64::try_from(now.as_millis()).expect("in range");
    for (took_up_at_ms, forgotten) in [(1, true), (now_ms, false)] {
        let net = FakeNet::default();
        let tuned = Tunables {
            previous_doc_serve_window: Duration::from_secs(3600),
            ..tunables()
        };
        let alice = pair(&net, tuned).await;
        let gone = known_as(BOB, &Account::new());
        let doc = net.new_doc();
        let place = FriendshipPlace::first(doc.0, Zeroizing::new(ticket_for(doc).into_bytes()))
            .expect("rng");
        let again = relaunched_having(&alice, &alice.a, |fleet| {
            fleet.accepted_epoch = Some(1);
            fleet.took_up_at_ms = Some(took_up_at_ms);
            fleet.friendships.insert(
                gone,
                FriendshipRecord {
                    place: place.fingerprint(),
                    doc,
                    state: FriendshipState::Kept(BTreeSet::new()),
                },
            );
        })
        .await;
        let is_known = || {
            let fleet = state_of(&again).fleet.expect("fleet");
            fleet.friendships.contains_key(&gone)
        };
        if forgotten {
            until("the friendship to be forgotten", || !is_known()).await;
        } else {
            devices_seen(&again, 2).await;
            tokio::time::sleep(SETTLE).await;
            assert!(is_known());
        }
    }
}
