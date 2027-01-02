//! The account's fleet document over the fake network: the core holds it,
//! reads it, and takes the roster from it; a device not yet enrolled runs
//! its node for the account alone.

mod common;

use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use common::{
    Account, Device, FakeNet, Pair, Peer, SETTLE, config, devices_seen, enrol, fleet_key, pair,
    tunables, until, vault, wanted,
};
use keys_account::fleet::{
    AccountFull, ENTRIES_PER_PERSON, FleetRecord, IssuedInvite, MAX_ACCOUNT_VAULTS,
    MAX_PEOPLE_ENTRIES, PERSON_ID_BYTES, PersonId, PersonRemoved,
};
use keys_pairing::FleetKey;
use keys_pairing::hybrid::{KeyId, KeyRole};
use keys_pairing::{Invite, PairingAddress};
use keys_sync::state_file::{Loaded, load};
use keys_sync::{
    AccountPhase, AccountProblem, AuthorId, DocId, MAX_FLEET_ENTRIES, NodeId, NodePhase, Phase,
    PublishStatus, Tunables, VerbError, WaitReason,
};

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_roster_comes_from_the_fleet_document() {
    let net = FakeNet::default();
    let account = Account::new();
    let (da, db) = (account.device(), account.device());
    let (a, b) = (Peer::start(&net, &da), Peer::start(&net, &db));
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
    devices_seen(&a, 1).await;
    assert_eq!(a.service.account_status().phase, AccountPhase::Open);

    // b joins the fleet with the ticket a pairing bundle would carry, and
    // writes its own enrolment as its first record.
    let ticket = a.service.share_fleet().await.expect("ticket");
    assert_eq!(b.service.join_fleet(ticket).await, Ok(fleet));
    b.service
        .set_account(Some(config(&account, &key, fleet)))
        .await
        .expect("account");
    enrol(&b, &db).await;
    devices_seen(&b, 2).await;
    // a learns of b with nothing from its client: the core re-reads the
    // fleet document when it changes.
    devices_seen(&a, 2).await;

    // And syncs a vault with it on that roster alone.
    let v = vault("v");
    a.files.set(&v, b"one");
    let _engine_a = a.unlock(&v).await;
    let doc = a.service.create_doc(v.clone()).await.expect("create");
    a.offers(doc, b"one").await;
    let vticket = a.service.share_ticket(v.clone()).await.expect("ticket");
    b.files.set(&v, b"b's own");
    let engine_b = b.unlock(&v).await;
    b.service.join(v.clone(), vticket).await.expect("join");
    until("b to merge a's copy", || engine_b.ingest_count() == 1).await;
    until("b to be current", || {
        b.status(&v).publish == PublishStatus::Current
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_device_not_yet_enrolled_runs_its_node_for_the_account() {
    let net = FakeNet::default();
    let account = Account::new();
    let da = account.device();
    let a = Peer::start(&net, &da);
    a.identity.enrolled.store(false, Ordering::SeqCst);
    // The node binds for the asking, enrolled or not.
    let node = a.service.node().await.expect("node");
    let id = keys_sync::Transport::node_id(&*node);
    until("the node to bind", || a.node() == Some(id)).await;
    let v = vault("v");
    let vdoc = net.new_doc();
    net.store(id, vdoc);
    a.service
        .set_desired(vec![wanted(&v, Some(vdoc))])
        .await
        .expect("desired");
    until("the vault to wait for enrolment", || {
        a.status(&v).phase
            == Phase::Waiting {
                reason: WaitReason::NotEnrolled,
                retry_at_ms: None,
            }
    })
    .await;
    assert!(!net.is_open(a.node().expect("node"), vdoc));

    // The fleet can be made and named, but nothing is signed before the
    // device's keys exist.
    let key = fleet_key();
    let fleet = a.service.create_fleet().await.expect("fleet");
    a.service
        .set_account(Some(config(&account, &key, fleet)))
        .await
        .expect("account");
    assert_eq!(
        a.service
            .write_fleet(FleetRecord::Enrolment(da.enrolment.clone()))
            .await,
        Err(VerbError::NotEnrolled)
    );

    // Enrolled: naming the account again reads the keys before it returns,
    // so the enrolment can be written at once, and the vault runs.
    a.identity.enrolled.store(true, Ordering::SeqCst);
    a.service
        .set_account(Some(config(&account, &key, fleet)))
        .await
        .expect("account");
    enrol(&a, &da).await;
    devices_seen(&a, 1).await;
    a.running(&v).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_a_read_keeps_and_the_last_sequence_survive_a_relaunch() {
    let net = FakeNet::default();
    let account = Account::new();
    let da = account.device();
    let a = Peer::start(&net, &da);
    a.service.set_desired(Vec::new()).await.expect("desired");
    let key = fleet_key();
    let fleet = a.service.create_fleet().await.expect("fleet");
    a.service
        .set_account(Some(config(&account, &key, fleet)))
        .await
        .expect("account");
    enrol(&a, &da).await;
    devices_seen(&a, 1).await;
    a.service.shutdown().await;
    let Loaded::Read(state) = load(&a.state_dir()) else {
        panic!("no state file");
    };
    let record = state.fleet.expect("a fleet record");
    assert_eq!(record.doc, fleet);
    assert!(!record.kept.is_empty());
    let first = record.last_sequence.expect("a sequence");

    let a = a.relaunch();
    a.service.set_desired(Vec::new()).await.expect("desired");
    a.service
        .set_account(Some(config(&account, &key, fleet)))
        .await
        .expect("account");
    devices_seen(&a, 1).await;
    enrol(&a, &da).await;
    a.service.shutdown().await;
    let Loaded::Read(state) = load(&a.state_dir()) else {
        panic!("no state file");
    };
    assert!(state.fleet.expect("record").last_sequence.expect("seq") > first);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_fleet_document_is_never_a_vaults() {
    let net = FakeNet::default();
    let account = Account::new();
    let da = account.device();
    let a = Peer::start(&net, &da);
    a.service.set_desired(Vec::new()).await.expect("desired");
    let key = fleet_key();
    let fleet = a.service.create_fleet().await.expect("fleet");
    a.service
        .set_account(Some(config(&account, &key, fleet)))
        .await
        .expect("account");
    // No ticket goes, and no document is made, before the account's first read.
    until("the fleet to be read", || {
        a.service.account_status().read.is_some()
    })
    .await;
    let v = vault("v");
    assert_eq!(
        a.service.set_desired(vec![wanted(&v, Some(fleet))]).await,
        Err(VerbError::DocInUse)
    );
    let ticket = a.service.share_fleet().await.expect("ticket");
    assert_eq!(
        a.service.join(v.clone(), ticket).await,
        Err(VerbError::DocInUse)
    );
    // Refused, and not let go of.
    assert!(net.is_open(a.node().expect("node"), fleet));

    // Nor is a vault's document an account's.
    let doc = a.service.create_doc(v.clone()).await.expect("create");
    assert_eq!(
        a.service
            .set_account(Some(config(&account, &key, doc)))
            .await,
        Err(VerbError::DocInUse)
    );
    // And the fleet document is no orphan.
    assert!(
        !a.service
            .orphaned_docs()
            .await
            .expect("orphans")
            .contains(&fleet)
    );
}

/// A writer the account doesn't know, holding the fleet ticket.
const STRANGER: AuthorId = AuthorId([0x5a; 32]);

/// One device enrolled in a fresh account's fleet document, read once.
async fn one_device_fleet(
    net: &FakeNet,
    account: &Account,
    da: &Arc<Device>,
) -> (Peer, Arc<FleetKey>, DocId) {
    let a = Peer::start(net, da);
    a.service.set_desired(Vec::new()).await.expect("desired");
    let key = fleet_key();
    let fleet = a.service.create_fleet().await.expect("fleet");
    a.service
        .set_account(Some(config(account, &key, fleet)))
        .await
        .expect("account");
    enrol(&a, da).await;
    devices_seen(&a, 1).await;
    (a, key, fleet)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_flood_from_an_unknown_writer_still_lets_a_new_device_in() {
    let net = FakeNet::default();
    let account = Account::new();
    let (da, db) = (account.device(), account.device());
    let (a, _key, fleet) = one_device_fleet(&net, &account, &da).await;
    // Someone holding the fleet ticket floods it past the whole-document
    // cap, under authors of their own.
    for n in 0..=MAX_FLEET_ENTRIES {
        net.write(fleet, STRANGER, &n.to_be_bytes(), vec![0; 8]);
    }
    until("the read to note the flood", || {
        a.service
            .account_status()
            .problems
            .contains(&AccountProblem::TooManyEntries)
    })
    .await;
    // A device the account adds, its enrolment written by a known writer,
    // still joins the roster.
    enrol(&a, &db).await;
    devices_seen(&a, 2).await;
    assert!(matches!(
        a.service.node_status().phase,
        NodePhase::Bound { .. }
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn known_writers_entries_dont_count_toward_the_document_cap() {
    let net = FakeNet::default();
    let account = Account::new();
    let (da, db, dc, dd) = (
        account.device(),
        account.device(),
        account.device(),
        account.device(),
    );
    let (a, _key, fleet) = one_device_fleet(&net, &account, &da).await;
    enrol(&a, &db).await;
    enrol(&a, &dc).await;
    devices_seen(&a, 3).await;
    // The known writers between them hold more than the whole-document
    // cap, each well within its own.
    let each = MAX_FLEET_ENTRIES / 3 + 1;
    for device in [&da, &db, &dc] {
        for n in 0..each {
            net.write(fleet, device.author, &n.to_be_bytes(), vec![0; 8]);
        }
    }
    enrol(&a, &dd).await;
    devices_seen(&a, 4).await;
    // The listing of everyone else counts only everyone else.
    assert!(
        !a.service
            .account_status()
            .problems
            .contains(&AccountProblem::TooManyEntries)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_missing_fleet_document_reopens_once_joined() {
    let net = FakeNet::default();
    let account = Account::new();
    let (da, db) = (account.device(), account.device());
    let (a, key, fleet) = one_device_fleet(&net, &account, &da).await;
    let b = Peer::start(&net, &db);
    b.service.set_desired(Vec::new()).await.expect("desired");
    // Named before it is joined: not in b's store.
    b.service
        .set_account(Some(config(&account, &key, fleet)))
        .await
        .expect("account");
    until("the document to be missing", || {
        b.service.account_status().phase == AccountPhase::Missing
    })
    .await;
    // Joined, then named again, as the client does: it opens and is read.
    let ticket = a.service.share_fleet().await.expect("ticket");
    assert_eq!(b.service.join_fleet(ticket).await, Ok(fleet));
    b.service
        .set_account(Some(config(&account, &key, fleet)))
        .await
        .expect("account");
    devices_seen(&b, 1).await;
    assert_eq!(b.service.account_status().phase, AccountPhase::Open);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn entries_nobody_serves_dont_hold_back_a_read() {
    let net = FakeNet::default();
    let account = Account::new();
    let (da, db) = (account.device(), account.device());
    let (a, _key, fleet) = one_device_fleet(&net, &account, &da).await;
    // Entries naming content whose holder never answers: each fetch would
    // wait for its whole call timeout.
    for n in 0u32..64 {
        let hash = net.write(fleet, STRANGER, &n.to_be_bytes(), n.to_be_bytes().repeat(4));
        net.hang_fetch(hash);
    }
    enrol(&a, &db).await;
    // Known writers' entries are fetched first and the read ends at its
    // deadline, so the roster grows well before 64 call timeouts would.
    devices_seen(&a, 2).await;
    until("the read to be marked incomplete", || {
        a.service
            .account_status()
            .problems
            .contains(&AccountProblem::Incomplete)
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_wrong_fleet_key_takes_nothing_and_wipes_nothing() {
    let net = FakeNet::default();
    let account = Account::new();
    let da = account.device();
    let (a, key, fleet) = one_device_fleet(&net, &account, &da).await;
    let kept: BTreeSet<_> = a
        .service
        .account_status()
        .read
        .expect("a read")
        .kept
        .iter()
        .cloned()
        .collect();
    assert!(!kept.is_empty());

    // Named again with the wrong key: nothing is taken.
    a.service
        .set_account(Some(config(&account, &fleet_key(), fleet)))
        .await
        .expect("account");
    until("the mismatch to show", || {
        a.service
            .account_status()
            .problems
            .contains(&AccountProblem::Mismatch)
    })
    .await;
    assert_eq!(
        a.service
            .account_status()
            .read
            .map(|r| r.view.devices.len()),
        Some(1)
    );
    // The read kept is reported with the key it was made with, not the
    // wrong one named since.
    let read_key = a.service.account_status().read_key.expect("the read's key");
    assert!(Arc::ptr_eq(&read_key, &key));

    // Named with the right one, it reads again.
    a.service
        .set_account(Some(config(&account, &key, fleet)))
        .await
        .expect("account");
    until("the mismatch to clear", || {
        !a.service
            .account_status()
            .problems
            .contains(&AccountProblem::Mismatch)
    })
    .await;

    // And the wrong key again, then a relaunch: what was kept survived.
    a.service
        .set_account(Some(config(&account, &fleet_key(), fleet)))
        .await
        .expect("account");
    until("the mismatch to show again", || {
        a.service
            .account_status()
            .problems
            .contains(&AccountProblem::Mismatch)
    })
    .await;
    a.service.shutdown().await;
    let Loaded::Read(state) = load(&a.state_dir()) else {
        panic!("no state file");
    };
    assert_eq!(state.fleet.expect("a fleet record").kept, kept);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn naming_no_account_keeps_what_was_kept() {
    let net = FakeNet::default();
    let account = Account::new();
    let da = account.device();
    let (a, _key, fleet) = one_device_fleet(&net, &account, &da).await;
    a.service.set_account(None).await.expect("no account");
    assert_eq!(a.service.account_status().phase, AccountPhase::NoAccount);
    // The fleet document is still never a vault's, nor an orphan.
    let v = vault("v");
    assert_eq!(
        a.service.set_desired(vec![wanted(&v, Some(fleet))]).await,
        Err(VerbError::DocInUse)
    );
    assert!(
        !a.service
            .orphaned_docs()
            .await
            .expect("orphans")
            .contains(&fleet)
    );
    a.service.shutdown().await;
    let Loaded::Read(state) = load(&a.state_dir()) else {
        panic!("no state file");
    };
    let record = state.fleet.expect("a fleet record");
    assert_eq!(record.doc, fleet);
    assert!(!record.kept.is_empty());
    assert!(record.last_sequence.is_some());
}

/// Turning a vault's sync on with an account named makes nothing before the
/// account's first read, when no ticket goes for its document either, nor
/// once it indexes the most vaults an account supports; with no account
/// named there is always room.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_vault_document_is_made_only_once_read_and_while_the_account_has_room() {
    let net = FakeNet::default();
    let account = Account::new();
    let (da, db) = (account.device(), account.device());
    let (a, key, fleet) = one_device_fleet(&net, &account, &da).await;

    let b = Peer::start(&net, &db);
    b.service.set_desired(Vec::new()).await.expect("desired");
    assert_eq!(b.service.account_status().room_for_vault(), Ok(()));
    assert_eq!(
        b.service.account_status().room_for_device(),
        Err(VerbError::NoAccount)
    );
    // Named before it is joined, so never read.
    b.service
        .set_account(Some(config(&account, &key, fleet)))
        .await
        .expect("account");
    until("the document to be missing", || {
        b.service.account_status().phase == AccountPhase::Missing
    })
    .await;
    let made = net.docs_made();
    assert_eq!(
        b.service.create_doc(vault("before any read")).await,
        Err(VerbError::FleetUnread)
    );
    assert_eq!(b.service.share_fleet().await, Err(VerbError::FleetUnread));

    for n in 0..MAX_ACCOUNT_VAULTS {
        let n = u8::try_from(n).expect("fits a byte");
        a.service
            .write_fleet(FleetRecord::VaultEpoch(account.vault_epoch(
                [n; 16],
                DocId([n; 32]),
                1,
            )))
            .await
            .expect("epoch written");
    }
    until("the account to index the most vaults it supports", || {
        a.service
            .account_status()
            .read
            .is_some_and(|r| r.view.vaults.len() == MAX_ACCOUNT_VAULTS)
    })
    .await;
    let full = VerbError::AccountFull(AccountFull::Vaults);
    assert_eq!(a.service.account_status().room_for_vault(), Err(full));
    assert_eq!(a.service.create_doc(vault("one too many")).await, Err(full));
    assert_eq!(net.docs_made(), made, "a refused create makes no document");
}

/// `device`'s invite to `person`, as it writes one it issued.
fn invite_to(account: &Account, device: &Device, person: PersonId) -> FleetRecord {
    let identity = account.keys().public_keys().identity;
    FleetRecord::IssuedInvite(IssuedInvite {
        person_id: person,
        invite: Invite {
            inviter_identity: KeyId::of_signing_key(KeyRole::AccountIdentity, &identity),
            address: PairingAddress::new(device.enrolment.endpoint_id(), None).expect("address"),
            invite_id: [person[0]; 16],
            expires_at: 1_800_000_000,
            inviter_name: "Someone".to_owned(),
        },
        opened_by: None,
    })
}

/// Past the most entries about People an account may hold, only the invite
/// of someone new is refused: what is written about those it has, and the
/// end of one, still goes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_full_account_refuses_only_the_invite_of_someone_new() {
    let net = FakeNet::default();
    let account = Account::new();
    let da = account.device();
    let (a, _, _) = one_device_fleet(&net, &account, &da).await;
    let write = |record| a.service.write_fleet(record);

    let most = u8::try_from(MAX_PEOPLE_ENTRIES / ENTRIES_PER_PERSON).expect("fits a byte");
    for n in 0..most {
        write(invite_to(&account, &da, [n; PERSON_ID_BYTES]))
            .await
            .expect("invited");
    }
    let full = Err(VerbError::AccountFull(AccountFull::People));
    until("the account to have the most People it may", || {
        a.service.account_status().room_for_person() == full
    })
    .await;
    assert_eq!(
        write(invite_to(&account, &da, [most; PERSON_ID_BYTES])).await,
        full
    );
    assert_eq!(
        write(invite_to(&account, &da, [0; PERSON_ID_BYTES])).await,
        Ok(())
    );
    let removals = PersonRemoved::sign(&account.keys(), &[1; PERSON_ID_BYTES], &BTreeSet::new());
    for removal in removals {
        assert_eq!(write(FleetRecord::PersonRemoved(removal)).await, Ok(()));
    }
}

/// Longer than any test here runs: no read waits this out.
const NEVER: Duration = Duration::from_secs(600);

/// Starts b again as `tuned`, with long-run reads of the account so far
/// apart that none comes only because of the clock, and waits for its first.
async fn restart_b_reading_seldom(p: &mut Pair, tuned: Tunables) {
    p.b.service.shutdown().await;
    p.b = p.b.relaunch_tuned(Tunables {
        fleet_read_interval: NEVER,
        safety_tick: NEVER,
        ..tuned
    });
    p.b.service.set_desired(Vec::new()).await.expect("desired");
    p.b.service
        .set_account(Some(config(&p.account, &p.key, p.fleet)))
        .await
        .expect("account");
    until("b to read the account", || {
        p.b.service.account_status().last_read_ms.is_some()
    })
    .await;
}

/// Has a write to the account, and gives whether b's own store holds what it
/// wrote.
async fn a_writes(net: &FakeNet, p: &Pair) -> impl Fn() -> bool + use<> {
    let before = net.hashes_by(p.fleet, p.da.author);
    enrol(&p.a, &p.da).await;
    let written = (net.hashes_by(p.fleet, p.da.author).into_iter())
        .find(|hash| !before.contains(hash))
        .expect("a new entry");
    let (net, b) = (net.clone(), NodeId(p.db.enrolment.endpoint_id()));
    move || net.holds(b, written)
}

/// The device that wrote an entry may go off at any moment, so one that
/// arrives just after a read is fetched without waiting out the time between
/// two reads.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_entry_that_arrives_just_after_a_read_is_fetched_at_once() {
    let net = FakeNet::default();
    let mut p = pair(&net, tunables()).await;
    restart_b_reading_seldom(&mut p, tunables()).await;
    let b_has_it = a_writes(&net, &p).await;
    until("b to fetch what a wrote", b_has_it).await;
}

/// However much is written, once the reads that may follow one another are
/// spent the next waits for its time.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn once_the_burst_of_reads_is_spent_the_next_waits() {
    let net = FakeNet::default();
    let mut p = pair(&net, tunables()).await;
    let one_read = Tunables {
        fleet_read_burst: 1,
        ..tunables()
    };
    restart_b_reading_seldom(&mut p, one_read).await;
    let b_has_it = a_writes(&net, &p).await;
    tokio::time::sleep(SETTLE).await;
    assert!(!b_has_it(), "read again with no read left");
}
