//! The lifecycle end to end over the fake network: create, publish, join,
//! merge, turn off, remove.

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use common::index::KEYFILE_KEY;
use common::{
    Account, FakeNet, Peer, SETTLE, cut_short_by_the_background, pair, syncing, tunables, until,
    vault, wanted,
};
use keys_account::vault_head::{VAULT_COPY_KEY, VAULT_HEAD_KEY};
use keys_account::{VaultHead, sign_vault_head};
use keys_sync::state_file::{
    Loaded, MAX_VAULTS, PersistedState, Proof, STATE_FILE_NAME, UNREADABLE_FILE_NAME, VaultRecord,
    load, store,
};
use keys_sync::{
    ContentHash, KeyError, MergeStatus, NodeId, NodePhase, NodeProblem, Phase, PublishStatus,
    Removal, RoundEnd, SyncHint, SyncProblem, Tunables, VaultId, VaultSyncStatus, VaultSyncWanted,
    VerbError, WaitReason,
};

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_devices_pair_and_converge() {
    let net = FakeNet::default();
    let account = Account::new();
    let (da, db) = (account.device(), account.device());
    let (a, b) = (Peer::start(&net, &da), Peer::start(&net, &db));
    for p in [&a, &b] {
        p.service.set_roster(account.roster(&[&da, &db]));
        p.service.set_desired(Vec::new()).await.expect("desired");
    }
    let v = vault("v");
    a.files.set(&v, b"one");
    let engine_a = a.unlock(&v).await;
    let doc = a.service.create_doc(v.clone()).await.expect("create");
    // A document this device created publishes at once.
    a.offers(doc, b"one").await;

    let ticket = a.service.share_ticket(v.clone()).await.expect("ticket");
    b.files.set(&v, b"b's own");
    let engine_b = b.unlock(&v).await;
    let joined = b.service.join(v.clone(), ticket).await.expect("join");
    assert_eq!(joined, doc);
    until("b to merge a's copy", || engine_b.ingest_count() == 1).await;
    assert_eq!(b.files.get(&v).as_deref(), Some(&b"one"[..]));
    // b's merged file is a's copy, and b publishes it as its own, which a
    // merges to no change.
    b.offers(doc, b"one").await;
    until("b to be current", || {
        b.status(&v).publish == PublishStatus::Current
    })
    .await;
    until("a to merge b's copy of its own", || {
        engine_a.ingest_count() == 1
    })
    .await;
    assert_eq!(a.files.get(&v).as_deref(), Some(&b"one"[..]));

    engine_b.save(b"two");
    b.offers(doc, b"two").await;
    until("a to merge b's copy", || engine_a.ingest_count() == 2).await;
    assert_eq!(a.files.get(&v).as_deref(), Some(&b"two"[..]));
    tokio::time::sleep(SETTLE).await;
    // Neither merges its own copy back, nor merges the same head twice.
    assert_eq!(engine_a.ingest_count(), 2);
    assert_eq!(engine_b.ingest_count(), 1);
    assert_eq!(a.status(&v).merge, MergeStatus::UpToDate);
    assert!(a.status(&v).problems.is_empty(), "{:?}", a.status(&v));
    assert!(b.status(&v).problems.is_empty(), "{:?}", b.status(&v));
}

/// A state file that lists a vault's peers as forgotten, and when each was
/// last seen, as the core once wrote them, still opens and keeps both lists
/// as they were; and a peer in the forgotten list syncs as any other.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_peer_in_an_earlier_forgotten_list_syncs_as_any_other() {
    let net = FakeNet::default();
    let account = Account::new();
    let (da, db) = (account.device(), account.device());
    let (a, b) = (Peer::start(&net, &da), Peer::start(&net, &db));
    for p in [&a, &b] {
        p.service.set_roster(account.roster(&[&da, &db]));
        p.service.set_desired(Vec::new()).await.expect("desired");
    }
    let v = vault("v");
    a.files.set(&v, b"one");
    let engine_a = a.unlock(&v).await;
    let doc = a.service.create_doc(v.clone()).await.expect("create");
    a.offers(doc, b"one").await;
    let ticket = a.service.share_ticket(v.clone()).await.expect("ticket");
    b.files.set(&v, b"b's own");
    let engine_b = b.unlock(&v).await;
    b.service.join(v.clone(), ticket).await.expect("join");
    until("b to merge a's copy", || engine_b.ingest_count() == 1).await;
    let a_node = a.node().expect("a's node");

    b.service.shutdown().await;
    let Loaded::Read(mut state) = load(&b.state_dir()) else {
        panic!("b's state file");
    };
    let record = state.vaults.get_mut(&v).expect("b's record of the vault");
    assert_eq!(record.doc, Some(doc));
    let other = NodeId([9; 32]);
    record.forgotten.insert(a_node);
    record.last_seen.insert(a_node, 1);
    record.last_seen.insert(other, 2);
    let (forgotten, last_seen) = (record.forgotten.clone(), record.last_seen.clone());
    let written = state.encode();
    assert_eq!(PersistedState::decode(&written).as_ref(), Ok(&state));
    store(&b.state_dir(), &written).expect("store");

    let b = b.relaunch();
    b.service.set_roster(account.roster(&[&da, &db]));
    b.service
        .set_desired(vec![wanted(&v, Some(doc))])
        .await
        .expect("desired");
    let engine_b = b.unlock(&v).await;
    b.running(&v).await;
    // a reaches b, and a round between them succeeds: what once took a
    // peer back out of the forgotten list and noted when it was seen.
    net.connects(a_node, doc);
    net.round_ended(b.node().expect("b's node"), doc, a_node, RoundEnd::Synced);
    until("b to see a connected", || match b.status(&v).phase {
        Phase::Running { peers } => peers.iter().any(|p| p.node == a_node && p.connected),
        _ => false,
    })
    .await;
    engine_a.save(b"two");
    a.offers(doc, b"two").await;
    until("b to merge a's copy", || {
        b.files.get(&v).as_deref() == Some(&b"two"[..])
    })
    .await;
    assert!(engine_b.ingest_count() >= 1);
    assert!(b.status(&v).problems.is_empty(), "{:?}", b.status(&v));

    b.service.shutdown().await;
    let Loaded::Read(after) = load(&b.state_dir()) else {
        panic!("b's state file");
    };
    let record = after.vaults.get(&v).expect("b's record of the vault");
    assert_eq!(record.doc, Some(doc));
    assert_eq!(record.forgotten, forgotten);
    assert_eq!(record.last_seen, last_seen);
}

/// A client killed between `join` and recording the document it returned
/// finds the document with `doc_of` once relaunched: `join` returns only
/// once the core's record of it is on disk, and `doc_of` answers before
/// any list.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_joined_document_the_client_never_recorded_is_found_after_a_relaunch() {
    let net = FakeNet::default();
    let account = Account::new();
    let (da, db) = (account.device(), account.device());
    let (a, b) = (Peer::start(&net, &da), Peer::start(&net, &db));
    for p in [&a, &b] {
        p.service.set_roster(account.roster(&[&da, &db]));
        p.service.set_desired(Vec::new()).await.expect("desired");
    }
    let v = vault("v");
    let doc = a.service.create_doc(v.clone()).await.expect("create");
    let ticket = a.service.share_ticket(v.clone()).await.expect("ticket");
    assert_eq!(b.service.join(v.clone(), ticket).await, Ok(doc));
    // On disk as it returns, with nothing more asked of the core.
    let Loaded::Read(state) = load(&b.state_dir()) else {
        panic!("b's state file");
    };
    assert_eq!(state.vaults.get(&v).and_then(|r| r.doc), Some(doc));
    assert_eq!(b.service.doc_of(v.clone()).await, Ok(Some(doc)));

    // Relaunched without recording it: asked before any list.
    b.service.shutdown().await;
    let b = b.relaunch();
    b.service.set_roster(account.roster(&[&da, &db]));
    assert_eq!(b.service.doc_of(v.clone()).await, Ok(Some(doc)));
    b.service
        .set_desired(vec![wanted(&v, Some(doc))])
        .await
        .expect("desired");
    b.running(&v).await;

    // A vault being let go of is kept on no document, though its record
    // stays until the document goes (the node is down, so it can't yet).
    b.service.hint(SyncHint::AppBackground);
    until("the vault to wait", || {
        matches!(b.status(&v).phase, Phase::Waiting { .. })
    })
    .await;
    assert_eq!(b.service.remove(v.clone()).await, Ok(Removal::Pending));
    assert_eq!(b.service.doc_of(v.clone()).await, Ok(None));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn off_leaves_the_doc_and_on_reopens_it() {
    let net = FakeNet::default();
    let account = Account::new();
    let da = account.device();
    let a = Peer::start(&net, &da);
    a.service.set_roster(account.roster(&[&da]));
    let v = vault("v");
    a.service.set_desired(Vec::new()).await.expect("desired");
    let doc = a.service.create_doc(v.clone()).await.expect("create");
    a.service
        .set_desired(vec![wanted(&v, Some(doc))])
        .await
        .expect("desired");
    a.running(&v).await;
    let node = a.node().expect("bound");

    a.service
        .set_desired(vec![VaultSyncWanted {
            enabled: false,
            fleet_vault: None,
            ..wanted(&v, Some(doc))
        }])
        .await
        .expect("desired");
    until("the vault to stop", || a.status(&v).phase == Phase::Off).await;
    assert!(!net.is_open(node, doc));
    // Off keeps the doc.
    assert!(net.in_store(node, doc));

    a.service
        .set_desired(vec![wanted(&v, Some(doc))])
        .await
        .expect("desired");
    a.running(&v).await;
    assert!(net.is_open(node, doc));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn remove_deletes_the_doc_and_the_record() {
    let net = FakeNet::default();
    let account = Account::new();
    let da = account.device();
    let a = Peer::start(&net, &da);
    a.service.set_roster(account.roster(&[&da]));
    let v = vault("v");
    a.files.set(&v, b"one");
    let _engine = a.unlock(&v).await;
    a.service.set_desired(Vec::new()).await.expect("desired");
    let doc = a.service.create_doc(v.clone()).await.expect("create");
    a.offers(doc, b"one").await;
    let node = a.node().expect("bound");

    assert_eq!(a.service.remove(v.clone()).await, Ok(Removal::Done));
    assert!(!net.in_store(node, doc));
    assert_eq!(net.entries_by(doc, da.author), 0);
    assert_eq!(a.status(&v).phase, Phase::Off);
    until("the record to go from the state file", || {
        matches!(
            keys_sync::state_file::load(&a.state_dir()),
            keys_sync::state_file::Loaded::Read(state)
                if state.vaults.is_empty() && state.tombstones.is_empty()
        )
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn orphaned_docs_are_only_those_nothing_names() {
    let net = FakeNet::default();
    let account = Account::new();
    let da = account.device();
    let a = Peer::start(&net, &da);
    let v = vault("v");
    a.service.set_desired(Vec::new()).await.expect("desired");
    let doc = a.service.create_doc(v.clone()).await.expect("create");
    let node = a.node().expect("bound");
    let stray = net.new_doc();
    net.store(node, stray);
    assert_eq!(a.service.orphaned_docs().await, Ok(vec![stray]));
    a.service
        .set_desired(vec![wanted(&v, Some(doc))])
        .await
        .expect("desired");
    assert_eq!(a.service.orphaned_docs().await, Ok(vec![stray]));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn background_suspends_and_foreground_resumes() {
    let net = FakeNet::default();
    let account = Account::new();
    let da = account.device();
    let a = Peer::start(&net, &da);
    let v = vault("v");
    a.service.set_desired(Vec::new()).await.expect("desired");
    let doc = a.service.create_doc(v.clone()).await.expect("create");
    a.service
        .set_desired(vec![wanted(&v, Some(doc))])
        .await
        .expect("desired");
    a.running(&v).await;
    a.service.hint(SyncHint::AppBackground);
    until("the vault to wait", || {
        matches!(a.status(&v).phase, Phase::Waiting { .. })
    })
    .await;
    assert!(a.node().is_none());
    a.service.hint(SyncHint::AppForeground);
    a.running(&v).await;
}

/// A read or open of the account's document begun before the app went to
/// the background, and ending because that node was shut down, says nothing
/// of the node now: the node stays down until the foreground.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_account_call_cut_short_by_the_background_binds_nothing() {
    let net = FakeNet::default();
    let p = pair(&net, tunables()).await;
    let faults = p.b.faults();
    cut_short_by_the_background(&p.b, &faults.hang_list_all, None, "a read").await;
    let fleet = Some((&net, p.fleet));
    cut_short_by_the_background(&p.b, &faults.hang_open, fleet, "an open").await;
}

/// A create or join that finishes on a node since replaced, the core
/// reports the document as before, and the vault opens it on the node bound
/// now, or on the next one if none is: it never runs on a document the
/// node it syncs through hasn't opened. Both orders, for a document made
/// and for one joined by its ticket.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_pairing_that_finishes_on_a_replaced_node_opens_on_the_next() {
    for (join, bound_first) in [(false, false), (false, true), (true, false), (true, true)] {
        pairing_finishes_on_a_replaced_node(join, bound_first).await;
    }
}

async fn pairing_finishes_on_a_replaced_node(join: bool, bound_first: bool) {
    let net = FakeNet::default();
    // The account's own document keeps a node wanted across a foreground.
    let p = pair(&net, tunables()).await;
    let (a, b) = (&p.a, &p.b);
    let v = vault("v");
    let ticket = if join {
        a.files.set(&v, b"one");
        let _engine = a.unlock(&v).await;
        let doc = a.service.create_doc(v.clone()).await.expect("create");
        a.service
            .set_desired(vec![wanted(&v, Some(doc))])
            .await
            .expect("desired");
        a.offers(doc, b"one").await;
        Some(a.service.share_ticket(v.clone()).await.expect("ticket"))
    } else {
        None
    };
    let case = format!("join {join}, bound first {bound_first}");
    b.faults().hang_pairing.store(true, Ordering::SeqCst);
    let service = Arc::clone(&b.service);
    let paired = v.clone();
    let pairing = tokio::spawn(async move {
        match ticket {
            Some(ticket) => service.join(paired, ticket).await,
            None => service.create_doc(paired).await,
        }
    });
    // The pairing is under way on the node bound now.
    tokio::time::sleep(SETTLE).await;
    b.service.hint(SyncHint::AppBackground);
    until("the node to be shut down", || b.node().is_none()).await;
    if bound_first {
        b.service.hint(SyncHint::AppForeground);
        until("the node to bind again", || b.node().is_some()).await;
    }
    // It finishes on the node shut down, as one nearly done when the
    // shutdown began can.
    b.faults().hang_pairing.store(false, Ordering::SeqCst);
    let doc = pairing.await.expect("task").expect(&case);
    b.service
        .set_desired(vec![wanted(&v, Some(doc))])
        .await
        .expect("desired");
    if !bound_first {
        b.service.hint(SyncHint::AppForeground);
    }
    until("the node to be bound", || b.node().is_some()).await;
    let node = b.node().expect("bound");
    until(
        &format!("{case}: the node bound now to open the document"),
        || net.opens(node, doc) > 0 && net.is_open(node, doc),
    )
    .await;
    b.running(&v).await;
}

// ---- regressions -----------------------------------------------------------

/// A node that failed to bind, with nothing left that needs it, sits still
/// rather than waking over and over.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unneeded_waiting_node_sits_still() {
    let net = FakeNet::default();
    let account = Account::new();
    let da = account.device();
    let a = Peer::start(&net, &da);
    a.faults().offline.store(true, Ordering::SeqCst);
    a.service.set_desired(Vec::new()).await.expect("desired");
    let refused = a.service.create_doc(vault("v")).await;
    assert_eq!(
        refused,
        Err(VerbError::NodeUnavailable(WaitReason::Offline))
    );
    // Past every retry time.
    tokio::time::sleep(SETTLE).await;
    let before = a.observer.changes.load(Ordering::SeqCst);
    tokio::time::sleep(SETTLE).await;
    let after = a.observer.changes.load(Ordering::SeqCst);
    assert!(
        after - before <= 1,
        "{} status changes while idle",
        after - before
    );
}

/// A list that leaves out the document create returned (sent before the
/// client recorded it) doesn't cost the creator its right to publish.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_list_without_the_doc_keeps_the_creators_standing() {
    let net = FakeNet::default();
    let account = Account::new();
    let da = account.device();
    let a = Peer::start(&net, &da);
    a.service.set_roster(account.roster(&[&da]));
    let v = vault("v");
    a.files.set(&v, b"one");
    let engine = a.unlock(&v).await;
    a.service.set_desired(Vec::new()).await.expect("desired");
    let doc = a.service.create_doc(v.clone()).await.expect("create");
    a.offers(doc, b"one").await;
    a.service
        .set_desired(vec![wanted(&v, None)])
        .await
        .expect("desired");
    until("the vault to stop", || a.status(&v).phase == Phase::Off).await;
    a.service
        .set_desired(vec![wanted(&v, Some(doc))])
        .await
        .expect("desired");
    a.running(&v).await;
    engine.save(b"two");
    a.offers(doc, b"two").await;
}

/// A head that arrives before its copy, round after round, costs nothing
/// from its device's derive budget.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_head_before_its_copy_costs_no_budget() {
    let net = FakeNet::default();
    let account = Account::new();
    let (da, other) = (account.device(), account.device());
    let a = Peer::start(&net, &da);
    a.service.set_roster(account.roster(&[&da, &other]));
    let v = vault("v");
    let engine = a.unlock(&v).await;
    a.service.set_desired(Vec::new()).await.expect("desired");
    let doc = a.service.create_doc(v.clone()).await.expect("create");
    let copy = b"theirs".to_vec();
    let head = sign_vault_head(
        other.keys.sync_keys(),
        &doc.0,
        1,
        VaultHead {
            content_hash: ContentHash::of(&copy).0,
            size: copy.len() as u64,
        },
    );
    net.write(doc, other.author, VAULT_HEAD_KEY, head);
    let burst = common::tunables().derive_burst;
    for _ in 0..burst * 3 {
        a.service.hint(SyncHint::FileMayHaveChanged(v.clone()));
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert!(a.status(&v).problems.is_empty(), "{:?}", a.status(&v));
    // Nor is a copy not yet offered asked for.
    assert_eq!(net.fetches_of(ContentHash::of(&copy)), Vec::<u64>::new());
    net.write(doc, other.author, VAULT_COPY_KEY, copy);
    until("the merge", || engine.ingest_count() == 1).await;
}

/// Every device's copy is merged, however many there are per round.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_device_is_merged_past_the_per_round_cap() {
    let net = FakeNet::default();
    let account = Account::new();
    let da = account.device();
    let others: Vec<_> = (0..3).map(|_| account.device()).collect();
    let a = Peer::start_tuned(
        &net,
        &da,
        Tunables {
            max_copies_per_round: 1,
            ..common::tunables()
        },
    );
    a.service.set_roster(account.roster(&[&da]));
    let v = vault("v");
    let engine = a.unlock(&v).await;
    engine.script(|_| Ok(keys_sync::IngestOutcome::NoChange));
    a.service.set_desired(Vec::new()).await.expect("desired");
    let doc = a.service.create_doc(v.clone()).await.expect("create");
    for (i, other) in others.iter().enumerate() {
        net.publish_as(other, doc, 1, format!("copy {i}").as_bytes());
    }
    tokio::time::sleep(SETTLE).await;
    // Every copy is there before any of them can be read.
    let rounds = net.lists();
    let mut members: Vec<_> = others.iter().collect();
    members.push(&da);
    a.service.set_roster(account.roster(&members));
    until("every copy to merge", || {
        engine.ingest_count() == others.len()
    })
    .await;
    // One round per copy.
    assert!(net.lists() - rounds >= others.len());
}

/// A join refused because another vault holds the document leaves that
/// vault's session alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_join_leaves_the_holders_session_alone() {
    let net = FakeNet::default();
    let account = Account::new();
    let da = account.device();
    let a = Peer::start(&net, &da);
    let (v, w) = (vault("v"), vault("w"));
    a.service.set_desired(Vec::new()).await.expect("desired");
    let doc = a.service.create_doc(v.clone()).await.expect("create");
    a.running(&v).await;
    let node = a.node().expect("bound");
    let ticket = a.service.share_ticket(v.clone()).await.expect("ticket");
    assert_eq!(a.service.join(w, ticket).await, Err(VerbError::DocInUse));
    tokio::time::sleep(SETTLE).await;
    assert!(net.is_open(node, doc));
    assert!(matches!(a.status(&v).phase, Phase::Running { .. }));
}

/// A pairing whose caller gave up lets its document go, rather than taking
/// the vault over unrecorded.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_abandoned_join_lets_its_doc_go() {
    let net = FakeNet::default();
    let account = Account::new();
    let da = account.device();
    let a = Peer::start(&net, &da);
    let v = vault("v");
    a.service.set_desired(Vec::new()).await.expect("desired");
    let doc = net.new_doc();
    a.faults().hang_pairing.store(true, Ordering::SeqCst);
    let join = a.service.join(v.clone(), common::ticket_for(doc));
    assert!(tokio::time::timeout(SETTLE, join).await.is_err());
    a.faults().hang_pairing.store(false, Ordering::SeqCst);
    tokio::time::sleep(SETTLE).await;
    let node = a.node().expect("bound");
    assert!(!net.is_open(node, doc));
    assert_eq!(a.status(&v).phase, Phase::Off);
    assert_eq!(a.service.orphaned_docs().await, Ok(vec![doc]));
}

/// A vault removed while a create for it runs gets no document: the one
/// made is deleted.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_removal_during_a_create_lets_its_doc_go() {
    let net = FakeNet::default();
    let account = Account::new();
    let da = account.device();
    let a = Peer::start(&net, &da);
    let v = vault("v");
    a.service.set_desired(Vec::new()).await.expect("desired");
    a.faults().hang_pairing.store(true, Ordering::SeqCst);
    let service = Arc::clone(&a.service);
    let creating = v.clone();
    let create = tokio::spawn(async move { service.create_doc(creating).await });
    until("the node to bind", || a.node().is_some()).await;
    assert_eq!(a.service.remove(v.clone()).await, Ok(Removal::Done));
    a.faults().hang_pairing.store(false, Ordering::SeqCst);
    assert_eq!(create.await.expect("create"), Err(VerbError::Superseded));
    until("the document to go", || net.drops_started().len() == 1).await;
    tokio::time::sleep(SETTLE).await;
    assert_eq!(a.status(&v).phase, Phase::Off);
    assert_eq!(a.service.orphaned_docs().await, Ok(Vec::new()));
}

/// A state file that doesn't parse is moved aside whole, not written over,
/// and said so.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_malformed_state_file_is_set_aside_and_reported() {
    let net = FakeNet::default();
    let account = Account::new();
    let da = account.device();
    let a = Peer::start(&net, &da);
    let v = vault("v");
    a.service.set_desired(Vec::new()).await.expect("desired");
    let doc = a.service.create_doc(v.clone()).await.expect("create");
    a.service.shutdown().await;
    let path = a.state_dir().join(STATE_FILE_NAME);
    let mut bytes = std::fs::read(&path).expect("state");
    bytes.push(0);
    std::fs::write(&path, &bytes).expect("corrupt");

    let again = a.relaunch();
    until("the problem to show", || {
        again
            .service
            .node_status()
            .problems
            .contains(&NodeProblem::StateFileUnreadable)
    })
    .await;
    again
        .service
        .set_desired(vec![wanted(&v, Some(doc))])
        .await
        .expect("desired");
    until("a new state file", || {
        matches!(load(&again.state_dir()), Loaded::Read(_))
    })
    .await;
    let aside = std::fs::read(again.state_dir().join(UNREADABLE_FILE_NAME)).expect("aside");
    assert_eq!(aside, bytes);
}

/// A state file that is there but can't be read is waited for, and never
/// written over: once it reads, what it held still holds.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unreadable_state_file_is_waited_for_not_written_over() {
    use std::os::unix::fs::PermissionsExt;
    let net = FakeNet::default();
    let account = Account::new();
    let da = account.device();
    let a = Peer::start(&net, &da);
    a.service.set_roster(account.roster(&[&da]));
    let v = vault("v");
    a.files.set(&v, b"one");
    let _engine = a.unlock(&v).await;
    a.service.set_desired(Vec::new()).await.expect("desired");
    let doc = a.service.create_doc(v.clone()).await.expect("create");
    a.offers(doc, b"one").await;
    a.service.shutdown().await;
    let path = a.state_dir().join(STATE_FILE_NAME);
    let before = std::fs::read(&path).expect("state");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000)).expect("chmod");

    let again = a.relaunch();
    until("the node to wait for the state", || {
        matches!(
            again.service.node_status().phase,
            NodePhase::Waiting {
                reason: WaitReason::StateUnavailable,
                ..
            }
        )
    })
    .await;
    assert_eq!(
        again.service.create_doc(vault("w")).await,
        Err(VerbError::NodeUnavailable(WaitReason::StateUnavailable))
    );
    again.service.set_roster(account.roster(&[&da]));
    let service = Arc::clone(&again.service);
    let list = vec![wanted(&v, Some(doc))];
    let wanting = tokio::spawn(async move { service.set_desired(list).await });
    tokio::time::sleep(SETTLE).await;
    assert!(!wanting.is_finished());
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    assert_eq!(std::fs::read(&path).expect("state"), before);
    again.service.hint(SyncHint::ScreenUnlocked);
    assert_eq!(wanting.await.expect("desired"), Ok(()));
    let engine = again.unlock(&v).await;
    again.running(&v).await;
    // The creator kept its standing: it publishes at once.
    engine.save(b"two");
    again.offers(doc, b"two").await;
}

/// A join of the document the vault already runs, abandoned by its caller,
/// leaves that document running.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_abandoned_join_of_the_vaults_own_doc_keeps_it_open() {
    let net = FakeNet::default();
    let account = Account::new();
    let da = account.device();
    let a = Peer::start(&net, &da);
    let v = vault("v");
    a.service.set_desired(Vec::new()).await.expect("desired");
    let doc = a.service.create_doc(v.clone()).await.expect("create");
    a.running(&v).await;
    let node = a.node().expect("bound");
    a.faults().hang_pairing.store(true, Ordering::SeqCst);
    let join = a.service.join(v.clone(), common::ticket_for(doc));
    assert!(tokio::time::timeout(SETTLE, join).await.is_err());
    a.faults().hang_pairing.store(false, Ordering::SeqCst);
    tokio::time::sleep(SETTLE * 2).await;
    assert!(matches!(a.status(&v).phase, Phase::Running { .. }));
    assert!(net.is_open(node, doc));
}

/// One create or join per vault at a time: a second while the first runs
/// is refused, and either ending (done or failed) lets the next one in.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_vault_pairs_one_at_a_time() {
    let net = FakeNet::default();
    let account = Account::new();
    let da = account.device();
    let a = Peer::start(&net, &da);
    let v = vault("v");
    a.service.set_desired(Vec::new()).await.expect("desired");
    let doc = net.new_doc();
    a.faults().hang_pairing.store(true, Ordering::SeqCst);
    let service = Arc::clone(&a.service);
    let joining = v.clone();
    let first = tokio::spawn(async move { service.join(joining, common::ticket_for(doc)).await });
    until("the node to bind", || a.node().is_some()).await;
    tokio::time::sleep(SETTLE).await;
    assert_eq!(
        a.service.join(v.clone(), common::ticket_for(doc)).await,
        Err(VerbError::PairingInFlight)
    );
    assert_eq!(
        a.service.create_doc(v.clone()).await,
        Err(VerbError::PairingInFlight)
    );
    a.faults().hang_pairing.store(false, Ordering::SeqCst);
    assert_eq!(first.await.expect("join"), Ok(doc));
    a.running(&v).await;
    assert!(net.is_open(a.node().expect("bound"), doc));
    // A failed pairing ends too.
    let w = vault("w");
    assert!(matches!(
        a.service.join(w.clone(), "not a ticket".into()).await,
        Err(VerbError::Transport(_))
    ));
    assert!(a.service.create_doc(w).await.is_ok());
}

/// At the record cap, the first list after a launch keeps the records of
/// the vaults it wants: only one it doesn't want makes way.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn at_the_cap_a_new_list_keeps_the_records_it_wants() {
    let net = FakeNet::default();
    let account = Account::new();
    let da = account.device();
    let a = Peer::start(&net, &da);
    a.service.set_desired(Vec::new()).await.expect("desired");
    a.service.shutdown().await;
    let doc = |n: usize| {
        let mut id = [0u8; 32];
        id[..8].copy_from_slice(&(n as u64).to_be_bytes());
        id[31] = 1;
        keys_sync::DocId(id)
    };
    let name = |n: usize| vault(&format!("v{n:03}"));
    let mut state = PersistedState::default();
    for n in 0..MAX_VAULTS {
        state.vaults.insert(
            name(n),
            VaultRecord {
                doc: Some(doc(n)),
                proof: Proof::Proved,
                ..VaultRecord::default()
            },
        );
    }
    store(&a.state_dir(), &state.encode()).expect("store");
    let again = a.relaunch();
    // A new vault first, then every old one but the last, all turned off.
    let fresh = vault("zzz-new");
    let mut list = vec![wanted(&fresh, Some(doc(MAX_VAULTS)))];
    for n in 0..MAX_VAULTS - 1 {
        list.push(VaultSyncWanted {
            enabled: false,
            fleet_vault: None,
            ..wanted(&name(n), Some(doc(n)))
        });
    }
    again.service.set_desired(list).await.expect("desired");
    again.service.shutdown().await;
    let Loaded::Read(after) = load(&again.state_dir()) else {
        panic!("the state file");
    };
    for n in 0..MAX_VAULTS - 1 {
        assert!(
            after
                .vaults
                .get(&name(n))
                .is_some_and(|r| r.proof == Proof::Proved),
            "{n}"
        );
    }
    assert!(!after.vaults.contains_key(&name(MAX_VAULTS - 1)));
    assert!(after.vaults.contains_key(&fresh));
}

/// A pairing refused for want of a node ends with its refusal: the vault
/// pairs once the node is back.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_pairing_refused_for_want_of_a_node_ends() {
    let net = FakeNet::default();
    let account = Account::new();
    let da = account.device();
    let a = Peer::start(&net, &da);
    let v = vault("v");
    a.faults().offline.store(true, Ordering::SeqCst);
    a.service.set_desired(Vec::new()).await.expect("desired");
    for _ in 0..2 {
        assert_eq!(
            a.service.create_doc(v.clone()).await,
            Err(VerbError::NodeUnavailable(WaitReason::Offline))
        );
    }
    a.faults().offline.store(false, Ordering::SeqCst);
    // Past every retry time.
    tokio::time::sleep(SETTLE).await;
    assert!(a.service.create_doc(v).await.is_ok());
}

/// At the record cap, a vault the engine reports on before the client's
/// first list takes no other vault's record: none is known to be spare.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn at_the_cap_a_vouch_before_any_list_takes_no_record() {
    let net = FakeNet::default();
    let account = Account::new();
    let da = account.device();
    let a = Peer::start(&net, &da);
    a.service.set_desired(Vec::new()).await.expect("desired");
    a.service.shutdown().await;
    let mut state = PersistedState::default();
    for n in 0..MAX_VAULTS {
        state
            .vaults
            .insert(vault(&format!("v{n:03}")), VaultRecord::default());
    }
    store(&a.state_dir(), &state.encode()).expect("store");
    let again = a.relaunch();
    let stranger = vault("stranger");
    again.files.set(&stranger, b"its file");
    let _engine = again.unlock(&stranger).await;
    tokio::time::sleep(SETTLE).await;
    again.service.shutdown().await;
    let Loaded::Read(after) = load(&again.state_dir()) else {
        panic!("the state file");
    };
    assert_eq!(after.vaults.len(), MAX_VAULTS);
    assert!(!after.vaults.contains_key(&stranger));
}

/// A vault that opens with its password alone is given no document, joined
/// to none and shared with no one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_vault_without_a_keyfile_gets_no_document_and_no_ticket() {
    let net = FakeNet::default();
    let p = pair(&net, tunables()).await;
    let shared = vault("shared");
    syncing(&p, &shared, None).await;
    let ticket = p.a.service.share_ticket(shared.clone()).await;
    let ticket = ticket.expect("a vault with a keyfile is shared");
    let docs_made = net.docs_made();

    p.a.keys.set_keyfile_key(None);
    p.b.keys.set_keyfile_key(None);
    let v = vault("v");
    assert_eq!(
        p.a.service.create_doc(v.clone()).await,
        Err(VerbError::KeyfileRequired)
    );
    assert_eq!(
        p.b.service.join(v.clone(), ticket).await,
        Err(VerbError::KeyfileRequired)
    );
    assert_eq!(
        p.a.service.share_ticket(shared).await,
        Err(VerbError::KeyfileRequired)
    );
    assert_eq!(net.docs_made(), docs_made);
    assert_eq!(p.a.service.doc_of(v.clone()).await, Ok(None));

    // The refusal ends the pairing: with a keyfile, asking again works.
    p.a.keys.set_keyfile_key(Some(KEYFILE_KEY));
    p.a.service.create_doc(v).await.expect("create");
}

/// A synced vault that loses its keyfile publishes nothing more until it
/// has one again, and still merges what reaches it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_vault_that_lost_its_keyfile_publishes_nothing_until_it_has_one() {
    let net = FakeNet::default();
    let p = pair(&net, tunables()).await;
    let v = vault("v");
    let doc = syncing(&p, &v, None).await;
    let engine_a = p.a.unlock(&v).await;
    let engine_b = p.b.unlock(&v).await;

    p.a.keys.set_keyfile_key(None);
    engine_a.save(b"password alone");
    until("the vault to need a keyfile", || {
        p.a.status(&v).publish == PublishStatus::KeyfileRequired
    })
    .await;
    engine_b.save(b"from b");
    p.b.offers(doc, b"from b").await;
    until("a to merge b's copy", || {
        p.a.files.get(&v).as_deref() == Some(&b"from b"[..])
    })
    .await;
    engine_a.save(b"password alone, again");
    tokio::time::sleep(SETTLE).await;
    assert_eq!(p.a.status(&v).publish, PublishStatus::KeyfileRequired);
    for unpublished in [&b"password alone"[..], b"password alone, again"] {
        assert!(
            !net.hashes_by(doc, p.da.author)
                .contains(&ContentHash::of(unpublished))
        );
    }

    p.a.keys.set_keyfile_key(Some(KEYFILE_KEY));
    engine_a.save(b"keyed again");
    p.a.offers(doc, b"keyed again").await;
}

/// A publish that finds the vault's keyfile doesn't hide that a merge can't
/// have the vault's key.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_publish_leaves_a_merges_missing_key_reported() {
    let net = FakeNet::default();
    let p = pair(&net, tunables()).await;
    let v = vault("v");
    let doc = syncing(&p, &v, None).await;
    let engine_a = p.a.unlock(&v).await;
    let engine_b = p.b.unlock(&v).await;
    let missing =
        |status: &VaultSyncStatus| status.problems.contains(&SyncProblem::VaultKeyUnavailable);

    *p.a.keys.vault_key_refused.lock().expect("lock") = Some(KeyError::NotFound);
    engine_b.save(b"from b");
    until("a to miss the vault's key", || missing(&p.a.status(&v))).await;

    let hidden = Arc::new(AtomicBool::new(false));
    p.a.observer.on_change({
        let (service, v, hidden) = (Arc::clone(&p.a.service), v.clone(), Arc::clone(&hidden));
        move || {
            if !missing(&service.status(&v)) {
                hidden.store(true, Ordering::SeqCst);
            }
        }
    });
    engine_a.save(b"from a");
    p.a.offers(doc, b"from a").await;
    tokio::time::sleep(SETTLE).await;
    assert!(!hidden.load(Ordering::SeqCst));
    assert!(missing(&p.a.status(&v)));
}

/// While the key provider can't say whether the vault has a keyfile,
/// nothing is published, the publish stays owed and no ticket is given; it
/// goes once it can. A document can be made meanwhile, with nothing in it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_publish_waits_until_the_keyfile_can_be_told() {
    let net = FakeNet::default();
    let p = pair(&net, tunables()).await;
    let v = vault("v");
    let doc = syncing(&p, &v, None).await;
    let engine_a = p.a.unlock(&v).await;

    let refuse = |vault: &VaultId, refused| {
        p.a.keys
            .keyfile_refused
            .lock()
            .expect("lock")
            .insert(vault.clone(), refused)
    };
    for (refused, error) in [
        (KeyError::Locked, VerbError::KeyUnavailable),
        (KeyError::NotFound, VerbError::KeyFactorsUnusable),
    ] {
        refuse(&v, refused);
        assert_eq!(p.a.service.share_ticket(v.clone()).await, Err(error));
        engine_a.save(b"while it can't be told");
        tokio::time::sleep(SETTLE).await;
        assert_eq!(p.a.status(&v).publish, PublishStatus::Owed);
        assert!(!net.offers(doc, p.da.author, b"while it can't be told"));
    }
    let w = vault("w");
    refuse(&w, KeyError::Locked);
    p.a.service.create_doc(w).await.expect("create");
    p.a.keys.keyfile_refused.lock().expect("lock").clear();
    p.a.service.hint(SyncHint::ScreenUnlocked);
    p.a.offers(doc, b"while it can't be told").await;
    until("no problem left", || p.a.status(&v).problems.is_empty()).await;
}
