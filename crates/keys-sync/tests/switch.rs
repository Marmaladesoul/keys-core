//! Switching an indexed vault on for another device over the fake network:
//! a seals b the vault's secrets, b names the vault, takes its keyfile and
//! takes the vault up on its document, then takes its part.

mod common;

use common::index::{
    KEYFILE_KEY, PASSWORD, index_alone, indexed, naming, once_read, password_agrees, taken,
};
use common::rekey::{MoveProof, NEW_KEYFILE_KEY, rekey_by};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use common::{
    FakeNet, Pair, Peer, SETTLE, config, devices_seen, enrol, pair, tunables, until, vault, wanted,
};
use keys_account::fleet::{
    FleetRecord, Holding, MemberState, SwitchIntent, SwitchIntentRefused, SwitchRefused,
    VaultId as FleetVaultId,
};
use keys_sync::Tunables;
use keys_sync::host::{KeyError, VaultKey};
use keys_sync::state_file::{Loaded, Proof, load};
use keys_sync::{
    AccountPhase, ContentHash, CopiesSkipped, CopyOpener, CopyOpens, DocId, FirstCopyRefused,
    IndexedVault, MergeStatus, MoveWord, NodeId, NodePhase, Phase, PublishStatus, RekeyedVault,
    Removal, RoundEnd, SwitchOffRefused, SwitchOn, SwitchedOn, SwitchedOnVault, SyncHint, TakePart,
    TakeUpRefused, VaultId, VaultSyncWanted, VerbError,
};

/// a syncs `v` alone, on a document of its own.
async fn syncing_on_a(p: &Pair, v: &VaultId) -> DocId {
    p.a.files.set(v, b"one");
    let _engine = p.a.unlock(v).await;
    let doc = p.a.service.create_doc(v.clone()).await.expect("create");
    p.a.service
        .set_desired(vec![wanted(v, Some(doc))])
        .await
        .expect("desired");
    doc
}

fn switch_on_for(p: &Pair, v: &VaultId, member: keys_account::fleet::DeviceId) -> SwitchOn {
    SwitchOn {
        vault: v.clone(),
        member,
        vault_key: p.da.vault_key(),
    }
}

fn b_takes_up(p: &Pair, v: &VaultId) -> SwitchedOnVault {
    SwitchedOnVault {
        vault: v.clone(),
        vault_key: p.db.vault_key(),
        typed_password: None,
    }
}

/// b's list names `v` by `fleet_vault`, with no document yet.
async fn b_names(p: &Pair, v: &VaultId, fleet_vault: FleetVaultId) {
    p.b.service
        .set_desired(vec![VaultSyncWanted {
            fleet_vault: Some(fleet_vault),
            ..wanted(v, None)
        }])
        .await
        .expect("desired");
}

/// While its node is bound again, a device is told to ask again: it isn't
/// told it isn't enrolled, as its keys are only read with the node.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_device_whose_node_is_bound_again_is_to_ask_again() {
    let net = FakeNet::default();
    let p = pair(&net, tunables()).await;
    let service = &p.b.service;
    assert_eq!(once_read(|| service.switched_off()).await, Ok(vec![]));

    let faults = p.b.faults();
    faults.hang_bind.store(true, Ordering::SeqCst);
    net.lose(p.b.node().expect("bound"));
    until("the next node to be binding", || {
        service.node_status().phase == NodePhase::Binding
    })
    .await;
    assert_eq!(
        service.switched_off().await,
        Err(VerbError::FleetUnread),
        "from the account as last read"
    );
    assert_eq!(service.switched_on().await, Err(VerbError::FleetUnread));

    faults.hang_bind.store(false, Ordering::SeqCst);
    until("the next node", || p.b.node().is_some()).await;
    assert_eq!(once_read(|| service.switched_off()).await, Ok(vec![]));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_vault_switched_on_for_another_device_is_taken_up_there() {
    let net = FakeNet::default();
    let p = pair(&net, tunables()).await;
    let v = vault("v");
    let doc = syncing_on_a(&p, &v).await;
    let fleet_vault = index_alone(&p, &v, doc).await;
    let (a_id, b_id) = (p.da.fleet_id(), p.db.fleet_id());
    assert_eq!(once_read(|| p.b.service.switched_on()).await, Ok(vec![]));

    // a seals b the vault's secrets, once.
    assert_eq!(
        once_read(|| p.a.service.switch_on(switch_on_for(&p, &v, b_id))).await,
        Ok(SwitchedOn::Sealed)
    );
    until("a to read b as a member", || {
        indexed(&p.a, fleet_vault)
            .is_some_and(|vault| vault.member_state(&b_id) == Some(MemberState::WaitingToSync))
    })
    .await;
    assert_eq!(
        once_read(|| p.a.service.switch_on(switch_on_for(&p, &v, b_id))).await,
        Ok(SwitchedOn::AlreadySealed)
    );

    // b finds it switched on, and takes nothing up until its list names it.
    until("b to find the vault switched on", || {
        indexed(&p.b, fleet_vault).is_some_and(|vault| vault.member_state(&b_id).is_some())
    })
    .await;
    assert_eq!(
        once_read(|| p.b.service.switched_on()).await,
        Ok(vec![fleet_vault])
    );
    assert_eq!(
        once_read(|| p.b.service.switched_on_factors(b_takes_up(&p, &v)))
            .await
            .map(|given| *given.keyfile_key),
        Err(TakeUpRefused::NotNamed.into())
    );
    b_names(&p, &v, fleet_vault).await;
    assert_eq!(once_read(|| p.b.service.switched_on()).await, Ok(vec![]));

    // The keyfile sealed to b is the vault's; b's copy must open with it
    // before the document is joined.
    assert_eq!(
        once_read(|| p.b.service.switched_on_factors(b_takes_up(&p, &v)))
            .await
            .map(|given| *given.keyfile_key),
        Ok(KEYFILE_KEY)
    );
    *p.b.keys.keyfile_key.lock().expect("lock") = Some([0xa5; 32]);
    assert_eq!(
        once_read(|| p.b.service.take_up_switch_on(b_takes_up(&p, &v))).await,
        Err(TakeUpRefused::KeyfileNotTaken.into())
    );
    *p.b.keys.keyfile_key.lock().expect("lock") = Some(KEYFILE_KEY);
    assert_eq!(
        once_read(|| p.b.service.take_up_switch_on(b_takes_up(&p, &v))).await,
        Ok(doc)
    );
    // The join dials the vault's other holders besides the ticket's peers,
    // as a ticket names only the device that made it.
    assert_eq!(
        net.joins_of(doc),
        vec![vec![NodeId(p.da.enrolment.endpoint_id())]]
    );
    // Until the client records it, the core names the document the
    // take-up put the vault on (b's list names none).
    assert_eq!(p.b.service.doc_of(v.clone()).await, Ok(Some(doc)));
    // Taken up, there's nothing more to take up.
    assert_eq!(
        once_read(|| p.b.service.take_up_switch_on(b_takes_up(&p, &v))).await,
        Err(TakeUpRefused::AlreadySynced.into())
    );

    // Named on the document, b takes its part.
    naming(&p.b, &v, doc, fleet_vault).await;
    assert_eq!(
        once_read(|| {
            p.b.service.take_part(TakePart {
                vault_key: p.db.vault_key(),
            })
        })
        .await,
        Ok(taken(vec![IndexedVault {
            vault: v.clone(),
            fleet_vault,
        }]))
    );
    until("a to read b ready", || {
        indexed(&p.a, fleet_vault).is_some_and(|vault| {
            vault.member_state(&b_id) == Some(MemberState::Ready)
                && vault.member_state(&a_id) == Some(MemberState::Ready)
        })
    })
    .await;
}

/// What this device last read of the account can name a document the others
/// have left while it was off or asleep: nothing is given or joined from it
/// until a round with a peer has finished and the account was read after it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nothing_is_taken_up_before_a_round_with_a_peer_and_a_read_after_it() {
    let net = FakeNet::default();
    let p = pair(&net, tunables()).await;
    let v = vault("v");
    let doc = syncing_on_a(&p, &v).await;
    let fleet_vault = index_alone(&p, &v, doc).await;
    once_read(|| {
        p.a.service
            .switch_on(switch_on_for(&p, &v, p.db.fleet_id()))
    })
    .await
    .expect("switched on");
    until("b to find the vault switched on", || {
        indexed(&p.b, fleet_vault)
            .is_some_and(|vault| vault.member_state(&p.db.fleet_id()).is_some())
    })
    .await;
    b_names(&p, &v, fleet_vault).await;
    let factors = || p.b.service.switched_on_factors(b_takes_up(&p, &v));
    let take_up = || p.b.service.take_up_switch_on(b_takes_up(&p, &v));
    once_read(factors).await.expect("given once in touch");

    net.hold_rounds();
    let [a, b] = [&p.a, &p.b].map(|peer| peer.node().expect("a node"));
    let asleep = [SyncHint::NetworkChanged];
    let stopped = [SyncHint::AppBackground, SyncHint::AppForeground];
    for hints in [&asleep[..], &stopped[..]] {
        for hint in hints {
            p.b.service.hint(hint.clone());
        }
        // The account is open again, and lists the vault as before.
        tokio::time::sleep(SETTLE).await;
        until("b's account to open", || {
            p.b.service.account_status().phase == AccountPhase::Open
        })
        .await;
        assert_eq!(once_read(|| p.b.service.switched_on()).await, Ok(vec![]));
        tokio::time::sleep(SETTLE).await;
        assert_eq!(factors().await.map(|_| ()), Err(VerbError::FleetUnread));
        assert_eq!(take_up().await, Err(VerbError::FleetUnread));

        net.round_ended(b, p.fleet, a, RoundEnd::Failed);
        tokio::time::sleep(SETTLE).await;
        assert_eq!(take_up().await, Err(VerbError::FleetUnread));

        net.round_ended(b, p.fleet, a, RoundEnd::Synced);
        once_read(factors).await.expect("given after a round");
    }
    assert_eq!(once_read(take_up).await, Ok(doc));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn switching_on_and_taking_up_are_refused_where_they_would_mislead() {
    let net = FakeNet::default();
    let p = pair(&net, tunables()).await;
    let v = vault("v");
    let doc = syncing_on_a(&p, &v).await;
    let b_id = p.db.fleet_id();

    // Not indexed yet: a's list names the vault by no id in the account.
    assert_eq!(
        once_read(|| p.a.service.switch_on(switch_on_for(&p, &v, b_id))).await,
        Err(SwitchRefused::NotIndexedHere.into())
    );
    let fleet_vault = index_alone(&p, &v, doc).await;
    assert_eq!(
        once_read(|| p
            .a
            .service
            .switch_on(switch_on_for(&p, &v, p.da.fleet_id())))
        .await,
        Err(SwitchRefused::ThisDevice.into())
    );
    let stranger = p.account.device().fleet_id();
    assert_eq!(
        once_read(|| p.a.service.switch_on(switch_on_for(&p, &v, stranger))).await,
        Err(SwitchRefused::MemberNotCurrent.into())
    );
    // A vault a's list doesn't sync isn't a's to switch on.
    assert_eq!(
        once_read(|| p.a.service.switch_on(switch_on_for(&p, &vault("w"), b_id))).await,
        Err(VerbError::NoDoc.into())
    );
    // An intent alone: never for a device sealed nothing, a device that
    // isn't current, or a vault the account doesn't index.
    let intent = |device_id, vault_id| SwitchIntent {
        vault_id,
        device_id,
        on: true,
    };
    assert_eq!(
        once_read(|| p.a.service.write_switch(intent(b_id, fleet_vault))).await,
        Err(SwitchIntentRefused::NotMember.into())
    );
    assert_eq!(
        once_read(|| p.a.service.write_switch(intent(stranger, fleet_vault))).await,
        Err(SwitchIntentRefused::DeviceNotCurrent.into())
    );
    assert_eq!(
        once_read(|| p.a.service.write_switch(intent(b_id, [0x7b; 16]))).await,
        Err(SwitchIntentRefused::NotIndexed.into())
    );
    // a switches itself off by letting the vault go, never by an intent.
    let off_for_a = SwitchIntent {
        vault_id: fleet_vault,
        device_id: p.da.fleet_id(),
        on: false,
    };
    assert_eq!(
        once_read(|| p.a.service.write_switch(off_for_a)).await,
        Err(SwitchIntentRefused::ThisDevice.into())
    );
    // Nothing switched a off: there is no switch-off to act on.
    assert_eq!(
        once_read(|| p.a.service.release_switched_off(v.clone(), [0x51; 32])).await,
        Err(SwitchOffRefused::NotSwitchedOff.into())
    );

    // b, sealed nothing, has nothing switched on to take up.
    until("b to read the vault indexed", || {
        indexed(&p.b, fleet_vault).is_some()
    })
    .await;
    b_names(&p, &v, fleet_vault).await;
    assert_eq!(
        once_read(|| p.b.service.take_up_switch_on(b_takes_up(&p, &v))).await,
        Err(TakeUpRefused::NotSwitchedOn.into())
    );
    // A list that syncs the vault on a document has it to take part in.
    naming(&p.b, &v, doc, fleet_vault).await;
    assert_eq!(
        once_read(|| p.b.service.switched_on_factors(b_takes_up(&p, &v)))
            .await
            .map(|given| *given.keyfile_key),
        Err(TakeUpRefused::AlreadySynced.into())
    );
}

/// What b does once it has heard that a let the vault go at b's word.
#[derive(Debug, Clone, Copy)]
enum Meanwhile {
    Nothing,
    LetsItGoToo,
    SwitchesItOnAgain,
}

/// A device letting a vault go at another's word judges that word again by
/// a read begun after its release was heard.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_switch_off_is_judged_again_once_its_release_is_heard() {
    const PRESENT: [u8; 32] = [0x51; 32];
    for meanwhile in [
        Meanwhile::Nothing,
        Meanwhile::LetsItGoToo,
        Meanwhile::SwitchesItOnAgain,
    ] {
        let net = FakeNet::default();
        let p = pair(&net, tunables()).await;
        let v = vault("v");
        let doc = syncing_on_a(&p, &v).await;
        let fleet_vault = index_alone(&p, &v, doc).await;
        let b_id = p.db.fleet_id();
        assert_eq!(
            once_read(|| p.a.service.switch_on(switch_on_for(&p, &v, b_id))).await,
            Ok(SwitchedOn::Sealed)
        );
        let epoch = indexed(&p.a, fleet_vault).expect("indexed").epoch;
        let b_holds = |released: bool| {
            FleetRecord::Holding(Holding {
                vault_id: fleet_vault,
                epoch,
                doc_id: doc.0,
                has_secrets: !released,
                own_head: (!released).then_some(PRESENT),
                peer_heads: Vec::new(),
                released,
            })
        };
        let a_switched = |on| SwitchIntent {
            vault_id: fleet_vault,
            device_id: p.da.fleet_id(),
            on,
        };
        // b, up to date, switches the vault off for a.
        p.b.service.write_fleet(b_holds(false)).await.expect("held");
        until("b to read itself holding it", || {
            indexed(&p.b, fleet_vault)
                .is_some_and(|vault| vault.member_state(&b_id) == Some(MemberState::Ready))
        })
        .await;
        let off = once_read(|| p.b.service.write_switch(a_switched(false))).await;
        assert_eq!(off, Ok(()));
        until("a to read b's word", || {
            indexed(&p.a, fleet_vault)
                .and_then(|vault| vault.switched_off_copies(&[], &p.da.fleet_id(), &PRESENT))
                .is_some()
        })
        .await;

        // b hears a's release only once told below that it holds it.
        net.stall_fetches_by(p.da.author);
        let before = net.hashes_by(p.fleet, p.da.author);
        let asking = once_read(|| p.a.service.release_switched_off(v.clone(), PRESENT));
        let rest = async {
            until("the release to be written", || {
                net.hashes_by(p.fleet, p.da.author)
                    .iter()
                    .any(|hash| !before.contains(hash))
            })
            .await;
            p.a.faults().hang_list_all.store(true, Ordering::SeqCst);
            let b_endpoint = NodeId(p.db.enrolment.endpoint_id());
            for hash in net.hashes_by(p.fleet, p.da.author) {
                net.mark_held(b_endpoint, hash);
            }
            match meanwhile {
                Meanwhile::Nothing => {}
                Meanwhile::LetsItGoToo => {
                    p.b.service.write_fleet(b_holds(true)).await.expect("gone");
                }
                Meanwhile::SwitchesItOnAgain => {
                    let on = once_read(|| p.b.service.write_switch(a_switched(true))).await;
                    assert_eq!(on, Ok(()));
                }
            }
            tokio::time::sleep(SETTLE).await;
            p.a.faults().hang_list_all.store(false, Ordering::SeqCst);
        };
        let (let_go, ()) = tokio::join!(asking, rest);
        let node = p.a.node().expect("node");
        if matches!(meanwhile, Meanwhile::Nothing) {
            assert_eq!(let_go, Ok(Removal::Done));
            assert!(!net.is_open(node, doc));
        } else {
            assert_eq!(let_go, Err(VerbError::ReleaseUnseen), "{meanwhile:?}");
            assert!(net.is_open(node, doc), "{meanwhile:?}");
            assert!(matches!(p.a.status(&v).phase, Phase::Running { .. }));
        }
    }
}

/// A vault taken up from a switch-on publishes nothing until a copy from its
/// document has merged, though the account's index gives the document
/// standing: the index names a vault's document on the word of whoever signs
/// as the account, and only a merge shows the document holds the vault b's
/// own copy is. The wait outlasts a relaunch.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_vault_taken_up_from_a_switch_on_publishes_only_once_a_copy_from_there_merges() {
    let net = FakeNet::default();
    let p = pair(&net, tunables()).await;
    let v = vault("v");
    let doc = syncing_on_a(&p, &v).await;
    p.a.offers(doc, b"one").await;
    let fleet_vault = index_alone(&p, &v, doc).await;
    let b_id = p.db.fleet_id();
    assert_eq!(
        once_read(|| p.a.service.switch_on(switch_on_for(&p, &v, b_id))).await,
        Ok(SwitchedOn::Sealed)
    );
    until("b to find the vault switched on", || {
        indexed(&p.b, fleet_vault).is_some_and(|vault| vault.member_state(&b_id).is_some())
    })
    .await;

    // b takes it up with a copy of its own while a's copy can't be fetched.
    net.withhold(b"one", true);
    p.b.files.set(&v, b"b's");
    let _engine = p.b.unlock(&v).await;
    b_names(&p, &v, fleet_vault).await;
    assert_eq!(
        once_read(|| p.b.service.take_up_switch_on(b_takes_up(&p, &v))).await,
        Ok(doc)
    );
    let on_doc = VaultSyncWanted {
        fleet_vault: Some(fleet_vault),
        ..wanted(&v, Some(doc))
    };
    p.b.service
        .set_desired(vec![on_doc.clone()])
        .await
        .expect("desired");
    until("b to wait for a copy", || {
        p.b.status(&v).publish == PublishStatus::AwaitingSwitchOnCopy
    })
    .await;
    tokio::time::sleep(SETTLE).await;
    assert_eq!(p.b.status(&v).publish, PublishStatus::AwaitingSwitchOnCopy);
    assert!(!net.offers(doc, p.db.author, b"b's"));

    // Relaunched, it still waits.
    p.b.service.shutdown().await;
    let Loaded::Read(state) = load(&p.b.state_dir()) else {
        panic!("b's state file");
    };
    assert_eq!(
        state.vaults.get(&v).map(|r| r.proof),
        Some(Proof::AwaitingCopy)
    );
    let b = p.b.relaunch();
    b.service.set_desired(vec![on_doc]).await.expect("desired");
    b.service
        .set_account(Some(config(&p.account, &p.key, p.fleet)))
        .await
        .expect("account");
    let _engine = b.unlock(&v).await;
    until("b to read the vault indexed again", || {
        indexed(&b, fleet_vault).is_some()
    })
    .await;
    until("b to wait for a copy again", || {
        b.status(&v).publish == PublishStatus::AwaitingSwitchOnCopy
    })
    .await;
    tokio::time::sleep(SETTLE).await;
    assert_eq!(b.status(&v).publish, PublishStatus::AwaitingSwitchOnCopy);
    assert!(!net.offers(doc, p.db.author, b"b's"));

    // a's copy merges: the document has shown it holds the vault.
    password_agrees(&b, &v).await;
    net.withhold(b"one", false);
    until("b to merge a's copy and settle", || {
        b.status(&v).publish == PublishStatus::Current
    })
    .await;
}

/// Awaiting a copy outlasts a move: whoever made a document a vault was
/// switched on with can prove a re-key from it to another of theirs, so a
/// device that takes that re-key up before any copy has merged still waits
/// for one on the new document, standing or not.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_rekey_taken_up_before_a_copy_merged_still_waits_for_one() {
    let net = FakeNet::default();
    let p = pair(&net, tunables()).await;
    let v = vault("v");
    let doc = syncing_on_a(&p, &v).await;
    p.a.offers(doc, b"one").await;
    let fleet_vault = index_alone(&p, &v, doc).await;
    let b_id = p.db.fleet_id();
    assert_eq!(
        once_read(|| p.a.service.switch_on(switch_on_for(&p, &v, b_id))).await,
        Ok(SwitchedOn::Sealed)
    );
    until("b to find the vault switched on", || {
        indexed(&p.b, fleet_vault).is_some_and(|vault| vault.member_state(&b_id).is_some())
    })
    .await;

    // b takes it up while nothing from the document can be fetched.
    net.withhold(b"one", true);
    p.b.files.set(&v, b"b's");
    let _engine = p.b.unlock(&v).await;
    b_names(&p, &v, fleet_vault).await;
    assert_eq!(
        once_read(|| p.b.service.take_up_switch_on(b_takes_up(&p, &v))).await,
        Ok(doc)
    );
    naming(&p.b, &v, doc, fleet_vault).await;
    until("b to wait for a copy", || {
        p.b.status(&v).publish == PublishStatus::AwaitingSwitchOnCopy
    })
    .await;

    // The document's maker moves the vault to another document of its own,
    // proven from the first, and seals it to b; b takes the re-key up.
    let moved = rekey_by(&p.a, &p, fleet_vault, &[&p.b], MoveProof::FromIndexed).await;
    until("b to read the seal at the new epoch", || {
        indexed(&p.b, fleet_vault).is_some_and(|vault| {
            DocId(vault.doc_id) == moved && vault.member_state(&b_id).is_some()
        })
    })
    .await;
    until("b to see the vault moved on", || {
        p.b.status(&v).publish == PublishStatus::MovedOn
    })
    .await;
    let rekeyed = || RekeyedVault {
        vault: v.clone(),
        vault_key: p.db.vault_key(),
        word: MoveWord::Proof,
        previous_keyfile: p.b.keys.kept_aside(),
        typed_password: None,
    };
    let opened = once_read(|| p.b.service.rekeyed_factors(rekeyed()))
        .await
        .expect("opened");
    assert_eq!(*opened.keyfile_key, NEW_KEYFILE_KEY);
    p.b.keys.change_copy(NEW_KEYFILE_KEY);
    assert_eq!(
        once_read(|| p.b.service.take_up_rekey(rekeyed())).await,
        Ok(moved)
    );
    // b's list still names the document the vault moved off; the core
    // names the one the take-up put it on.
    assert_eq!(p.b.service.doc_of(v.clone()).await, Ok(Some(moved)));
    naming(&p.b, &v, moved, fleet_vault).await;
    until("b to read the new document indexed", || {
        indexed(&p.b, fleet_vault).is_some_and(|vault| DocId(vault.doc_id) == moved)
    })
    .await;
    until("b to wait for a copy on the new document", || {
        p.b.status(&v).publish == PublishStatus::AwaitingSwitchOnCopy
    })
    .await;
    tokio::time::sleep(SETTLE).await;
    assert_eq!(p.b.status(&v).publish, PublishStatus::AwaitingSwitchOnCopy);
    assert!(!net.offers(moved, p.db.author, b"b's"));
}

/// Opens the copies it is told to, as a client's opener reads a vault file.
struct Opener(fn(&[u8]) -> CopyOpens);

impl CopyOpener for Opener {
    fn open(&self, copy: &[u8], key: &VaultKey) -> CopyOpens {
        assert_eq!(*key.password, *PASSWORD, "opened with the vault's key");
        (self.0)(copy)
    }
}

fn opener(opens: fn(&[u8]) -> CopyOpens) -> Arc<dyn CopyOpener> {
    Arc::new(Opener(opens))
}

/// c's copy, which no key b has opens.
const C_COPY: &[u8] = b"c's";

/// Opens any copy but c's.
fn all_but_c(copy: &[u8]) -> CopyOpens {
    if copy == C_COPY {
        CopyOpens::KeyRefused
    } else {
        CopyOpens::Opens
    }
}

/// What b's rounds make of the heads a and c offer.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Heads {
    /// Both accepted, so both copies are due.
    Accepted,
    /// Both arrive damaged and are refused.
    Damaged,
}

/// a syncs `v` on a document it indexes and switches on for b, c (another
/// of the account's devices) offers a newer copy there that no key of b's
/// opens, and b, with no copy, has taken the vault up with no engine
/// attached and its rounds have read both heads.
async fn b_with_no_copy(net: &FakeNet, tuned: Tunables, heads: Heads) -> (Pair, VaultId, DocId) {
    let p = pair(net, tuned).await;
    let v = vault("v");
    let doc = syncing_on_a(&p, &v).await;
    p.a.offers(doc, b"one").await;
    let fleet_vault = index_alone(&p, &v, doc).await;
    let b_id = p.db.fleet_id();
    assert_eq!(
        once_read(|| p.a.service.switch_on(switch_on_for(&p, &v, b_id))).await,
        Ok(SwitchedOn::Sealed)
    );
    let dc = p.account.device();
    enrol(&p.a, &dc).await;
    net.publish_as(&dc, doc, u64::MAX / 2, C_COPY);
    until("b to find the vault switched on", || {
        indexed(&p.b, fleet_vault).is_some_and(|vault| vault.member_state(&b_id).is_some())
    })
    .await;

    if heads == Heads::Damaged {
        let mut corrupt = net
            .faults(p.db.author)
            .corrupt
            .lock()
            .expect("lock")
            .clone();
        for author in [p.da.author, dc.author] {
            corrupt.insert(net.head_of(doc, author).expect("a head"));
        }
        *net.faults(p.db.author).corrupt.lock().expect("lock") = corrupt;
    }
    b_names(&p, &v, fleet_vault).await;
    assert_eq!(
        once_read(|| p.b.service.take_up_switch_on(b_takes_up(&p, &v))).await,
        Ok(doc)
    );
    p.b.service
        .set_desired(vec![VaultSyncWanted {
            fleet_vault: Some(fleet_vault),
            ..wanted(&v, Some(doc))
        }])
        .await
        .expect("desired");
    match heads {
        Heads::Accepted => {
            until("b to find a's and c's copies due", || {
                p.b.status(&v).merge == MergeStatus::PendingUnlock { heads: 2 }
            })
            .await;
        }
        Heads::Damaged => {
            until("b to refuse a's and c's heads", || {
                p.b.status(&v).problems.len() == 2
            })
            .await;
        }
    }
    (p, v, doc)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_device_switched_on_with_no_copy_takes_the_newest_copy_that_opens() {
    let net = FakeNet::default();
    let (p, v, doc) = b_with_no_copy(&net, tunables(), Heads::Accepted).await;
    let a_copy = net.copy_of(doc, p.da.author).expect("a's copy");

    // Each skip is counted, and none taken is refused by why.
    let take = |opens| p.b.service.first_copy(v.clone(), opener(opens));
    assert_eq!(
        take(|_| CopyOpens::KeyRefused).await.map(|c| c.copy),
        Err(FirstCopyRefused::NoneTaken(CopiesSkipped {
            key_refused: 2,
            ..CopiesSkipped::default()
        })
        .into())
    );
    net.faults(p.db.author)
        .corrupt
        .lock()
        .expect("lock")
        .insert(ContentHash::of(&a_copy));
    assert_eq!(
        take(all_but_c).await.map(|c| c.copy),
        Err(FirstCopyRefused::NoneTaken(CopiesSkipped {
            mismatched: 1,
            key_refused: 1,
            ..CopiesSkipped::default()
        })
        .into())
    );
    net.faults(p.db.author)
        .corrupt
        .lock()
        .expect("lock")
        .clear();
    net.withhold(&a_copy, true);
    assert_eq!(
        take(|copy| match copy {
            C_COPY => CopyOpens::KdfPastCeiling,
            _ => CopyOpens::Opens,
        })
        .await
        .map(|c| c.copy),
        Err(FirstCopyRefused::NoneTaken(CopiesSkipped {
            unreachable: 1,
            kdf_past_ceiling: 1,
            ..CopiesSkipped::default()
        })
        .into())
    );
    net.withhold(&a_copy, false);
    // Key factors that can't be used open no copy: nothing more is tried.
    assert_eq!(
        take(|_| CopyOpens::KeyFactorsUnusable)
            .await
            .map(|c| c.copy),
        Err(VerbError::KeyFactorsUnusable)
    );
    *p.b.keys.answer.lock().expect("lock") = Err(KeyError::Locked);
    assert_eq!(
        take(all_but_c).await.map(|c| c.copy),
        Err(VerbError::KeyUnavailable)
    );
    *p.b.keys.answer.lock().expect("lock") = Ok(());

    // The newest copy that opens is taken, with the newer one skipped.
    let first = take(all_but_c).await.expect("a first copy");
    assert_eq!(first.copy, a_copy);
    assert_eq!(
        first.skipped,
        CopiesSkipped {
            key_refused: 1,
            ..CopiesSkipped::default()
        }
    );
    assert_eq!(p.b.status(&v).publish, PublishStatus::AwaitingSwitchOnCopy);

    // Kept as the vault's file, with the engine attached: nothing more to
    // take, and the next round's merge of a's copy lets b publish.
    p.b.files.set(&v, &first.copy);
    let _engine = p.b.unlock(&v).await;
    assert_eq!(
        take(all_but_c).await.map(|c| c.copy),
        Err(FirstCopyRefused::HasCopy.into())
    );
    password_agrees(&p.b, &v).await;
    until("b to merge a's copy and publish", || {
        p.b.status(&v).publish == PublishStatus::Current
    })
    .await;
}

/// b takes its part before it has a copy, so its holding names none. Once it
/// has kept its first copy it says so, without taking part again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_first_copy_is_said_without_taking_part_again() {
    let net = FakeNet::default();
    let tuned = Tunables {
        claim_after: Duration::from_millis(50),
        claim_interval: Duration::from_millis(50),
        ..tunables()
    };
    let (p, v, _) = b_with_no_copy(&net, tuned, Heads::Accepted).await;
    once_read(|| {
        p.b.service.take_part(TakePart {
            vault_key: p.db.vault_key(),
        })
    })
    .await
    .expect("takes part");
    // The copies b's holding names, as a reads it.
    let named = || {
        let read = p.a.service.account_status().read?;
        let vault = read.view.vaults.first()?.clone();
        let mut holdings = vault.holdings.into_iter();
        let (_, holding) = holdings.find(|(device, _)| *device == p.db.fleet_id())?;
        Some((holding.own_head, holding.peer_heads))
    };
    until("a to read b's holding", || named().is_some()).await;
    assert_eq!(named(), Some((None, Vec::new())), "b has no copy yet");

    let first = (p.b.service.first_copy(v.clone(), opener(all_but_c)).await).expect("a first copy");
    p.b.files.set(&v, &first.copy);
    let _engine = p.b.unlock(&v).await;
    let of_a = (p.da.fleet_id(), ContentHash::of(&first.copy).0);
    until("a to read that b has its copy", || {
        named().is_some_and(|(_, peers)| peers.contains(&of_a))
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_first_copy_is_refused_for_a_vault_that_does_not_sync() {
    let net = FakeNet::default();
    let p = pair(&net, tunables()).await;
    assert_eq!(
        p.b.service
            .first_copy(vault("v"), opener(|_| CopyOpens::Opens))
            .await
            .map(|c| c.copy),
        Err(VerbError::NotRunning)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_first_copy_is_refused_until_a_copy_is_offered() {
    let net = FakeNet::default();
    let (p, v, _) = b_with_no_copy(&net, tunables(), Heads::Damaged).await;
    assert_eq!(p.b.status(&v).merge, MergeStatus::UpToDate);
    assert_eq!(
        p.b.service
            .first_copy(v.clone(), opener(|_| CopyOpens::Opens))
            .await
            .map(|c| c.copy),
        Err(FirstCopyRefused::NoneOffered.into())
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_first_copy_tries_a_bounded_number_of_copies_one_call_at_a_time_moving_on() {
    let net = FakeNet::default();
    let tuned = Tunables {
        max_copies_per_round: 1,
        ..tunables()
    };
    let (p, v, doc) = b_with_no_copy(&net, tuned, Heads::Accepted).await;
    let take = |opens| p.b.service.first_copy(v.clone(), opener(opens));

    // c's newer copy is tried first, and its fetch hangs: the rest is left
    // untried, and while it waits another call is refused.
    net.hang_fetch(ContentHash::of(C_COPY));
    let (first, second) = tokio::join!(take(all_but_c), async {
        tokio::time::sleep(SETTLE).await;
        take(all_but_c).await
    });
    assert_eq!(
        second.map(|c| c.copy),
        Err(FirstCopyRefused::InFlight.into())
    );
    assert_eq!(
        first.map(|c| c.copy),
        Err(FirstCopyRefused::NoneTaken(CopiesSkipped {
            unreachable: 1,
            untried: 1,
            ..CopiesSkipped::default()
        })
        .into())
    );

    // The next call tries first the copy no call has tried yet.
    let first = take(all_but_c).await.expect("a first copy");
    assert_eq!(Some(first.copy), net.copy_of(doc, p.da.author));
    assert_eq!(first.skipped, CopiesSkipped::default());

    // With the password mistyped (and c reachable again), a's copy is
    // refused, then, every device having had its turn, a new pass starts
    // with c's, the newest...
    let refuse_all = |_: &[u8]| CopyOpens::KeyRefused;
    net.unhang_fetch(ContentHash::of(C_COPY));
    for _ in 0..2 {
        assert_eq!(
            take(refuse_all).await.map(|c| c.copy),
            Err(FirstCopyRefused::NoneTaken(CopiesSkipped {
                key_refused: 1,
                untried: 1,
                ..CopiesSkipped::default()
            })
            .into())
        );
    }
    // ...and the next reaches a's again, which opens now the password is
    // right, rather than retrying c's for good.
    let first = take(all_but_c).await.expect("a first copy");
    assert_eq!(Some(first.copy), net.copy_of(doc, p.da.author));
}

/// Another account's copy is tried after every one of the account's own,
/// whatever sequence its device picked.
#[cfg(feature = "testing")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_first_copy_starts_from_an_own_devices_before_another_accounts() {
    let net = FakeNet::default();
    let (p, v, doc) = b_with_no_copy(&net, tunables(), Heads::Accepted).await;
    let them = common::Account::new();
    let theirs = them.device();
    // A device two accounts list is due once.
    let listings = [
        them.listing(&[&theirs]),
        common::Account::new().listing(&[&theirs]),
    ];
    p.b.service
        .set_other_accounts_for_testing(v.clone(), common::others(listings));
    net.publish_as(&theirs, doc, u64::MAX - 1, b"theirs");
    until("their copy to be due too", || {
        p.b.status(&v).merge == MergeStatus::PendingUnlock { heads: 3 }
    })
    .await;
    let take = |opens| p.b.service.first_copy(v.clone(), opener(opens));
    let first = take(|_| CopyOpens::Opens).await.expect("a first copy");
    assert_eq!(first.copy, C_COPY);
    // Theirs is still there to start from where no own one opens.
    let first = take(|copy| match copy {
        b"theirs" => CopyOpens::Opens,
        _ => CopyOpens::KeyRefused,
    })
    .await
    .expect("a first copy");
    assert_eq!(first.copy, b"theirs");
}

/// A vault let go here only if it's held elsewhere: a current device that
/// never had it can't answer for the one that says it holds the copy, by
/// the read before the release or by the one after; and nothing is written
/// while no device says so.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_release_if_held_elsewhere_is_heard_only_by_a_device_that_holds_the_copy() {
    const PRESENT: [u8; 32] = [0x51; 32];
    const NEWER: [u8; 32] = [0x52; 32];
    #[derive(Debug, Clone, Copy, PartialEq)]
    enum Hears {
        OnlyC,
        B,
        /// But its word that it let its own copy go is in the read after.
        BHavingLetItGo,
    }
    for hears in [Hears::OnlyC, Hears::B, Hears::BHavingLetItGo] {
        let net = FakeNet::default();
        let mut tuned = tunables();
        if hears == Hears::OnlyC {
            tuned.release_seen_deadline = Duration::from_millis(600);
        }
        let p = pair(&net, tuned.clone()).await;
        let v = vault("v");
        let doc = syncing_on_a(&p, &v).await;
        let fleet_vault = index_alone(&p, &v, doc).await;
        let b_id = p.db.fleet_id();
        assert_eq!(
            once_read(|| p.a.service.switch_on(switch_on_for(&p, &v, b_id))).await,
            Ok(SwitchedOn::Sealed)
        );
        // c is current and up, so a could ask it.
        let dc = p.account.device();
        enrol(&p.a, &dc).await;
        devices_seen(&p.a, 3).await;
        let c = Peer::start_tuned(&net, &dc, tuned);
        c.service.set_desired(Vec::new()).await.expect("desired");
        let ticket = p.a.service.share_fleet().await.expect("ticket");
        assert_eq!(c.service.join_fleet(ticket).await, Ok(p.fleet));
        c.service
            .set_account(Some(config(&p.account, &p.key, p.fleet)))
            .await
            .expect("account");
        devices_seen(&c, 3).await;
        let epoch = indexed(&p.a, fleet_vault).expect("indexed").epoch;
        let b_holds = |released: bool| {
            FleetRecord::Holding(Holding {
                vault_id: fleet_vault,
                epoch,
                doc_id: doc.0,
                has_secrets: !released,
                own_head: (!released).then_some(PRESENT),
                peer_heads: Vec::new(),
                released,
            })
        };
        p.b.service.write_fleet(b_holds(false)).await.expect("held");
        until("a to read b holding it", || {
            indexed(&p.a, fleet_vault)
                .is_some_and(|vault| vault.member_state(&b_id) == Some(MemberState::Ready))
        })
        .await;

        // b holds an older copy than this one: refused, with nothing written.
        net.stall_fetches_by(p.da.author);
        let before = net.hashes_by(p.fleet, p.da.author);
        assert_eq!(
            once_read(|| p.a.service.release_if_held_elsewhere(v.clone(), NEWER)).await,
            Err(SwitchOffRefused::NotUpToDateElsewhere.into())
        );
        assert_eq!(net.hashes_by(p.fleet, p.da.author), before);

        let asking = once_read(|| p.a.service.release_if_held_elsewhere(v.clone(), PRESENT));
        let rest = async {
            until("the switch-off and the release to be written", || {
                let written = net.hashes_by(p.fleet, p.da.author);
                written.iter().filter(|h| !before.contains(h)).count() >= 2
            })
            .await;
            p.a.faults().hang_list_all.store(true, Ordering::SeqCst);
            let hearing = if hears == Hears::OnlyC { &dc } else { &p.db };
            for hash in net.hashes_by(p.fleet, p.da.author) {
                net.mark_held(NodeId(hearing.enrolment.endpoint_id()), hash);
            }
            if hears == Hears::BHavingLetItGo {
                p.b.service.write_fleet(b_holds(true)).await.expect("gone");
            }
            tokio::time::sleep(SETTLE).await;
            p.a.faults().hang_list_all.store(false, Ordering::SeqCst);
        };
        let (let_go, ()) = tokio::join!(asking, rest);
        let node = p.a.node().expect("node");
        if hears == Hears::B {
            assert_eq!(let_go, Ok(Removal::Done));
            assert!(!net.is_open(node, doc));
        } else {
            assert_eq!(let_go, Err(VerbError::ReleaseUnseen), "{hears:?}");
            assert!(net.is_open(node, doc), "{hears:?}");
        }
    }
}
