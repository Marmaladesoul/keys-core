//! Taking up a re-key over the fake network: the account moves an indexed
//! vault to a new document under a new keyfile, sealed to the members it
//! keeps, and each takes it up; a device it left out can't.

mod common;

use std::sync::Arc;
use std::sync::atomic::Ordering;

use common::index::{
    KEYFILE_KEY, factors, index_alone, index_named, indexed, indexed_on_both, naming, once_read,
    password_agrees, take_part_request, taken, unlock_agreeing,
};
use common::rekey::{
    MoveProof, NEW_EPOCH, NEW_KEYFILE_KEY, offered, rekey_by, rekey_to, rekeyed, seal_too,
    sealed_to, vouched, word_for,
};
use common::{
    Device, FakeEngine, FakeNet, Pair, Peer, SETTLE, WAIT_LIMIT, access, config, devices_seen,
    enrol, lock, made_doc, pair, syncing, tunables, until, vault, wanted,
};
use keys_account::DeviceCode;
use keys_account::fleet::{
    DeviceId as FleetDeviceId, EpochBinding, FleetRecord, HeldSecrets, IndexRefused,
    RemovalRefused, SealSecretsError, Tombstone, VaultId as FleetVaultId, VaultMember,
    VaultRekeyRefused, VaultSecrets,
};
use keys_sync::{
    AccountConfig, AccountProblem, AuthorId, ContentHash, DocId, FleetMove, IndexOutcome,
    IndexVault, IndexVaultError, IndexedVault, IngestError, IngestOutcome, KdfBounds, KdfCostId,
    LostOrStolen, OfferedMove, PeerKdf, PublishStatus, RekeyRefused, RekeyVault, RekeyVaultError,
    RekeyedVaultInput, RekeyedVaultIs, RemoveDevice, RemoveDeviceError, TakePart, Transport,
    Tunables, VaultId, VaultSyncWanted, VerbError, Vouch,
};
use zeroize::Zeroizing;

/// a removing b, re-keying `fleet_vault` for itself alone.
fn removing_b(p: &Pair, fleet_vault: FleetVaultId) -> RemoveDevice {
    RemoveDevice {
        removed: p.db.fleet_id(),
        account: p.account.keys(),
        rekeyed: vec![RekeyedVaultInput {
            vault_id: fleet_vault,
            keyfile_key: Zeroizing::new(NEW_KEYFILE_KEY),
            members: vec![p.da.fleet_id()],
            new_password: None,
        }],
        written_off: Vec::new(),
    }
}

/// a removing b, re-keying `fleet_vault` for b alone: refused by the plan
/// (a re-keys only a vault it stays a member of), once the service has made
/// the new documents.
fn refused_once_made(p: &Pair, fleet_vault: FleetVaultId) -> RemoveDevice {
    let mut removing = removing_b(p, fleet_vault);
    removing.rekeyed[0].members = vec![p.db.fleet_id()];
    removing
}

/// The account moves `fleet_vault` to a new document at epoch 2, proven
/// by the old document, and a seals the new one's ticket and the new
/// keyfile's key to each of `members`, as a removal that re-keys the vault
/// writes them.
async fn rekey(p: &Pair, fleet_vault: FleetVaultId, members: &[&Peer]) -> DocId {
    rekey_by(&p.a, p, fleet_vault, members, MoveProof::FromIndexed).await
}

/// c, a third current device of the account that syncs no vault, joined
/// and enrolled, and seen by a and b.
async fn third_device(net: &FakeNet, p: &Pair) -> (Arc<Device>, Peer) {
    let dc = p.account.device();
    let c = Peer::start_tuned(net, &dc, tunables());
    c.service.set_desired(Vec::new()).await.expect("desired");
    let ticket = p.a.service.share_fleet().await.expect("ticket");
    assert_eq!(c.service.join_fleet(ticket).await, Ok(p.fleet));
    c.service
        .set_account(Some(config(&p.account, &p.key, p.fleet)))
        .await
        .expect("account");
    enrol(&c, &dc).await;
    for peer in [&p.a, &p.b] {
        devices_seen(peer, 3).await;
    }
    (dc, c)
}

/// A device the account keeps in a re-keyed vault opens the new keyfile's
/// key, and once its key store gives that key, takes up the vault's new
/// document and publishes there; a device the re-key left out is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn each_member_a_rekey_keeps_takes_up_the_new_document() {
    let net = FakeNet::default();
    let p = pair(&net, tunables()).await;
    let v = vault("v");
    let (old_doc, fleet_vault) = indexed_on_both(&p, &v).await;

    // Nothing to take up before the account moves the vault.
    assert_eq!(
        once_read(|| p.b.service.rekeyed_factors(rekeyed(&p.b, &v)))
            .await
            .map(drop),
        Err(VerbError::Rekey(RekeyRefused::NotMovedOn))
    );

    // The re-key keeps b alone: a is left out.
    let engine_b = unlock_agreeing(&p.b, &v).await;
    let new_doc = rekey(&p, fleet_vault, &[&p.b]).await;
    for peer in [&p.a, &p.b] {
        until("each to see the vault moved on", || {
            peer.status(&v).publish == PublishStatus::MovedOn
        })
        .await;
    }
    assert_eq!(
        once_read(|| p.a.service.rekeyed_factors(rekeyed(&p.a, &v)))
            .await
            .map(drop),
        Err(VerbError::Rekey(RekeyRefused::NotSealedHere))
    );
    assert_eq!(
        once_read(|| p.a.service.take_up_rekey(rekeyed(&p.a, &v))).await,
        Err(VerbError::Rekey(RekeyRefused::NotSealedHere))
    );

    // b opens the new key, but takes up nothing while its vault still opens
    // with the old keyfile. Its seal is written after the epoch.
    until("b to read its seal", || sealed_to(&p.b, fleet_vault, 1)).await;
    let opened = once_read(|| p.b.service.rekeyed_factors(rekeyed(&p.b, &v)))
        .await
        .expect("opened");
    assert_eq!(*opened.keyfile_key, NEW_KEYFILE_KEY);
    assert_eq!(
        once_read(|| p.b.service.take_up_rekey(rekeyed(&p.b, &v))).await,
        Err(VerbError::Rekey(RekeyRefused::KeyfileNotRekeyed))
    );
    assert_eq!(
        *p.b.keys.keyfile_key.lock().expect("lock"),
        Some(KEYFILE_KEY)
    );
    // An edit b saves before it takes the re-key up goes nowhere yet: not
    // to the old document, which the left-out device can still read.
    engine_b.save(b"saved before the take-up");
    tokio::time::sleep(SETTLE).await;
    assert!(!net.offers(old_doc, p.db.author, b"saved before the take-up"));

    // Its vault changed to the new keyfile, b takes up the new document,
    // publishes there on the account's word, and lets go of the old one.
    // Taken up, that edit is what b publishes to the new document.
    p.b.keys.change_copy(NEW_KEYFILE_KEY);
    // Asked again with its copy already changed (a crash before the
    // take-up), b is given the same keyfile back.
    let again = once_read(|| p.b.service.rekeyed_factors(rekeyed(&p.b, &v)))
        .await
        .expect("opened again");
    assert_eq!(*again.keyfile_key, NEW_KEYFILE_KEY);
    assert_eq!(
        once_read(|| p.b.service.take_up_rekey(rekeyed(&p.b, &v))).await,
        Ok(new_doc)
    );
    naming(&p.b, &v, new_doc, fleet_vault).await;
    password_agrees(&p.b, &v).await;
    p.b.offers(new_doc, b"saved before the take-up").await;
    until("b to publish to the new document", || {
        p.b.status(&v).publish == PublishStatus::Current
    })
    .await;
    let b_node = Transport::node_id(&*p.b.service.node().await.expect("node"));
    until("b to let go of the old document", || {
        !net.is_open(b_node, old_doc)
    })
    .await;

    // Taken up, there is nothing left to take up; b takes its part at the
    // new epoch.
    assert_eq!(
        once_read(|| p.b.service.take_up_rekey(rekeyed(&p.b, &v))).await,
        Err(VerbError::Rekey(RekeyRefused::NotMovedOn))
    );
    assert_eq!(
        once_read(|| p.b.service.take_part(take_part_request(&p))).await,
        Ok(taken(vec![IndexedVault {
            vault: v.clone(),
            fleet_vault,
        }]))
    );
}

/// A node lost once a vault has moved to its new document: the vault syncs
/// there over the node bound next, and the old document stays left.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_node_lost_as_a_vault_moves_leaves_it_on_the_new_document() {
    let net = FakeNet::default();
    let p = pair(&net, tunables()).await;
    let v = vault("v");
    let (old_doc, fleet_vault) = indexed_on_both(&p, &v).await;
    let engine_b = unlock_agreeing(&p.b, &v).await;
    let new_doc = rekey(&p, fleet_vault, &[&p.b]).await;
    until("b to read its seal", || sealed_to(&p.b, fleet_vault, 1)).await;
    p.b.keys.change_copy(NEW_KEYFILE_KEY);
    assert_eq!(
        once_read(|| p.b.service.take_up_rekey(rekeyed(&p.b, &v))).await,
        Ok(new_doc)
    );
    net.lose(p.b.node().expect("node"));
    naming(&p.b, &v, new_doc, fleet_vault).await;
    until("a rebind", || p.b.binds.load(Ordering::SeqCst) == 2).await;
    password_agrees(&p.b, &v).await;
    engine_b.save(b"saved after the loss");
    p.b.offers(new_doc, b"saved after the loss").await;
    until("b to let go of the old document", || {
        !net.is_open(p.b.node().expect("node"), old_doc)
    })
    .await;
    assert!(!net.offers(old_doc, p.db.author, b"saved after the loss"));
}

/// While the account may be moving to a new fleet document, a re-key isn't
/// taken up from the old one: what it reads there may not be what the
/// account keeps the vault at.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_rekey_is_not_taken_up_while_the_account_is_moving() {
    let net = FakeNet::default();
    let p = pair(&net, tunables()).await;
    let v = vault("v");
    let (_, fleet_vault) = indexed_on_both(&p, &v).await;
    let (dc, _c) = third_device(&net, &p).await;
    rekey(&p, fleet_vault, &[&p.a, &p.b]).await;
    until("a to see the vault moved on", || {
        p.a.status(&v).publish == PublishStatus::MovedOn
    })
    .await;
    until("a to read its seal", || sealed_to(&p.a, fleet_vault, 1)).await;
    once_read(|| p.a.service.rekeyed_factors(rekeyed(&p.a, &v)))
        .await
        .expect("opened before the move");

    // a removes c, which holds no vault, so the removal re-keys none.
    p.a.service
        .remove_device(RemoveDevice {
            removed: dc.fleet_id(),
            rekeyed: Vec::new(),
            ..removing_b(&p, fleet_vault)
        })
        .await
        .expect("removed");
    assert_eq!(
        p.a.service
            .rekeyed_factors(rekeyed(&p.a, &v))
            .await
            .map(drop),
        Err(VerbError::MoveInFlight)
    );
    assert_eq!(
        p.a.service.take_up_rekey(rekeyed(&p.a, &v)).await,
        Err(VerbError::MoveInFlight)
    );
}

/// While a member follows the account to a new fleet document, its edits
/// to an indexed vault stay off the vault's document: the read it is
/// leaving may not say where the account keeps the vault now. Once it reads
/// the new document, and the vault wasn't re-keyed, it publishes them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_edit_is_held_back_while_the_account_moves() {
    let net = FakeNet::default();
    let p = pair(&net, tunables()).await;
    let v = vault("v");
    let (doc, fleet_vault) = indexed_on_both(&p, &v).await;
    let (dc, _c) = third_device(&net, &p).await;
    let engine_b = unlock_agreeing(&p.b, &v).await;

    // a removes c, which holds no vault: v isn't re-keyed.
    let moved =
        p.a.service
            .remove_device(RemoveDevice {
                removed: dc.fleet_id(),
                rekeyed: Vec::new(),
                ..removing_b(&p, fleet_vault)
            })
            .await
            .expect("removed");
    until("b to see the account moving", || {
        p.b.status(&v).publish == PublishStatus::AwaitingFleetRead
    })
    .await;
    // Nor is the document shared: a ticket makes a writer that holds
    // nothing back.
    assert!(matches!(
        p.b.service.share_ticket(v.clone()).await,
        Err(VerbError::FleetUnread)
    ));
    engine_b.save(b"saved while moving");
    tokio::time::sleep(SETTLE).await;
    assert!(!net.offers(doc, p.db.author, b"saved while moving"));

    p.b.service
        .set_account(Some(config(&p.account, &moved.fleet_key, moved.doc)))
        .await
        .expect("named");
    p.b.offers(doc, b"saved while moving").await;
    until("b to report the copy current", || {
        p.b.status(&v).publish == PublishStatus::Current
    })
    .await;
}

/// A document the account moved a vault off is shared with no one: a
/// device paired from its ticket would publish there, where a device the
/// re-key left out still reads.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_document_a_rekey_moved_a_vault_off_isnt_shared() {
    let net = FakeNet::default();
    let p = pair(&net, tunables()).await;
    let v = vault("v");
    let (old_doc, fleet_vault) = indexed_on_both(&p, &v).await;
    p.b.service
        .share_ticket(v.clone())
        .await
        .expect("shared before the move");
    rekey(&p, fleet_vault, &[&p.a, &p.b]).await;
    until("b to see the vault moved on", || {
        p.b.status(&v).publish == PublishStatus::MovedOn
    })
    .await;
    assert!(matches!(
        p.b.service.share_ticket(v.clone()).await,
        Err(VerbError::MovedOn)
    ));
    // Nor is it let go as one the account doesn't index.
    assert_eq!(
        once_read(|| p.b.service.release_and_remove(v.clone())).await,
        Err(VerbError::MovedOn)
    );
    // Nor by a list that names the vault by no id: the move is proven
    // from the document all the same.
    p.b.service
        .set_desired(vec![wanted(&v, Some(old_doc))])
        .await
        .expect("desired");
    assert!(matches!(
        p.b.service.share_ticket(v.clone()).await,
        Err(VerbError::MovedOn)
    ));
}

/// A removal left unfinished lets go of the documents only it names, the
/// re-keyed vault's new one as well as the new fleet document, when the
/// client unnames the account.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unfinished_removal_lets_go_of_its_rekeyed_document_when_the_account_is_unnamed() {
    let net = FakeNet::default();
    let p = pair(&net, tunables()).await;
    let v = vault("v");
    let (_, fleet_vault) = indexed_on_both(&p, &v).await;
    let made = net.docs_made();
    // Nothing lands on the old document, so the removal stays unfinished.
    *lock(&p.a.faults().fail_set_entry_in_after) = Some((p.fleet, 0));
    let cut_short = once_read(|| p.a.service.remove_device(removing_b(&p, fleet_vault))).await;
    assert!(
        matches!(
            cut_short,
            Err(RemoveDeviceError::Verb(VerbError::Transport(_)))
        ),
        "{cut_short:?}"
    );
    let (fleet_doc, vault_doc) = (made_doc(made + 1), made_doc(made + 2));
    let a_node = Transport::node_id(&*p.a.service.node().await.expect("node"));
    assert!(net.is_open(a_node, vault_doc));
    p.a.service.set_account(None).await.expect("unnamed");
    for doc in [fleet_doc, vault_doc] {
        until("a to let go of each document the removal made", || {
            !net.is_open(a_node, doc)
        })
        .await;
    }
}

/// An edit saved while a removal is under way, held back as the account
/// moves, is published as soon as the removal is refused: not on the next
/// safety tick. Nor does it wait, or get lost, when the other device offers
/// back an older copy of this one's meanwhile.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_edit_held_back_by_a_refused_removal_is_published_at_once() {
    let net = FakeNet::default();
    let slow_tick = Tunables {
        safety_tick: WAIT_LIMIT * 2,
        ..tunables()
    };
    let p = pair(&net, slow_tick).await;
    let v = vault("v");
    let (doc, fleet_vault) = indexed_on_both(&p, &v).await;
    let engine_a = unlock_agreeing(&p.a, &v).await;
    // b takes nothing from a: it offers its own file, then what the test has
    // it save.
    let engine_b = unlock_agreeing(&p.b, &v).await;
    engine_b.script(|_| Ok(IngestOutcome::NoChange));
    // a has moved on from `earlier`, so b offering it is b being behind.
    for copy in [b"earlier".as_slice(), b"later"] {
        engine_a.save(copy);
        p.a.offers(doc, copy).await;
    }

    p.a.faults().hang_pairing.store(true, Ordering::SeqCst);
    let (refused, ()) = tokio::join!(
        once_read(|| p
            .a
            .service
            .remove_device(refused_once_made(&p, fleet_vault))),
        async {
            // Probe edits until a round shows the removal under way, then
            // save the one under test.
            let mut probes = 0u32;
            until("a to hold edits as the account moves", || {
                probes += 1;
                engine_a.save(format!("probe {probes}").as_bytes());
                p.a.status(&v).publish == PublishStatus::AwaitingFleetRead
            })
            .await;
            engine_a.save(b"saved while removing");
            engine_b.save(b"earlier");
            p.b.offers(doc, b"earlier").await;
            until("a to merge b's older copy", || {
                lock(&engine_a.ingested)
                    .iter()
                    .any(|(_, copy)| copy == b"earlier")
            })
            .await;
            tokio::time::sleep(SETTLE).await;
            assert!(!net.offers(doc, p.da.author, b"saved while removing"));
            p.a.faults().hang_pairing.store(false, Ordering::SeqCst);
        }
    );
    assert!(matches!(refused, Err(RemoveDeviceError::Refused(_))));
    p.a.offers(doc, b"saved while removing").await;
}

/// A removal refused after the service made its new documents (the fleet
/// document, and the re-keyed vault's) lets go of both.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_removal_lets_go_of_each_document_it_made() {
    let net = FakeNet::default();
    let p = pair(&net, tunables()).await;
    let (_, fleet_vault) = indexed_on_both(&p, &vault("v")).await;
    let made = net.docs_made();
    assert!(matches!(
        once_read(|| p.a.service.remove_device(refused_once_made(&p, fleet_vault))).await,
        Err(RemoveDeviceError::Refused(RemovalRefused::NotHeldByRemover(id))) if id == fleet_vault
    ));
    assert_eq!(net.docs_made(), made + 2);
    let a_node = Transport::node_id(&*p.a.service.node().await.expect("node"));
    for doc in [made_doc(made + 1), made_doc(made + 2)] {
        until("a to let go of each document made", || {
            net.drops_started().contains(&(a_node, doc))
        })
        .await;
    }
}

/// A removal stopped short of its tombstone, whose device then follows the
/// successor it wrote itself, keeps the re-keyed vault's new document: the
/// members take the re-key up from it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_removal_following_its_own_successor_keeps_the_rekeyed_document() {
    let net = FakeNet::default();
    let p = pair(&net, tunables()).await;
    let v = vault("v");
    let (_, fleet_vault) = indexed_on_both(&p, &v).await;
    let made = net.docs_made();
    // The old document takes a's key and ticket and the successor, but not
    // the tombstone.
    *lock(&p.a.faults().fail_set_entry_in_after) = Some((p.fleet, 2));
    let cut_short = once_read(|| p.a.service.remove_device(removing_b(&p, fleet_vault))).await;
    assert!(
        matches!(
            cut_short,
            Err(RemoveDeviceError::Verb(VerbError::Transport(_)))
        ),
        "{cut_short:?}"
    );
    let (fleet_doc, vault_doc) = (made_doc(made + 1), made_doc(made + 2));
    until("a to follow its own successor", || {
        p.a.service
            .account_status()
            .moved
            .is_some_and(|moved| moved.doc == fleet_doc)
    })
    .await;
    tokio::time::sleep(SETTLE).await;
    let a_node = Transport::node_id(&*p.a.service.node().await.expect("node"));
    assert!(net.is_open(a_node, vault_doc));
}

/// What a member saves once it has seen the vault moved on stays off the
/// old document across a relaunch too: until the account is read again,
/// a vault the list names an id for publishes nothing, and that first read
/// (carrying the entries the last one kept) says it moved on.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_edit_held_back_from_the_old_document_stays_held_across_a_relaunch() {
    let net = FakeNet::default();
    let p = pair(&net, tunables()).await;
    let v = vault("v");
    let (old_doc, fleet_vault) = indexed_on_both(&p, &v).await;
    let engine_b = unlock_agreeing(&p.b, &v).await;
    rekey(&p, fleet_vault, &[&p.a, &p.b]).await;
    until("b to see the vault moved on", || {
        p.b.status(&v).publish == PublishStatus::MovedOn
    })
    .await;
    engine_b.save(b"saved after the move");
    tokio::time::sleep(SETTLE).await;
    drop(engine_b);
    p.b.service.shutdown().await;

    // Relaunched, with every fleet read waiting.
    p.b.faults().hang_list_all.store(true, Ordering::SeqCst);
    let again = p.b.relaunch();
    naming(&again, &v, old_doc, fleet_vault).await;
    again
        .service
        .set_account(Some(config(&p.account, &p.key, p.fleet)))
        .await
        .expect("account");
    tokio::time::sleep(SETTLE).await;
    assert!(!net.offers(old_doc, p.db.author, b"saved after the move"));
    assert_eq!(again.status(&v).publish, PublishStatus::AwaitingFleetRead);

    // Read again, the account says the vault moved on.
    p.b.faults().hang_list_all.store(false, Ordering::SeqCst);
    until("the relaunched b to see the vault moved on", || {
        again.status(&v).publish == PublishStatus::MovedOn
    })
    .await;
    tokio::time::sleep(SETTLE).await;
    assert!(!net.offers(old_doc, p.db.author, b"saved after the move"));
}

/// The removal the service runs, end to end on the remover: removing b
/// re-keys the vault b synced, sealed to a alone; once a names the move,
/// taking part seals a again the vault only it syncs, which the removal
/// carried over as it stood, and a takes the re-key up from what the
/// removal sealed it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_remover_takes_up_its_rekey_and_takes_part_again_in_what_it_kept() {
    let net = FakeNet::default();
    let p = pair(&net, tunables()).await;
    let v = vault("v");
    let (rekeyed_doc, rekeyed_vault) = indexed_on_both(&p, &v).await;

    // A vault only a syncs, indexed by a.
    let kept = vault("kept");
    p.a.files.set(&kept, b"kept");
    let _engine = p.a.unlock(&kept).await;
    let kept_doc = p.a.service.create_doc(kept.clone()).await.expect("create");
    let list = |v_doc: DocId, kept_vault: Option<FleetVaultId>| {
        vec![
            VaultSyncWanted {
                fleet_vault: Some(rekeyed_vault),
                ..wanted(&v, Some(v_doc))
            },
            VaultSyncWanted {
                fleet_vault: kept_vault,
                ..wanted(&kept, Some(kept_doc))
            },
        ]
    };
    let kept_vault = index_named(&p, &kept, list(rekeyed_doc, None)).await;
    let a_takes_part = || {
        p.a.service.take_part(TakePart {
            vault_key: p.da.vault_key(),
        })
    };

    let moved = once_read(|| p.a.service.remove_device(removing_b(&p, rekeyed_vault)))
        .await
        .expect("removed");
    p.a.service
        .set_account(Some(config(&p.account, &moved.fleet_key, moved.doc)))
        .await
        .expect("named");
    until("a to see the vault moved on", || {
        p.a.status(&v).publish == PublishStatus::MovedOn
    })
    .await;
    let taken = once_read(a_takes_part).await;
    assert!(
        taken.expect("taken").indexed.contains(&IndexedVault {
            vault: kept.clone(),
            fleet_vault: kept_vault,
        }),
        "a takes part again in the vault it kept"
    );

    let opened = once_read(|| p.a.service.rekeyed_factors(rekeyed(&p.a, &v)))
        .await
        .expect("opened");
    assert_eq!(*opened.keyfile_key, NEW_KEYFILE_KEY);
    p.a.keys.change_copy(NEW_KEYFILE_KEY);
    let new_doc = once_read(|| p.a.service.take_up_rekey(rekeyed(&p.a, &v)))
        .await
        .expect("taken up");
    assert_ne!(new_doc, rekeyed_doc);
    // The removal proved the move with the old document's secret, in the
    // epoch the account signed.
    assert!(
        indexed(&p.a, rekeyed_vault)
            .expect("indexed")
            .move_proven_from(&access(rekeyed_doc), &KEYFILE_KEY)
    );
    p.a.service
        .set_desired(list(new_doc, Some(kept_vault)))
        .await
        .expect("desired");
    let taken = once_read(a_takes_part).await;
    assert!(
        taken.expect("taken").indexed.contains(&IndexedVault {
            vault: v.clone(),
            fleet_vault: rekeyed_vault,
        }),
        "a takes part in the re-keyed vault at its new epoch"
    );
}

/// A remover that hasn't taken a vault's re-key up yet doesn't re-key it
/// again: it would prove the move from a document nobody syncs the vault
/// on, stranding every member. It takes the first re-key up first.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_removal_refuses_a_vault_whose_last_rekey_the_remover_hasnt_taken_up() {
    let net = FakeNet::default();
    let p = pair(&net, tunables()).await;
    let v = vault("v");
    let (_, fleet_vault) = indexed_on_both(&p, &v).await;

    // c, a current device of the account, to remove second.
    let (dc, _c) = third_device(&net, &p).await;

    let moved = once_read(|| p.a.service.remove_device(removing_b(&p, fleet_vault)))
        .await
        .expect("removed");
    p.a.service
        .set_account(Some(config(&p.account, &moved.fleet_key, moved.doc)))
        .await
        .expect("named");
    until("a to see the vault moved on", || {
        p.a.status(&v).publish == PublishStatus::MovedOn
    })
    .await;
    let removing_c = || RemoveDevice {
        removed: dc.fleet_id(),
        ..removing_b(&p, fleet_vault)
    };
    assert!(matches!(
        once_read(|| p.a.service.remove_device(removing_c())).await,
        Err(RemoveDeviceError::Refused(RemovalRefused::NotHeldByRemover(id))) if id == fleet_vault
    ));
}

/// A removal isn't planned from a read that mixes a device's older records,
/// replaced since they were listed, with newer ones: it would re-key the
/// vault from where it was before a re-key it was already told of. Once the
/// document is listed as it is, the removal is told to take that re-key up.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_removal_waits_out_a_read_of_records_replaced_since_they_were_listed() {
    let net = FakeNet::default();
    let p = pair(&net, tunables()).await;
    let v = vault("v");
    let (old_doc, fleet_vault) = indexed_on_both(&p, &v).await;
    let (dc, _c) = third_device(&net, &p).await;
    let before = net.written_by(p.fleet, p.da.author);
    // b has a's older records in its store, but none from an earlier read.
    p.b.service.shutdown().await;
    assert_eq!(rekeys(&p, &p.a, &v, &[&p.a, &p.b]).await, Ok(()));
    *lock(&p.b.faults().listed_before_replaced) = before;
    let b = p.b.relaunch();
    naming(&b, &v, old_doc, fleet_vault).await;
    b.service
        .set_account(Some(config(&p.account, &p.key, p.fleet)))
        .await
        .expect("account");
    let removing_c = || RemoveDevice {
        removed: dc.fleet_id(),
        account: p.account.keys(),
        rekeyed: vec![RekeyedVaultInput {
            vault_id: fleet_vault,
            keyfile_key: Zeroizing::new(NEW_KEYFILE_KEY),
            members: vec![p.da.fleet_id(), p.db.fleet_id()],
            new_password: None,
        }],
        written_off: Vec::new(),
    };
    until("b to read the document", || {
        b.service.account_status().last_read_ms.is_some()
            || b.service.account_status().problems == [AccountProblem::Incomplete]
    })
    .await;
    let made = net.docs_made();
    for _ in 0..3 {
        let early = b.service.remove_device(removing_c()).await;
        assert!(
            matches!(early, Err(RemoveDeviceError::Verb(VerbError::FleetUnread))),
            "{early:?}"
        );
        tokio::time::sleep(SETTLE).await;
    }
    assert_eq!(net.docs_made(), made);

    lock(&b.faults().listed_before_replaced).clear();
    assert!(matches!(
        once_read(|| b.service.remove_device(removing_c())).await,
        Err(RemoveDeviceError::Refused(RemovalRefused::NotHeldByRemover(id))) if id == fleet_vault
    ));
}

/// A removal re-keys nothing from a read that newer records have overtaken,
/// though that read missed nothing: a re-keyed the vault since, and a
/// removal by b from where the vault was before would shut a out of it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_removal_waits_out_a_read_that_newer_records_have_overtaken() {
    let net = FakeNet::default();
    let p = pair(&net, tunables()).await;
    let v = vault("v");
    let (_, fleet_vault) = indexed_on_both(&p, &v).await;
    let (dc, _c) = third_device(&net, &p).await;
    let b = &p.b.service;
    until("b to read all three", || {
        b.account_status()
            .read
            .is_some_and(|read| read.view.devices.len() == 3)
    })
    .await;
    // b has read a's older records, and still finds them after the re-key.
    *lock(&p.b.faults().read_before_replaced) = net.written_by(p.fleet, p.da.author);
    assert_eq!(rekeys(&p, &p.a, &v, &[&p.a, &p.b]).await, Ok(()));
    tokio::time::sleep(SETTLE).await;
    lock(&p.b.faults().read_before_replaced).clear();

    let removed = once_read(|| {
        b.remove_device(RemoveDevice {
            removed: dc.fleet_id(),
            account: p.account.keys(),
            rekeyed: vec![RekeyedVaultInput {
                vault_id: fleet_vault,
                keyfile_key: Zeroizing::new(NEW_KEYFILE_KEY),
                members: vec![p.da.fleet_id(), p.db.fleet_id()],
                new_password: None,
            }],
            written_off: Vec::new(),
        })
    })
    .await;
    assert!(
        matches!(
            removed,
            Err(RemoveDeviceError::Refused(RemovalRefused::NotHeldByRemover(id))) if id == fleet_vault
        ),
        "{removed:?}"
    );
}

/// A removal cut short before any other device could see it, and asked again
/// once the vault has been re-keyed without it, doesn't finish as planned:
/// that would re-key the vault from where it no longer is.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_removal_nobody_saw_isnt_finished_once_the_vault_has_moved() {
    let net = FakeNet::default();
    let p = pair(&net, tunables()).await;
    let v = vault("v");
    let (old_doc, fleet_vault) = indexed_on_both(&p, &v).await;
    let (dc, _c) = third_device(&net, &p).await;
    let b = &p.b.service;
    let remove_c = || {
        b.remove_device(RemoveDevice {
            removed: dc.fleet_id(),
            account: p.account.keys(),
            rekeyed: vec![RekeyedVaultInput {
                vault_id: fleet_vault,
                keyfile_key: Zeroizing::new(NEW_KEYFILE_KEY),
                members: vec![p.da.fleet_id(), p.db.fleet_id()],
                new_password: None,
            }],
            written_off: Vec::new(),
        })
    };
    let made = net.docs_made();
    lock(&p.b.faults().fail_set_entry_in).insert(p.fleet);
    let cut_short = once_read(remove_c).await;
    assert!(
        matches!(
            cut_short,
            Err(RemoveDeviceError::Verb(VerbError::Transport(_)))
        ),
        "{cut_short:?}"
    );
    let new_docs = docs_since(&net, made);
    assert_eq!(new_docs.len(), 2, "the account's and the vault's");
    lock(&p.b.faults().fail_set_entry_in).clear();

    assert_eq!(rekeys(&p, &p.a, &v, &[&p.a, &p.b]).await, Ok(()));
    until("b to read that the vault moved", || {
        b.account_status().read.is_some_and(|read| {
            read.view
                .vaults
                .iter()
                .any(|entry| entry.vault_id == fleet_vault && entry.doc_id != old_doc.0)
        })
    })
    .await;
    let asked_again = once_read(remove_c).await;
    assert!(
        matches!(
            asked_again,
            Err(RemoveDeviceError::Refused(RemovalRefused::NotHeldByRemover(id))) if id == fleet_vault
        ),
        "{asked_again:?}"
    );
    // A record that failed to land may land yet, naming them.
    for doc in new_docs {
        assert!(net.in_store(p.b.node().expect("a node"), doc), "{doc:?}");
    }
}

/// The documents made on `net` since `made` were.
fn docs_since(net: &FakeNet, made: u64) -> Vec<DocId> {
    (made + 1..=net.docs_made()).map(made_doc).collect()
}

/// A vault re-keyed elsewhere while a removal is under way, after it was
/// first checked, still stops it: nothing the others follow is written.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_removal_overtaken_while_it_runs_doesnt_finish() {
    let net = FakeNet::default();
    // Held for as long as another device's whole re-key takes.
    let tuned = Tunables {
        transport_call_timeout: WAIT_LIMIT,
        ..tunables()
    };
    let p = pair(&net, tuned).await;
    let v = vault("v");
    let (_, fleet_vault) = indexed_on_both(&p, &v).await;
    let (dc, _c) = third_device(&net, &p).await;
    let b = &p.b.service;
    let remove_c = || {
        b.remove_device(RemoveDevice {
            removed: dc.fleet_id(),
            account: p.account.keys(),
            rekeyed: vec![RekeyedVaultInput {
                vault_id: fleet_vault,
                keyfile_key: Zeroizing::new(NEW_KEYFILE_KEY),
                members: vec![p.da.fleet_id(), p.db.fleet_id()],
                new_password: None,
            }],
            written_off: Vec::new(),
        })
    };
    // Held once it has its new document to make, past its first check.
    let made = net.docs_made();
    let holding = async {
        until("the removal to make a document", || net.docs_made() > made).await;
        let new_docs = docs_since(&net, made);
        assert_eq!(rekeys(&p, &p.a, &v, &[&p.a, &p.b]).await, Ok(()));
        *lock(&p.b.faults().hang_share_ticket_of) = None;
        new_docs
    };
    *lock(&p.b.faults().hang_share_ticket_of) = Some(made_doc(made + 1));
    let (removed, new_docs) = tokio::join!(once_read(remove_c), holding);
    assert!(
        matches!(
            removed,
            Err(RemoveDeviceError::Refused(RemovalRefused::NotHeldByRemover(id))) if id == fleet_vault
        ),
        "{removed:?}"
    );
    for doc in new_docs {
        until("the document it made to go", || {
            !net.in_store(p.b.node().expect("a node"), doc)
        })
        .await;
    }
}

/// A removal refuses to re-key a vault the remover's list doesn't name by
/// its id in the account: without the id, the remover would neither stop
/// publishing to the old document nor be able to take its own re-key up.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_removal_refuses_a_vault_the_removers_list_doesnt_name_by_its_id() {
    let net = FakeNet::default();
    let p = pair(&net, tunables()).await;
    let v = vault("v");
    let (doc, fleet_vault) = indexed_on_both(&p, &v).await;
    p.a.service
        .set_desired(vec![wanted(&v, Some(doc))])
        .await
        .expect("listed without its id");
    assert!(matches!(
        once_read(|| p.a.service.remove_device(removing_b(&p, fleet_vault))).await,
        Err(RemoveDeviceError::Refused(RemovalRefused::NotHeldByRemover(id))) if id == fleet_vault
    ));
}

/// An edit held back while the account moves stays held through a first
/// read of the new account document that missed entries (its writers not
/// known yet, here a listing over the cap), as that read may have missed
/// where the account keeps the vault now; it is published once a read
/// shows the vault is still kept on its document.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_edit_held_back_while_the_account_moves_stays_held_through_an_incomplete_read() {
    let net = FakeNet::default();
    let p = pair(&net, tunables()).await;
    let v = vault("v");
    let (doc, fleet_vault) = indexed_on_both(&p, &v).await;
    let (dc, _c) = third_device(&net, &p).await;
    let engine_b = unlock_agreeing(&p.b, &v).await;

    // a removes c, which holds no vault: v isn't re-keyed.
    let moved =
        p.a.service
            .remove_device(RemoveDevice {
                removed: dc.fleet_id(),
                rekeyed: Vec::new(),
                ..removing_b(&p, fleet_vault)
            })
            .await
            .expect("removed");
    until("b to follow", || {
        p.b.service.account_status().moved.is_some()
    })
    .await;
    engine_b.save(b"saved while moving");
    tokio::time::sleep(SETTLE).await;
    assert!(!net.offers(doc, p.db.author, b"saved while moving"));

    p.b.faults().flooded.store(true, Ordering::SeqCst);
    p.b.service
        .set_account(Some(config(&p.account, &moved.fleet_key, moved.doc)))
        .await
        .expect("named");
    until("b's read to miss entries", || {
        p.b.service
            .account_status()
            .problems
            .contains(&AccountProblem::TooManyEntries)
    })
    .await;
    tokio::time::sleep(SETTLE).await;
    assert!(!net.offers(doc, p.db.author, b"saved while moving"));
    assert_eq!(p.b.status(&v).publish, PublishStatus::AwaitingFleetRead);

    p.b.faults().flooded.store(false, Ordering::SeqCst);
    p.b.offers(doc, b"saved while moving").await;
    until("b to report the copy current", || {
        p.b.status(&v).publish == PublishStatus::Current
    })
    .await;
}

/// A vault held because the account's reads miss entries is freed as soon
/// as a later read, still missing entries, indexes it on its document: the
/// roster and standing are the same either side, so that read alone must
/// let it publish.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_vault_held_by_a_read_that_missed_entries_is_freed_by_a_later_one_indexing_it() {
    const UNSERVED: AuthorId = AuthorId([0x5a; 32]);
    let net = FakeNet::default();
    let slow_tick = Tunables {
        safety_tick: WAIT_LIMIT * 2,
        ..tunables()
    };
    let p = pair(&net, slow_tick).await;
    let v = vault("v");
    let fleet_vault = [0x42; 16];
    let doc = syncing(&p, &v, Some(fleet_vault)).await;
    let engine_b = p.b.unlock(&v).await;

    // An entry nobody serves: every read of the account from now misses it.
    let hash = net.write(p.fleet, UNSERVED, b"unserved", b"unserved".repeat(4));
    net.hang_fetch(hash);
    until("b's reads to miss entries", || {
        p.b.service
            .account_status()
            .problems
            .contains(&AccountProblem::Incomplete)
    })
    .await;
    engine_b.save(b"saved before it was indexed");
    until("b to hold it", || {
        p.b.status(&v).publish == PublishStatus::AwaitingFleetRead
    })
    .await;
    assert!(!net.offers(doc, p.db.author, b"saved before it was indexed"));

    p.a.service
        .write_fleet(FleetRecord::VaultEpoch(p.account.vault_epoch(
            fleet_vault,
            doc,
            1,
        )))
        .await
        .expect("indexed");
    password_agrees(&p.b, &v).await;
    p.b.offers(doc, b"saved before it was indexed").await;
}

/// A device still syncing a document a re-key moved the vault off, its list
/// naming the vault by no id, is refused indexing it as a new vault: no id
/// is minted for an abandoned document.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_document_a_rekey_moved_a_vault_off_isnt_indexed_as_a_new_vault() {
    let net = FakeNet::default();
    let p = pair(&net, tunables()).await;
    let v = vault("v");
    let (doc, fleet_vault) = indexed_on_both(&p, &v).await;
    rekey(&p, fleet_vault, &[&p.b]).await;
    until("b to see the vault moved on", || {
        p.b.status(&v).publish == PublishStatus::MovedOn
    })
    .await;
    p.b.service
        .set_desired(vec![wanted(&v, Some(doc))])
        .await
        .expect("listed without its id");
    assert_eq!(
        once_read(|| p.b.service.index_vault(IndexVault {
            vault: v.clone(),
            account: p.account.keys(),
            vault_key: p.db.vault_key(),
        }))
        .await,
        Err(IndexVaultError::Refused(IndexRefused::DocMovedOff(
            fleet_vault
        )))
    );
}

/// A vault the list names by an id is never told to rename to the id a
/// re-key moved off its document: named by that id, the vault is indexed
/// on the new document; named by an id the account doesn't index, it has
/// left the account.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_named_vault_on_a_document_a_rekey_moved_off_is_given_no_id() {
    let net = FakeNet::default();
    let p = pair(&net, tunables()).await;
    let v = vault("v");
    let (doc, fleet_vault) = indexed_on_both(&p, &v).await;
    rekey(&p, fleet_vault, &[&p.a]).await;
    until("b to see the vault moved on", || {
        p.b.status(&v).publish == PublishStatus::MovedOn
    })
    .await;
    let index = || {
        p.b.service.index_vault(IndexVault {
            vault: v.clone(),
            account: p.account.keys(),
            vault_key: p.db.vault_key(),
        })
    };
    assert_eq!(
        once_read(index).await,
        Err(IndexVaultError::Refused(IndexRefused::IndexedElsewhere))
    );
    let other: FleetVaultId = [0xee; 16];
    naming(&p.b, &v, doc, other).await;
    assert_eq!(once_read(index).await, Err(IndexVaultError::NotHandedOut));
}

/// A vault the list names by the id this device handed out, on a document
/// another device indexed and a re-key then moved off, is refused naming
/// the moved vault's id: a pending vault may still be renamed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_handed_out_vault_on_a_document_a_rekey_moved_off_is_given_the_moved_id() {
    let net = FakeNet::default();
    let p = pair(&net, tunables()).await;
    let v = vault("v");
    let doc = syncing(&p, &v, None).await;
    let index = || {
        p.b.service.index_vault(IndexVault {
            vault: v.clone(),
            account: p.account.keys(),
            vault_key: p.db.vault_key(),
        })
    };
    let Ok(IndexOutcome::ToName(handed_out)) = once_read(index).await else {
        panic!("an id to name");
    };
    naming(&p.b, &v, doc, handed_out).await;
    let fleet_vault = index_alone(&p, &v, doc).await;
    assert_ne!(fleet_vault, handed_out);
    for peer in [&p.a, &p.b] {
        until("the vault to be read indexed", || {
            indexed(peer, fleet_vault).is_some()
        })
        .await;
    }
    let moved_to = rekey(&p, fleet_vault, &[&p.a]).await;
    until("b to read the vault moved", || {
        indexed(&p.b, fleet_vault).is_some_and(|vault| vault.doc_id == moved_to.0)
    })
    .await;
    assert_eq!(
        once_read(index).await,
        Err(IndexVaultError::Refused(IndexRefused::DocMovedOff(
            fleet_vault
        )))
    );
}

/// A keyfile key the account didn't commit to for the new epoch is never
/// sealed: b, holding the new document's ticket, can't seal itself a key of
/// its own, and takes up the committed one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_keyfile_key_the_epoch_doesnt_commit_to_isnt_sealed() {
    let net = FakeNet::default();
    let p = pair(&net, tunables()).await;
    let v = vault("v");
    let (_, fleet_vault) = indexed_on_both(&p, &v).await;
    let new_doc = rekey(&p, fleet_vault, &[&p.b]).await;
    let node = p.a.service.node().await.expect("node");
    let ticket = node.share_ticket(new_doc).await.expect("ticket");
    let epoch = p.account.moved_epoch(fleet_vault, new_doc, NEW_EPOCH, None);
    assert_eq!(
        VaultSecrets::seal(
            &p.db.fleet_id(),
            &EpochBinding::from(&epoch),
            &epoch.checks(),
            &p.db.enrolment,
            &HeldSecrets {
                ticket: ticket.as_bytes(),
                doc_secret: &access(new_doc).secret,
                factors: &factors([0x3c; 32]),
                move_keys: &[],
            },
        ),
        Err(SealSecretsError::NotCommitted)
    );
    until("b to read the seal", || sealed_to(&p.b, fleet_vault, 1)).await;
    let opened = once_read(|| p.b.service.rekeyed_factors(rekeyed(&p.b, &v)))
        .await
        .expect("opened");
    assert_eq!(*opened.keyfile_key, NEW_KEYFILE_KEY);
}

/// Nor does it reach the old document while the client names no account:
/// with no read to say the vault hasn't moved, a vault the list names an
/// id in the account for publishes nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_edit_held_back_from_the_old_document_stays_held_with_no_account_named() {
    let net = FakeNet::default();
    let p = pair(&net, tunables()).await;
    let v = vault("v");
    let (old_doc, fleet_vault) = indexed_on_both(&p, &v).await;
    let engine_b = unlock_agreeing(&p.b, &v).await;
    rekey(&p, fleet_vault, &[&p.a, &p.b]).await;
    until("b to see the vault moved on", || {
        p.b.status(&v).publish == PublishStatus::MovedOn
    })
    .await;
    p.b.service.set_account(None).await.expect("none named");
    engine_b.save(b"saved with no account");
    tokio::time::sleep(SETTLE).await;
    assert!(!net.offers(old_doc, p.db.author, b"saved with no account"));
    assert_eq!(p.b.status(&v).publish, PublishStatus::AwaitingFleetRead);
}

/// A re-key is taken up only when the document the member syncs the vault
/// on proves the move: a current device that never held the vault, signing
/// an epoch with the account identity key, can't make that proof, and
/// can't move a member's vault onto a document and keyfile of its choosing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_rekey_its_old_document_doesnt_prove_is_refused() {
    let net = FakeNet::default();
    let p = pair(&net, tunables()).await;
    let v = vault("v");
    let (_, fleet_vault) = indexed_on_both(&p, &v).await;

    // c, a current device of the account that never synced the vault.
    let (_, c) = third_device(&net, &p).await;

    // It holds neither the old document nor its keyfile, so it can't prove
    // the move.
    rekey_by(&c, &p, fleet_vault, &[&p.b], MoveProof::Unproven).await;
    refused_unproven(&p, &v, fleet_vault).await;
}

/// Nor is a proof that names the document the member syncs the vault on but
/// was made without its keyfile: a device that knows the document's id and
/// epoch, but not the keyfile, can't forge it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_rekey_whose_proof_is_forged_is_refused() {
    let net = FakeNet::default();
    let p = pair(&net, tunables()).await;
    let v = vault("v");
    let (_, fleet_vault) = indexed_on_both(&p, &v).await;
    rekey_by(&p.a, &p, fleet_vault, &[&p.b], MoveProof::ForgedFromIndexed).await;
    until("b to read the seal", || sealed_to(&p.b, fleet_vault, 1)).await;
    assert_eq!(
        once_read(|| p.b.service.rekeyed_factors(rekeyed(&p.b, &v)))
            .await
            .map(drop),
        Err(VerbError::Rekey(RekeyRefused::MoveUnproven))
    );
    // Nor is the document joined, though b's copy opens with the keyfile.
    p.b.keys.change_copy(NEW_KEYFILE_KEY);
    assert_eq!(
        once_read(|| p.b.service.take_up_rekey(rekeyed(&p.b, &v))).await,
        Err(VerbError::Rekey(RekeyRefused::MoveUnproven))
    );
}

/// Nor is a proof by any other document taken: one the sealer holds proves
/// nothing about the document the member syncs the vault on.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_rekey_another_document_proves_is_refused() {
    let net = FakeNet::default();
    let p = pair(&net, tunables()).await;
    let v = vault("v");
    let (_, fleet_vault) = indexed_on_both(&p, &v).await;
    let other = net.new_doc();
    let a_node = Transport::node_id(&*p.a.service.node().await.expect("node"));
    net.store(a_node, other);
    rekey_by(&p.a, &p, fleet_vault, &[&p.b], MoveProof::From(other)).await;
    refused_unproven(&p, &v, fleet_vault).await;
}

/// b, sealed the re-key of `fleet_vault`, sees the vault moved on but
/// takes nothing up: the move isn't proven.
async fn refused_unproven(p: &Pair, v: &VaultId, fleet_vault: FleetVaultId) {
    until("b to read the seal", || sealed_to(&p.b, fleet_vault, 1)).await;
    until("b to see the vault moved on", || {
        p.b.status(v).publish == PublishStatus::MovedOn
    })
    .await;
    assert_eq!(
        once_read(|| p.b.service.rekeyed_factors(rekeyed(&p.b, v)))
            .await
            .map(drop),
        Err(VerbError::Rekey(RekeyRefused::MoveUnproven))
    );
    assert_eq!(
        once_read(|| p.b.service.take_up_rekey(rekeyed(&p.b, v))).await,
        Err(VerbError::Rekey(RekeyRefused::MoveUnproven))
    );
}

/// The user's word counts for one move and one device: not with another
/// device's code, whatever the device is called; not for another device than
/// the one that sealed the secrets, its own code typed or not; and not for
/// this device itself. Nor does it once the vault has moved again since they
/// were asked.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_users_word_counts_for_the_move_and_device_they_were_shown() {
    let net = FakeNet::default();
    let p = pair(&net, tunables()).await;
    let v = vault("v");
    let (_, fleet_vault) = indexed_on_both(&p, &v).await;
    rekey_by(&p.a, &p, fleet_vault, &[&p.a, &p.b], MoveProof::Unproven).await;
    refused_unproven(&p, &v, fleet_vault).await;
    let word = word_for(&p.b, &v, &p.da).await;
    // This device has a seal of its own that opens, as one that made a
    // re-key has.
    seal_too(&p.b, fleet_vault, &p.b).await;
    until("b to read its own seal", || sealed_to(&p.b, fleet_vault, 2)).await;
    let offer = offered(&p.b, &v).await.expect("offered");
    assert_eq!(offer.from, [p.da.fleet_id()], "never itself");

    let own = p.db.fleet_id();
    let own_code = DeviceCode::of(&own);
    let sealed_nothing = p.account.device().fleet_id();
    let refused = [
        (
            Vouch {
                device: sealed_nothing,
                code: DeviceCode::of(&sealed_nothing),
                ..word
            },
            RekeyRefused::OfferChanged,
        ),
        (
            Vouch {
                code: own_code,
                ..word
            },
            RekeyRefused::CodeDiffers,
        ),
        (
            Vouch {
                device: own,
                ..word
            },
            RekeyRefused::CodeDiffers,
        ),
        (
            Vouch {
                device: own,
                code: own_code,
                ..word
            },
            RekeyRefused::OfferChanged,
        ),
    ];
    for (word, reason) in refused {
        assert_eq!(
            once_read(|| p.b.service.rekeyed_factors(vouched(&p.b, &v, word)))
                .await
                .map(drop),
            Err(VerbError::Rekey(reason))
        );
        assert_eq!(
            once_read(|| p.b.service.take_up_rekey(vouched(&p.b, &v, word))).await,
            Err(VerbError::Rekey(reason))
        );
    }

    // The answer comes after a second move, by the same device.
    let later = NEW_EPOCH + 1;
    let members = [&p.a, &p.b];
    rekey_to(later, &p.a, &p, fleet_vault, &members, MoveProof::Unproven).await;
    until("b to read the second seal", || {
        indexed(&p.b, fleet_vault).is_some_and(|vault| {
            let sealed = |m: &VaultMember| m.device_id == own && !m.sealed.is_empty();
            vault.epoch == later && vault.members.iter().any(sealed)
        })
    })
    .await;
    assert_eq!(
        once_read(|| p.b.service.rekeyed_factors(vouched(&p.b, &v, word)))
            .await
            .map(drop),
        Err(VerbError::Rekey(RekeyRefused::OfferChanged))
    );
    let afresh = word_for(&p.b, &v, &p.da).await;
    assert_ne!(afresh.moved, word.moved);
    once_read(|| p.b.service.rekeyed_factors(vouched(&p.b, &v, afresh)))
        .await
        .expect("opened");
    // Nor does the step after the keyfile take the first answer.
    assert_eq!(
        once_read(|| p.b.service.take_up_rekey(vouched(&p.b, &v, word))).await,
        Err(VerbError::Rekey(RekeyRefused::OfferChanged))
    );
}

/// A take-up on the user's word that was cut short needs the word again,
/// though the epoch claims, falsely, to have moved from the document this
/// device is on, and then waits for a copy from the new document. A copy merged from that document meanwhile doesn't end the wait, nor
/// does a relaunch.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_vouched_take_up_cut_short_still_waits_for_a_copy() {
    for relaunched in [false, true] {
        let net = FakeNet::default();
        let p = pair(&net, tunables()).await;
        let v = vault("v");
        let (old_doc, fleet_vault) = indexed_on_both(&p, &v).await;
        let forged = MoveProof::ForgedFromIndexed;
        let moved = rekey_by(&p.a, &p, fleet_vault, &[&p.a, &p.b], forged).await;
        until("b to read the seal", || sealed_to(&p.b, fleet_vault, 1)).await;
        let word = word_for(&p.b, &v, &p.da).await;
        let opened = once_read(|| p.b.service.rekeyed_factors(vouched(&p.b, &v, word)))
            .await
            .expect("opened");
        p.b.keys.change_copy(*opened.keyfile_key);
        p.b.files.set(&v, b"b's");

        let engine_b = p.b.unlock(&v).await;
        // Newer than what a offered there already.
        net.publish_as(&p.da, old_doc, u64::MAX / 2, b"a's, from the old document");
        tokio::time::sleep(SETTLE).await;
        assert_eq!(engine_b.ingest_count(), 0, "from the document it leaves");
        let again;
        let (b, _engine_b) = if relaunched {
            drop(engine_b);
            p.b.service.shutdown().await;
            again = p.b.relaunch();
            naming(&again, &v, old_doc, fleet_vault).await;
            again
                .service
                .set_account(Some(config(&p.account, &p.key, p.fleet)))
                .await
                .expect("account");
            let engine = again.unlock(&v).await;
            (&again, engine)
        } else {
            (&p.b, engine_b)
        };

        assert_eq!(
            once_read(|| b.service.take_up_rekey(rekeyed(b, &v))).await,
            Err(VerbError::Rekey(RekeyRefused::MoveUnproven))
        );
        assert_eq!(
            once_read(|| b.service.take_up_rekey(vouched(b, &v, word))).await,
            Ok(moved)
        );
        naming(b, &v, moved, fleet_vault).await;
        until("b to wait for a copy", || {
            b.status(&v).publish == PublishStatus::AwaitingSwitchOnCopy
        })
        .await;
        tokio::time::sleep(SETTLE).await;
        assert_eq!(net.entries_by(moved, p.db.author), 0);
    }
}

/// The wait outlasts the account being unread: a copy from the document the
/// vault leaves, merged before and saved meanwhile, doesn't end it, and nor
/// does establishing that document, read or not.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_vouched_take_up_still_waits_after_the_account_went_unread() {
    let net = FakeNet::default();
    let p = pair(&net, tunables()).await;
    let v = vault("v");
    let (old_doc, fleet_vault) = indexed_on_both(&p, &v).await;
    let engine = FakeEngine::new(&v, &p.b.files);
    engine.script(|_| Ok(IngestOutcome::Merged));
    p.b.attach(&v, &engine).await;
    let merged = engine.ingest_count();
    net.publish_as(&p.da, old_doc, u64::MAX / 2, b"a's, from the old document");
    until("b to merge it, unsaved", || engine.ingest_count() > merged).await;
    tokio::time::sleep(SETTLE).await;
    let forged = MoveProof::ForgedFromIndexed;
    let moved = rekey_by(&p.a, &p, fleet_vault, &[&p.a, &p.b], forged).await;
    until("b to read the seal", || sealed_to(&p.b, fleet_vault, 1)).await;
    let word = word_for(&p.b, &v, &p.da).await;
    let opened = once_read(|| p.b.service.rekeyed_factors(vouched(&p.b, &v, word)))
        .await
        .expect("opened");
    p.b.keys.change_copy(*opened.keyfile_key);
    assert_eq!(
        p.b.service.establish(v.clone(), old_doc).await,
        Err(VerbError::MovedOn)
    );

    p.b.service.set_account(None).await.expect("no account");
    engine.save(b"b's and a's");
    tokio::time::sleep(SETTLE).await;
    assert_eq!(
        p.b.service.establish(v.clone(), old_doc).await,
        Err(VerbError::FleetUnread)
    );
    p.b.service
        .set_account(Some(config(&p.account, &p.key, p.fleet)))
        .await
        .expect("account");

    assert_eq!(
        once_read(|| p.b.service.take_up_rekey(vouched(&p.b, &v, word))).await,
        Ok(moved)
    );
    naming(&p.b, &v, moved, fleet_vault).await;
    until("b to wait for a copy", || {
        p.b.status(&v).publish == PublishStatus::AwaitingSwitchOnCopy
    })
    .await;
    tokio::time::sleep(SETTLE).await;
    assert_eq!(net.entries_by(moved, p.db.author), 0);
}

/// Nor does the account naming the old document again end the wait: a copy
/// merged from there under the old keyfile, which the engine knows on sight,
/// doesn't open under the one the user's word brought. So a further move
/// proven under that keyfile is taken up, and still nothing is published.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_vouched_wait_outlasts_the_old_document_named_again() {
    let net = FakeNet::default();
    let p = pair(&net, tunables()).await;
    let v = vault("v");
    let (old_doc, fleet_vault) = indexed_on_both(&p, &v).await;
    let forged = MoveProof::ForgedFromIndexed;
    rekey_by(&p.a, &p, fleet_vault, &[&p.a, &p.b], forged).await;
    until("b to read the seal", || sealed_to(&p.b, fleet_vault, 1)).await;
    let word = word_for(&p.b, &v, &p.da).await;
    let opened = once_read(|| p.b.service.rekeyed_factors(vouched(&p.b, &v, word)))
        .await
        .expect("opened");
    p.b.keys.change_copy(*opened.keyfile_key);

    let back = p
        .account
        .moved_epoch(fleet_vault, old_doc, NEW_EPOCH + 1, None);
    let record = FleetRecord::VaultEpoch(back);
    p.a.service.write_fleet(record).await.expect("epoch");
    until("both to read the vault back on the old document", || {
        [&p.a, &p.b].iter().all(|peer| {
            indexed(peer, fleet_vault).is_some_and(|vault| vault.epoch == NEW_EPOCH + 1)
        })
    })
    .await;
    assert_eq!(
        once_read(|| p.b.service.take_up_rekey(vouched(&p.b, &v, word))).await,
        Err(VerbError::Rekey(RekeyRefused::NotMovedOn))
    );

    // Killed once the client had changed its copy to the new keyfile.
    p.b.files.set(&v, b"b's, under the new keyfile");
    p.b.service.shutdown().await;
    let b = p.b.relaunch();
    naming(&b, &v, old_doc, fleet_vault).await;
    (b.service)
        .set_account(Some(config(&p.account, &p.key, p.fleet)))
        .await
        .expect("account");
    let engine = FakeEngine::new(&v, &b.files);
    // What a published, and b merged, as they first synced.
    (engine.under_old_keyfile.lock().expect("lock")).push(b"one".to_vec());
    b.attach(&v, &engine).await;
    until("b to try a's copy again", || engine.ingest_count() > 0).await;
    until("b to wait still", || {
        b.status(&v).publish == PublishStatus::AwaitingSwitchOnCopy
    })
    .await;

    // The copy opens with what the vault is under there now.
    p.b.keys.let_go_of_kept_aside();
    let proven = MoveProof::FromIndexedUnderNew;
    let both = [&p.a, &p.b];
    let moved = rekey_to(NEW_EPOCH + 2, &p.a, &p, fleet_vault, &both, proven).await;
    until("b to read the last move", || {
        indexed(&b, fleet_vault).is_some_and(|vault| {
            vault.epoch == NEW_EPOCH + 2
                && (vault.members.iter())
                    .any(|m| m.device_id == p.b.device.fleet_id() && !m.sealed.is_empty())
        })
    })
    .await;
    assert_eq!(
        once_read(|| b.service.take_up_rekey(rekeyed(&b, &v))).await,
        Ok(moved)
    );
    naming(&b, &v, moved, fleet_vault).await;
    until("b to wait for a copy", || {
        b.status(&v).publish == PublishStatus::AwaitingSwitchOnCopy
    })
    .await;
    tokio::time::sleep(SETTLE).await;
    assert_eq!(net.entries_by(moved, p.db.author), 0);
}

/// The account names the old document again before the client has changed its
/// copy to the keyfile the user's word brought: under the new keyfile, or
/// under the old one, as whoever signs as the account can show again. A copy
/// from there still opens, but doesn't end the wait, so a further move
/// proven under the new keyfile is taken up and nothing is published. Where
/// the re-key was truly undone, the vault goes on there once relaunched, by
/// a copy it had merged already.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_vouched_wait_isnt_ended_from_the_document_it_leaves() {
    const EDITED: &[u8] = b"b's own edit";
    for (old_keyfile, undone) in [(false, false), (true, false), (true, true)] {
        let net = FakeNet::default();
        let p = pair(&net, tunables()).await;
        let v = vault("v");
        let (old_doc, fleet_vault) = indexed_on_both(&p, &v).await;
        let engine = unlock_agreeing(&p.b, &v).await;
        let engine_a = unlock_agreeing(&p.a, &v).await;
        engine.script(|_| Ok(IngestOutcome::NoChange));
        let forged = MoveProof::ForgedFromIndexed;
        rekey_by(&p.a, &p, fleet_vault, &[&p.a, &p.b], forged).await;
        until("b to read the seal", || sealed_to(&p.b, fleet_vault, 1)).await;
        let word = word_for(&p.b, &v, &p.da).await;
        let opened = once_read(|| p.b.service.rekeyed_factors(vouched(&p.b, &v, word)))
            .await
            .expect("opened");

        engine.save(EDITED);
        engine_a.save(b"a's, from the old document");
        let back = if old_keyfile {
            p.account.vault_epoch(fleet_vault, old_doc, NEW_EPOCH + 1)
        } else {
            p.account
                .moved_epoch(fleet_vault, old_doc, NEW_EPOCH + 1, None)
        };
        let record = FleetRecord::VaultEpoch(back);
        p.a.service.write_fleet(record).await.expect("epoch");
        until("both to read the vault back on the old document", || {
            [&p.a, &p.b].iter().all(|peer| {
                indexed(peer, fleet_vault).is_some_and(|vault| vault.epoch == NEW_EPOCH + 1)
            })
        })
        .await;
        until("b to wait there, a's copy merged if it can be", || {
            p.b.status(&v).publish == PublishStatus::AwaitingSwitchOnCopy
                && (engine.ingest_count() > 0) == old_keyfile
        })
        .await;
        tokio::time::sleep(SETTLE).await;
        assert_eq!(p.b.status(&v).publish, PublishStatus::AwaitingSwitchOnCopy);
        assert_eq!(engine.ingest_count() > 0, old_keyfile, "a's copy merged");
        assert!(!net.offers(old_doc, p.db.author, EDITED), "not even there");
        if undone {
            drop(engine);
            p.b.service.shutdown().await;
            let again = p.b.relaunch();
            naming(&again, &v, old_doc, fleet_vault).await;
            again
                .service
                .set_account(Some(config(&p.account, &p.key, p.fleet)))
                .await
                .expect("account");
            let engine = FakeEngine::new(&v, &again.files);
            engine.script(|_| Ok(IngestOutcome::NoChange));
            again.attach(&v, &engine).await;
            password_agrees(&again, &v).await;
            until("b to publish there again", || {
                again.status(&v).publish == PublishStatus::Current
                    && net.offers(old_doc, p.db.author, EDITED)
            })
            .await;
            continue;
        }

        p.b.keys.change_copy(*opened.keyfile_key);
        p.b.keys.let_go_of_kept_aside();
        let proven = MoveProof::FromIndexedUnderNew;
        let both = [&p.a, &p.b];
        let moved = rekey_to(NEW_EPOCH + 2, &p.a, &p, fleet_vault, &both, proven).await;
        until("b to read the last move", || {
            indexed(&p.b, fleet_vault).is_some_and(|vault| {
                vault.epoch == NEW_EPOCH + 2
                    && (vault.members.iter())
                        .any(|m| m.device_id == p.b.device.fleet_id() && !m.sealed.is_empty())
            })
        })
        .await;
        assert_eq!(
            once_read(|| p.b.service.take_up_rekey(rekeyed(&p.b, &v))).await,
            Ok(moved)
        );
        naming(&p.b, &v, moved, fleet_vault).await;
        until("b to wait for a copy", || {
            p.b.status(&v).publish == PublishStatus::AwaitingSwitchOnCopy
        })
        .await;
        tokio::time::sleep(SETTLE).await;
        assert_eq!(net.entries_by(moved, p.db.author), 0);
    }
}

/// Every document a vault left on the user's word is remembered, not only the
/// last: moved on their word once, and then again back to the document it
/// began on, no copy from there ends the wait.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_vouched_wait_isnt_ended_from_any_document_left_before() {
    let net = FakeNet::default();
    let p = pair(&net, tunables()).await;
    let v = vault("v");
    let (old_doc, fleet_vault) = indexed_on_both(&p, &v).await;
    let engine = unlock_agreeing(&p.b, &v).await;
    let engine_a = unlock_agreeing(&p.a, &v).await;
    engine.script(|_| Ok(IngestOutcome::NoChange));
    let unproven = MoveProof::Unproven;
    let moved = rekey_by(&p.a, &p, fleet_vault, &[&p.a, &p.b], unproven).await;
    until("b to read the seal", || sealed_to(&p.b, fleet_vault, 1)).await;
    for (epoch, doc) in [(NEW_EPOCH, moved), (NEW_EPOCH + 1, old_doc)] {
        if doc == old_doc {
            let back = p.account.moved_epoch(fleet_vault, doc, epoch, None);
            let record = FleetRecord::VaultEpoch(back);
            p.a.service.write_fleet(record).await.expect("epoch");
            until("both to read the vault back on the old document", || {
                [&p.a, &p.b].iter().all(|peer| {
                    indexed(peer, fleet_vault).is_some_and(|vault| vault.epoch == epoch)
                })
            })
            .await;
            seal_too(&p.a, fleet_vault, &p.b).await;
            until("b to read the seal", || {
                indexed(&p.b, fleet_vault).is_some_and(|vault| {
                    (vault.members.iter())
                        .any(|m| m.device_id == p.db.fleet_id() && !m.sealed.is_empty())
                })
            })
            .await;
        }
        let word = word_for(&p.b, &v, &p.da).await;
        let opened = once_read(|| p.b.service.rekeyed_factors(vouched(&p.b, &v, word)))
            .await
            .expect("opened");
        p.b.keys.change_copy(*opened.keyfile_key);
        assert_eq!(
            once_read(|| p.b.service.take_up_rekey(vouched(&p.b, &v, word))).await,
            Ok(doc)
        );
        naming(&p.b, &v, doc, fleet_vault).await;
    }
    let merged = engine.ingest_count();
    engine_a.save(b"a's, from the old document");
    until("b to merge a's copy", || engine.ingest_count() > merged).await;
    tokio::time::sleep(SETTLE).await;
    assert_eq!(p.b.status(&v).publish, PublishStatus::AwaitingSwitchOnCopy);
}

/// Nothing sealed is handed over on the user's word while the vault is still
/// joining a document, which it would move to afterwards without that being
/// remembered as one it left.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nothing_is_handed_over_on_the_users_word_during_a_join() {
    let net = FakeNet::default();
    let p = pair(&net, tunables()).await;
    let v = vault("v");
    let (_, fleet_vault) = indexed_on_both(&p, &v).await;
    let _engine = unlock_agreeing(&p.b, &v).await;
    let unproven = MoveProof::Unproven;
    let moved = rekey_by(&p.a, &p, fleet_vault, &[&p.a, &p.b], unproven).await;
    until("b to read the seal", || sealed_to(&p.b, fleet_vault, 1)).await;
    let word = word_for(&p.b, &v, &p.da).await;
    let hand_over = || once_read(|| p.b.service.rekeyed_factors(vouched(&p.b, &v, word)));
    let opened = hand_over().await.expect("opened");
    p.b.keys.change_copy(*opened.keyfile_key);

    p.b.faults().hang_pairing.store(true, Ordering::SeqCst);
    let during = async {
        // Handed over again until the join has begun.
        let refused = tokio::time::timeout(WAIT_LIMIT, async {
            loop {
                if let Err(refused) = hand_over().await {
                    break refused;
                }
                tokio::time::sleep(SETTLE / 10).await;
            }
        });
        let refused = refused.await.expect("a refusal");
        p.b.faults().hang_pairing.store(false, Ordering::SeqCst);
        refused
    };
    let take_up = once_read(|| p.b.service.take_up_rekey(vouched(&p.b, &v, word)));
    let (taken, refused) = tokio::join!(take_up, during);
    assert_eq!(refused, VerbError::PairingInFlight);
    assert_eq!(taken, Ok(moved));
    // The join has ended, and with it the refusal: b is on the new document,
    // so there is nothing left to take up.
    assert_eq!(
        hand_over().await.err(),
        Some(VerbError::Rekey(RekeyRefused::NotMovedOn))
    );
}

/// A copy whose KDF settings wait for the user's answer is no way round the
/// wait either: adopting them merges the copy, so it is refused until the
/// account indexes the vault where it is, under the keyfile it has.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_vouched_wait_isnt_ended_by_adopting_a_copys_kdf() {
    let net = FakeNet::default();
    let p = pair(&net, tunables()).await;
    let v = vault("v");
    let (_, fleet_vault) = indexed_on_both(&p, &v).await;
    let engine = unlock_agreeing(&p.b, &v).await;
    let engine_a = unlock_agreeing(&p.a, &v).await;
    engine.script(|_| {
        Err(IngestError::KdfChange(PeerKdf {
            proposed: "Argon2id".to_owned(),
            bounds: KdfBounds::Within {
                weakens: false,
                strengthens: false,
                exceeds_constrained: false,
            },
            cost: KdfCostId([0xaa; 32]),
        }))
    });
    let copy = b"a's, under other settings";
    engine_a.save(copy);
    let asked = || {
        let changes = p.b.status(&v).kdf_changes;
        (changes.into_iter()).find(|change| change.hash == ContentHash::of(copy))
    };
    until("the question", || asked().is_some()).await;
    let change = asked().expect("the question");

    let forged = MoveProof::ForgedFromIndexed;
    rekey_by(&p.a, &p, fleet_vault, &[&p.a, &p.b], forged).await;
    until("b to read the seal", || sealed_to(&p.b, fleet_vault, 1)).await;
    let word = word_for(&p.b, &v, &p.da).await;
    once_read(|| p.b.service.rekeyed_factors(vouched(&p.b, &v, word)))
        .await
        .expect("opened");
    let file = std::path::PathBuf::from("/vaults/v.kdbx");
    assert_eq!(
        p.b.service
            .adopt_peer_kdf(v.clone(), change.owner, change.hash, file, None)
            .await,
        Err(VerbError::MovedOn)
    );
    assert!(engine.adopted.lock().expect("lock").is_empty());
}

/// On the user's word a member takes up a re-key it was refused for want of
/// a proof, whether there is none or it is another document's. It publishes
/// nothing to the new document until a copy from there has merged.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_rekey_with_no_proof_is_taken_up_on_the_users_word() {
    for proven_elsewhere in [false, true] {
        let net = FakeNet::default();
        let p = pair(&net, tunables()).await;
        let v = vault("v");
        let (old_doc, fleet_vault) = indexed_on_both(&p, &v).await;
        let proof = if proven_elsewhere {
            let other = net.new_doc();
            let a_node = Transport::node_id(&*p.a.service.node().await.expect("node"));
            net.store(a_node, other);
            MoveProof::From(other)
        } else {
            MoveProof::Unproven
        };
        let moved = rekey_by(&p.a, &p, fleet_vault, &[&p.a, &p.b], proof).await;
        refused_unproven(&p, &v, fleet_vault).await;

        // The keyfile first, as for a re-key that is proven.
        let word = word_for(&p.b, &v, &p.da).await;
        assert_eq!(
            once_read(|| p.b.service.take_up_rekey(vouched(&p.b, &v, word))).await,
            Err(VerbError::Rekey(RekeyRefused::KeyfileNotRekeyed))
        );
        let opened = once_read(|| p.b.service.rekeyed_factors(vouched(&p.b, &v, word)))
            .await
            .expect("opened");
        assert_eq!(*opened.keyfile_key, NEW_KEYFILE_KEY);
        p.b.keys.change_copy(NEW_KEYFILE_KEY);
        // Killed before it joined, b is still refused without the user's
        // word, and is given the same keyfile on it.
        assert_eq!(
            once_read(|| p.b.service.rekeyed_factors(rekeyed(&p.b, &v)))
                .await
                .map(drop),
            Err(VerbError::Rekey(RekeyRefused::MoveUnproven))
        );
        let again = once_read(|| p.b.service.rekeyed_factors(vouched(&p.b, &v, word)))
            .await
            .expect("opened again");
        assert_eq!(*again.keyfile_key, NEW_KEYFILE_KEY);
        p.b.files.set(&v, b"b's");
        let _engine_b = p.b.unlock(&v).await;
        assert_eq!(
            once_read(|| p.b.service.take_up_rekey(vouched(&p.b, &v, word))).await,
            Ok(moved)
        );
        naming(&p.b, &v, moved, fleet_vault).await;
        until("b to wait for a copy", || {
            p.b.status(&v).publish == PublishStatus::AwaitingSwitchOnCopy
        })
        .await;
        tokio::time::sleep(SETTLE).await;
        assert_eq!(net.entries_by(moved, p.db.author), 0);
        assert_ne!(moved, old_doc);

        // Nobody else gave a the secrets of a move it made itself, so there
        // is no device to ask its user about.
        assert_eq!(
            offered(&p.a, &v).await,
            Err(VerbError::Rekey(RekeyRefused::NotSealedHere))
        );
        password_agrees(&p.b, &v).await;
        net.publish_as(&p.da, moved, 1, b"a's, from the new document");
        until("b to stop waiting once a's copy has merged", || {
            p.b.status(&v).publish == PublishStatus::Current
        })
        .await;
    }
}

/// The user's word stands in for the proof and nothing else: a device the
/// re-key left out has nothing sealed to it, and one tombstoned isn't in the
/// account.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_users_word_gives_nothing_to_a_device_left_out_or_removed() {
    let net = FakeNet::default();
    let p = pair(&net, tunables()).await;
    let v = vault("v");
    let (_, fleet_vault) = indexed_on_both(&p, &v).await;
    rekey_by(&p.a, &p, fleet_vault, &[&p.a], MoveProof::Unproven).await;
    until("b to see the vault moved on", || {
        p.b.status(&v).publish == PublishStatus::MovedOn
    })
    .await;
    assert_eq!(
        offered(&p.b, &v).await,
        Err(VerbError::Rekey(RekeyRefused::NotSealedHere))
    );
    // Nor does a word for the move, made up from what the account says.
    let read = p.b.service.account_status().read.expect("read");
    let epoch = read
        .view
        .vaults
        .iter()
        .find(|epoch| epoch.vault_id == fleet_vault)
        .expect("indexed");
    let word = Vouch {
        moved: OfferedMove {
            epoch: epoch.epoch,
            doc: DocId(epoch.doc_id),
            checks: epoch.checks,
        },
        device: p.da.fleet_id(),
        code: DeviceCode::of(&p.da.fleet_id()),
    };
    assert_eq!(
        once_read(|| p.b.service.rekeyed_factors(vouched(&p.b, &v, word)))
            .await
            .map(drop),
        Err(VerbError::Rekey(RekeyRefused::OfferChanged))
    );
    p.b.keys.change_copy(NEW_KEYFILE_KEY);
    assert_eq!(
        once_read(|| p.b.service.take_up_rekey(vouched(&p.b, &v, word))).await,
        Err(VerbError::Rekey(RekeyRefused::OfferChanged))
    );

    let member = p.a.service.clone();
    member
        .write_fleet(FleetRecord::Tombstone(Tombstone::sign(
            &p.account.keys(),
            &p.db.fleet_id(),
        )))
        .await
        .expect("tombstone");
    until("b to read itself removed", || {
        p.b.service
            .account_status()
            .read
            .is_some_and(|read| read.view.devices.len() == 1)
    })
    .await;
    assert_eq!(
        once_read(|| p.b.service.rekeyed_factors(vouched(&p.b, &v, word)))
            .await
            .map(drop),
        Err(VerbError::NotEnrolled)
    );
}

/// A device removed since it sealed the secrets is offered to nobody, and a
/// word given for it before then counts for nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_users_word_doesnt_count_for_a_device_removed_since() {
    let net = FakeNet::default();
    let p = pair(&net, tunables()).await;
    let v = vault("v");
    let (_, fleet_vault) = indexed_on_both(&p, &v).await;
    rekey_by(&p.a, &p, fleet_vault, &[&p.a, &p.b], MoveProof::Unproven).await;
    refused_unproven(&p, &v, fleet_vault).await;
    let word = word_for(&p.b, &v, &p.da).await;

    let tombstone = Tombstone::sign(&p.account.keys(), &p.da.fleet_id());
    p.b.service
        .write_fleet(FleetRecord::Tombstone(tombstone))
        .await
        .expect("tombstone");
    until("b to read a removed", || {
        p.b.service
            .account_status()
            .read
            .is_some_and(|read| read.view.devices.len() == 1)
    })
    .await;
    assert_eq!(
        offered(&p.b, &v).await,
        Err(VerbError::Rekey(RekeyRefused::NotSealedHere))
    );
    assert_eq!(
        once_read(|| p.b.service.rekeyed_factors(vouched(&p.b, &v, word)))
            .await
            .map(drop),
        Err(VerbError::Rekey(RekeyRefused::OfferChanged))
    );
}

/// The new keyfile isn't given until it is written down that the vault waits
/// for a copy, however often it is asked for.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_vouched_keyfile_waits_for_the_wait_to_be_written_down() {
    use std::fs::{Permissions, set_permissions};
    use std::os::unix::fs::PermissionsExt;
    let net = FakeNet::default();
    let p = pair(&net, tunables()).await;
    let v = vault("v");
    let (_, fleet_vault) = indexed_on_both(&p, &v).await;
    rekey_by(&p.a, &p, fleet_vault, &[&p.a, &p.b], MoveProof::Unproven).await;
    refused_unproven(&p, &v, fleet_vault).await;
    let word = word_for(&p.b, &v, &p.da).await;

    set_permissions(p.b.state_dir(), Permissions::from_mode(0o500)).expect("chmod");
    for _ in 0..2 {
        assert_eq!(
            once_read(|| p.b.service.rekeyed_factors(vouched(&p.b, &v, word)))
                .await
                .map(drop),
            Err(VerbError::StateUnwritable)
        );
    }
    set_permissions(p.b.state_dir(), Permissions::from_mode(0o700)).expect("chmod");
    once_read(|| p.b.service.rekeyed_factors(vouched(&p.b, &v, word)))
        .await
        .expect("opened");
}

/// Any holder of the vault's document can prove its move: the device that
/// joined the document re-keys it, and the device that created it takes it
/// up.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_rekey_by_the_device_that_joined_the_document_is_taken_up() {
    let net = FakeNet::default();
    let p = pair(&net, tunables()).await;
    let v = vault("v");
    let (_, fleet_vault) = indexed_on_both(&p, &v).await;
    rekey_by(&p.b, &p, fleet_vault, &[&p.a, &p.b], MoveProof::FromIndexed).await;
    until("a to read b's seal", || sealed_to(&p.a, fleet_vault, 1)).await;
    until("a to see the vault moved on", || {
        p.a.status(&v).publish == PublishStatus::MovedOn
    })
    .await;
    let opened = once_read(|| p.a.service.rekeyed_factors(rekeyed(&p.a, &v)))
        .await
        .expect("opened");
    assert_eq!(*opened.keyfile_key, NEW_KEYFILE_KEY);
}

/// A member offline while the re-key is made, and until every other holder
/// has let go of the old document, still takes it up: the proof travels in
/// the fleet document, and nothing is written to the old one for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_member_offline_until_the_old_document_is_let_go_takes_up_the_rekey() {
    let net = FakeNet::default();
    let p = pair(&net, tunables()).await;
    let v = vault("v");
    let (old_doc, fleet_vault) = indexed_on_both(&p, &v).await;
    let written = net.entries_by(old_doc, p.da.author);
    p.b.faults().offline.store(true, Ordering::SeqCst);

    let new_doc = rekey(&p, fleet_vault, &[&p.a, &p.b]).await;
    until("a to see the vault moved on", || {
        p.a.status(&v).publish == PublishStatus::MovedOn
    })
    .await;
    until("a to read its seal", || sealed_to(&p.a, fleet_vault, 1)).await;
    once_read(|| p.a.service.rekeyed_factors(rekeyed(&p.a, &v)))
        .await
        .expect("opened");
    p.a.keys.change_copy(NEW_KEYFILE_KEY);
    assert_eq!(
        once_read(|| p.a.service.take_up_rekey(rekeyed(&p.a, &v))).await,
        Ok(new_doc)
    );
    naming(&p.a, &v, new_doc, fleet_vault).await;
    let a_node = Transport::node_id(&*p.a.service.node().await.expect("node"));
    until("a to let go of the old document", || {
        !net.is_open(a_node, old_doc)
    })
    .await;
    assert_eq!(net.entries_by(old_doc, p.da.author), written);

    p.b.faults().offline.store(false, Ordering::SeqCst);
    until("b to see the vault moved on", || {
        p.b.status(&v).publish == PublishStatus::MovedOn
    })
    .await;
    until("b to read its seal", || sealed_to(&p.b, fleet_vault, 1)).await;
    let opened = once_read(|| p.b.service.rekeyed_factors(rekeyed(&p.b, &v)))
        .await
        .expect("opened");
    assert_eq!(*opened.keyfile_key, NEW_KEYFILE_KEY);
    p.b.keys.change_copy(NEW_KEYFILE_KEY);
    assert_eq!(
        once_read(|| p.b.service.take_up_rekey(rekeyed(&p.b, &v))).await,
        Ok(new_doc)
    );
}

/// Lost or Stolen run by `by` on the pair's account, keeping `survivors`,
/// re-keying `rekeyed` (each with its members) under the new keyfile key,
/// with the recovery code.
fn lost_or_stolen(
    p: &Pair,
    by: &Peer,
    survivors: Vec<FleetDeviceId>,
    new_account: &Arc<keys_pairing::AccountKeys>,
    rekeyed: Vec<(FleetVaultId, Vec<FleetDeviceId>)>,
) -> LostOrStolen {
    LostOrStolen {
        survivors,
        account: p.account.keys(),
        new_account: Arc::clone(new_account),
        by: common::replaced_by(true, p.account.recovery_secret()),
        my_enrolment: by.device.enrolment.clone(),
        rekeyed: rekeyed
            .into_iter()
            .map(|(vault_id, members)| RekeyedVaultInput {
                vault_id,
                keyfile_key: Zeroizing::new(NEW_KEYFILE_KEY),
                members,
                new_password: None,
            })
            .collect(),
    }
}

/// The account as a client names it after `moved`, a Lost or Stolen move.
fn named_after(p: &Pair, moved: &FleetMove) -> AccountConfig {
    AccountConfig {
        identity: moved.new_identity().expect("new identity"),
        ..config(&p.account, &moved.fleet_key, moved.doc)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lost_or_stolen_rekeys_a_vault_the_runner_and_a_survivor_take_up() {
    let net = FakeNet::default();
    let p = pair(&net, tunables()).await;
    let v = vault("v");
    let (old_doc, fv) = indexed_on_both(&p, &v).await;
    // The lost device holds nothing of the vault.
    let (_lost, c) = third_device(&net, &p).await;
    let new_account = Arc::new(p.account.keys().replaced().expect("rng"));
    let (a_id, b_id) = (p.da.fleet_id(), p.db.fleet_id());
    let moved = once_read(|| {
        p.a.service.lost_or_stolen(lost_or_stolen(
            &p,
            &p.a,
            vec![b_id],
            &new_account,
            vec![(fv, vec![a_id, b_id])],
        ))
    })
    .await
    .expect("replaced");
    until("b to follow", || {
        p.b.service.account_status().moved.is_some()
    })
    .await;
    for peer in [&p.a, &p.b] {
        peer.service
            .set_account(Some(named_after(&p, &moved)))
            .await
            .expect("named");
    }
    tokio::time::sleep(SETTLE).await;
    assert!(
        c.service.account_status().moved.is_none(),
        "c follows nothing"
    );
    // Each takes the re-key up and takes part under the new identity, before
    // its client has stored the new account keys.
    for peer in [&p.a, &p.b] {
        takes_up(peer, &v, fv, old_doc).await;
    }
}

/// `peer` sees `v` (account vault `fv`) moved off `old_doc`, the move
/// proven from it, opens the new keyfile's key, takes the new document up
/// and takes part in the vault there.
async fn takes_up(peer: &Peer, v: &VaultId, fv: FleetVaultId, old_doc: DocId) {
    let (_, minted) = takes_up_from(peer, v, fv, old_doc, KEYFILE_KEY).await;
    assert_eq!(minted, NEW_KEYFILE_KEY);
}

/// As [`takes_up`], having held the vault on `old_doc` with the keyfile key
/// `held`. Answers the document and
/// the keyfile key it takes up.
async fn takes_up_from(
    peer: &Peer,
    v: &VaultId,
    fv: FleetVaultId,
    old_doc: DocId,
    held: [u8; 32],
) -> (DocId, [u8; 32]) {
    // It can have said so since an earlier move, before the account was read.
    until("moved on", || {
        peer.status(v).publish == PublishStatus::MovedOn && indexed(peer, fv).is_some()
    })
    .await;
    assert!(
        indexed(peer, fv)
            .expect("indexed")
            .move_proven_from(&access(old_doc), &held)
    );
    let minted = opens_rekeyed(peer, v).await;
    let new_doc = once_read(|| peer.service.take_up_rekey(rekeyed(peer, v)))
        .await
        .expect("taken up");
    peer.keys.let_go_of_kept_aside();
    assert_ne!(new_doc, old_doc);
    naming(peer, v, new_doc, fv).await;
    let taken = once_read(|| {
        peer.service.take_part(TakePart {
            vault_key: peer.device.vault_key(),
        })
    })
    .await
    .expect("taken");
    assert!(taken.indexed.contains(&IndexedVault {
        vault: v.clone(),
        fleet_vault: fv,
    }));
    (new_doc, minted)
}

/// `peer` opens the re-keyed vault's new keyfile key and changes its copy to
/// it. Answers the key.
async fn opens_rekeyed(peer: &Peer, v: &VaultId) -> [u8; 32] {
    let opened = once_read(|| peer.service.rekeyed_factors(rekeyed(peer, v)))
        .await
        .expect("opened");
    peer.keys.change_copy(*opened.keyfile_key);
    *opened.keyfile_key
}

/// `by` re-keys `v` for `members`.
async fn rekeys(
    p: &Pair,
    by: &Peer,
    v: &VaultId,
    members: &[&Peer],
) -> Result<(), RekeyVaultError> {
    let members: Vec<FleetDeviceId> = members
        .iter()
        .map(|peer| FleetDeviceId::from(&peer.device.id()))
        .collect();
    once_read(|| {
        by.service.rekey_vault(RekeyVault {
            vault: v.clone(),
            account: p.account.keys(),
            vault_key: by.device.vault_key(),
            members: members.clone(),
            new_password: None,
            vault_is: RekeyedVaultIs::Indexed,
        })
    })
    .await
}

/// One vault re-keyed on its own, with no device removed: each member takes
/// it up as from a removal, the device that re-keyed included, and nobody
/// leaves the account.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_vault_rekeyed_on_its_own_is_taken_up_by_its_members() {
    let net = FakeNet::default();
    let p = pair(&net, tunables()).await;
    let v = vault("v");
    let (old_doc, fv) = indexed_on_both(&p, &v).await;
    assert_eq!(rekeys(&p, &p.a, &v, &[&p.a, &p.b]).await, Ok(()));
    let mut taken = Vec::new();
    for peer in [&p.a, &p.b] {
        taken.push(takes_up_from(peer, &v, fv, old_doc, KEYFILE_KEY).await);
        devices_seen(peer, 2).await;
    }
    assert_eq!(taken[0], taken[1]);
    assert_ne!(taken[0].1, KEYFILE_KEY);
}

/// A re-key that leaves a device out seals it nothing: it sees the vault
/// moved on and is refused the new keyfile, though it is still a device of
/// the account.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_device_a_rekey_on_its_own_leaves_out_gets_nothing_new() {
    let net = FakeNet::default();
    let p = pair(&net, tunables()).await;
    let v = vault("v");
    let (old_doc, fv) = indexed_on_both(&p, &v).await;
    assert_eq!(rekeys(&p, &p.a, &v, &[&p.a]).await, Ok(()));
    takes_up_from(&p.a, &v, fv, old_doc, KEYFILE_KEY).await;
    until("b to see the vault moved on", || {
        p.b.status(&v).publish == PublishStatus::MovedOn
    })
    .await;
    assert_eq!(
        once_read(|| p.b.service.rekeyed_factors(rekeyed(&p.b, &v)))
            .await
            .map(drop),
        Err(VerbError::Rekey(RekeyRefused::NotSealedHere))
    );
    devices_seen(&p.b, 2).await;
}

/// A member away while the vault is re-keyed twice takes the second up from
/// the document it never left; and so does one that had changed its copy to
/// the first re-key's keyfile and not joined that re-key's document yet.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_member_that_missed_a_rekey_takes_up_the_next() {
    for changed_already in [false, true] {
        let net = FakeNet::default();
        let p = pair(&net, tunables()).await;
        let v = vault("v");
        let (old_doc, fv) = indexed_on_both(&p, &v).await;
        if !changed_already {
            p.b.faults().offline.store(true, Ordering::SeqCst);
        }
        assert_eq!(rekeys(&p, &p.a, &v, &[&p.a, &p.b]).await, Ok(()));
        if changed_already {
            until("b to read its seal", || sealed_to(&p.b, fv, 1)).await;
            opens_rekeyed(&p.b, &v).await;
            p.b.faults().offline.store(true, Ordering::SeqCst);
        }
        let (middle, middle_key) = takes_up_from(&p.a, &v, fv, old_doc, KEYFILE_KEY).await;
        assert_eq!(rekeys(&p, &p.a, &v, &[&p.a, &p.b]).await, Ok(()));
        let latest = takes_up_from(&p.a, &v, fv, middle, middle_key).await;
        assert_ne!(latest.1, middle_key);

        p.b.faults().offline.store(false, Ordering::SeqCst);
        until("b to read the second re-key", || {
            indexed(&p.b, fv).is_some_and(|vault| vault.doc_id == latest.0.0)
        })
        .await;
        assert_eq!(
            takes_up_from(&p.b, &v, fv, old_doc, KEYFILE_KEY).await,
            latest
        );
    }
}

/// A re-key refused by its plan leaves nothing behind: the document made
/// for it goes, and the vault stays where it was.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_rekey_of_one_vault_lets_go_of_the_document_it_made() {
    let net = FakeNet::default();
    let p = pair(&net, tunables()).await;
    let v = vault("v");
    let (old_doc, fv) = indexed_on_both(&p, &v).await;
    let a_node = Transport::node_id(&*p.a.service.node().await.expect("node"));
    assert_eq!(
        rekeys(&p, &p.a, &v, &[&p.b]).await,
        Err(VaultRekeyRefused::LeavesItselfOut.into())
    );
    let made = made_doc(net.docs_made());
    assert!(net.drops_started().contains(&(a_node, made)));
    assert!(!net.in_store(a_node, made));
    assert_eq!(indexed(&p.a, fv).expect("indexed").doc_id, old_doc.0);
}

/// Taking part while a round is asking the key provider for the same vault
/// (here merging a peer's copy, as a round does straight after a re-key is
/// taken up) waits for that ask to return: the vault takes part, rather
/// than coming back to ask again for want of the keyfile's key.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn taking_part_waits_for_a_round_asking_the_key_provider() {
    let net = FakeNet::default();
    let patient = Tunables {
        foreign_call_timeout: WAIT_LIMIT,
        ..tunables()
    };
    let p = pair(&net, patient).await;
    let v = vault("v");
    let (_, fleet_vault) = indexed_on_both(&p, &v).await;
    let engine_a = unlock_agreeing(&p.a, &v).await;

    // b's round merging a's next copy asks for the vault's key, and the
    // provider holds on to the ask.
    p.b.keys.hang.store(true, Ordering::SeqCst);
    let asked = p.b.keys.asked.load(Ordering::SeqCst);
    engine_a.save(b"merged by b");
    until("b's merge to ask for the vault's key", || {
        p.b.keys.asked.load(Ordering::SeqCst) > asked
    })
    .await;
    let taking = once_read(|| p.b.service.take_part(take_part_request(&p)));
    tokio::pin!(taking);
    let answered_early = tokio::time::timeout(SETTLE, taking.as_mut()).await;
    // Released before anything is asserted: a failing test mustn't leave
    // the provider's thread stuck, or the runtime never shuts down.
    p.b.keys.hang.store(false, Ordering::SeqCst);
    assert!(
        answered_early.is_err(),
        "taking part answered while the round's ask held the key provider: {answered_early:?}"
    );
    assert_eq!(
        taking.await,
        Ok(taken(vec![IndexedVault {
            vault: v.clone(),
            fleet_vault,
        }]))
    );
}

/// Lost or Stolen run from a device that doesn't hold a vault finishes, and
/// leaves the vault out: the device that holds it stops publishing to the
/// document the lost device reads.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lost_or_stolen_leaves_out_a_vault_the_runner_doesnt_hold() {
    let net = FakeNet::default();
    let p = pair(&net, tunables()).await;
    let v = vault("v");
    let (old_doc, fv) = indexed_on_both(&p, &v).await;
    // A is the lost device, B the survivor holding the vault with it, and C
    // a survivor that holds no vault.
    let (dc, c) = third_device(&net, &p).await;
    let new_account = Arc::new(p.account.keys().replaced().expect("rng"));
    let (b_id, c_id) = (p.db.fleet_id(), dc.fleet_id());
    until("c to read the vault with both members", || {
        indexed(&c, fv).is_some_and(|vault| vault.holders().len() == 2)
    })
    .await;
    // Asked to re-key it all the same: it has nothing to prove the move from.
    let moved = once_read(|| {
        c.service.lost_or_stolen(lost_or_stolen(
            &p,
            &c,
            vec![b_id],
            &new_account,
            vec![(fv, vec![c_id, b_id])],
        ))
    })
    .await
    .expect("replaced from c");
    until("b to follow", || {
        p.b.service.account_status().moved.is_some()
    })
    .await;
    p.b.service
        .set_account(Some(named_after(&p, &moved)))
        .await
        .expect("named");
    until("the vault not indexed", || {
        p.b.status(&v).publish == PublishStatus::NotIndexed
    })
    .await;
    let engine_b = p.b.unlock(&v).await;
    engine_b.save(b"after the replacement");
    tokio::time::sleep(SETTLE).await;
    assert!(!net.offers(old_doc, p.db.author, b"after the replacement"));
}

/// A vault Lost or Stolen left out goes back into the account, and the other
/// device that holds it takes it up, whether the recovery code or the old
/// identity key signed the replacement.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_vault_left_out_is_put_back_whoever_signed_the_replacement() {
    for with_code in [true, false] {
        let net = FakeNet::default();
        let p = pair(&net, tunables()).await;
        let v = vault("v");
        let (old_doc, fv) = indexed_on_both(&p, &v).await;
        third_device(&net, &p).await;
        let new_account = Arc::new(p.account.keys().replaced().expect("rng"));
        let (a_id, b_id) = (p.da.fleet_id(), p.db.fleet_id());
        let moved = once_read(|| {
            let mut run = lost_or_stolen(&p, &p.a, vec![b_id], &new_account, Vec::new());
            run.by = common::replaced_by(with_code, p.account.recovery_secret());
            p.a.service.lost_or_stolen(run)
        })
        .await
        .expect("replaced");
        until("b to follow", || {
            p.b.service.account_status().moved.is_some()
        })
        .await;
        for peer in [&p.a, &p.b] {
            peer.service
                .set_account(Some(named_after(&p, &moved)))
                .await
                .expect("named");
            until("the vault not indexed", || {
                peer.status(&v).publish == PublishStatus::NotIndexed
            })
            .await;
        }
        let put_back = once_read(|| {
            p.b.service.rekey_vault(RekeyVault {
                vault: v.clone(),
                account: Arc::clone(&new_account),
                vault_key: p.b.device.vault_key(),
                members: vec![a_id, b_id],
                new_password: None,
                vault_is: RekeyedVaultIs::LeftOut,
            })
        })
        .await;
        assert_eq!(put_back, Ok(()));
        let by_b = takes_up_from(&p.b, &v, fv, old_doc, KEYFILE_KEY).await;
        let by_a = takes_up_from(&p.a, &v, fv, old_doc, KEYFILE_KEY).await;
        assert_eq!(by_a, by_b);
    }
}

/// A limit KNOWN-SECURITY-LIMITATIONS.md §5 states: Remove Device keeps the
/// account's keys, so an epoch signed for a vault it wrote off counts again
/// once a current device writes it to the new fleet document. It outranks
/// the put-back, whose document gets nothing more, and a device still on
/// that epoch's document publishes there again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_epoch_from_before_a_write_off_outranks_the_put_back() {
    let net = FakeNet::default();
    let p = pair(&net, tunables()).await;
    let v = vault("v");
    let (first_doc, fv) = indexed_on_both(&p, &v).await;
    assert_eq!(rekeys(&p, &p.a, &v, &[&p.a, &p.b]).await, Ok(()));
    let (left_doc, held) = takes_up_from(&p.a, &v, fv, first_doc, KEYFILE_KEY).await;
    takes_up_from(&p.b, &v, fv, first_doc, KEYFILE_KEY).await;
    // Only a vault at the highest epoch there is can be written off here.
    let (dc, c) = third_device(&net, &p).await;
    let highest = p.account.vault_epoch(fv, net.new_doc(), u64::MAX);
    c.service
        .write_fleet(FleetRecord::VaultEpoch(highest))
        .await
        .expect("epoch");
    for peer in [&p.a, &p.b] {
        until("the highest epoch there is", || {
            indexed(peer, fv).is_some_and(|vault| vault.epoch == u64::MAX)
        })
        .await;
    }
    let moved = once_read(|| {
        p.a.service.remove_device(RemoveDevice {
            removed: dc.fleet_id(),
            account: p.account.keys(),
            rekeyed: Vec::new(),
            written_off: vec![fv],
        })
    })
    .await
    .expect("removed");
    until("b to follow", || {
        p.b.service.account_status().moved.is_some()
    })
    .await;
    for peer in [&p.a, &p.b] {
        peer.service
            .set_account(Some(config(&p.account, &moved.fleet_key, moved.doc)))
            .await
            .expect("named");
        until("the vault not indexed", || {
            peer.status(&v).publish == PublishStatus::NotIndexed
        })
        .await;
    }
    // a puts it back for itself alone.
    let put_back = once_read(|| {
        p.a.service.rekey_vault(RekeyVault {
            vault: v.clone(),
            account: p.account.keys(),
            vault_key: p.a.device.vault_key(),
            members: vec![p.da.fleet_id()],
            new_password: None,
            vault_is: RekeyedVaultIs::LeftOut,
        })
    })
    .await;
    assert_eq!(put_back, Ok(()));
    let (put_back_doc, _) = takes_up_from(&p.a, &v, fv, left_doc, held).await;
    let engine_b = p.b.unlock(&v).await;
    engine_b.save(b"while left out");
    tokio::time::sleep(SETTLE).await;
    assert!(!net.offers(left_doc, p.db.author, b"while left out"));

    // The epoch as it was signed: under the keyfile both still hold there.
    let earlier = p.account.epoch_with(fv, left_doc, NEW_EPOCH, held, &[]);
    p.b.service
        .write_fleet(FleetRecord::VaultEpoch(earlier))
        .await
        .expect("epoch");
    until("a moved on from the put-back", || {
        p.a.status(&v).publish == PublishStatus::MovedOn
    })
    .await;
    password_agrees(&p.b, &v).await;
    engine_b.save(b"indexed again");
    p.b.offers(left_doc, b"indexed again").await;
    let engine_a = p.a.unlock(&v).await;
    engine_a.save(b"on the put-back");
    tokio::time::sleep(SETTLE).await;
    assert!(!net.offers(put_back_doc, p.da.author, b"on the put-back"));
}

/// c, a third device, which never synced `fv`, moves it with the old
/// identity key alone to a document nobody syncs it on, and a and b read
/// that epoch; they still sync the vault on the document before.
async fn moved_where_nobody_syncs(
    net: &FakeNet,
    p: &Pair,
    fv: FleetVaultId,
) -> (Arc<Device>, Peer) {
    let (dc, c) = third_device(net, p).await;
    rekey_by(&c, p, fv, &[], MoveProof::Unproven).await;
    for peer in [&p.a, &p.b] {
        until("the epoch the old key signed", || {
            indexed(peer, fv).is_some_and(|vault| vault.epoch == 2)
        })
        .await;
    }
    (dc, c)
}

/// Lost or Stolen after the old identity key alone moved a vault to a
/// document nobody syncs it on: the move is proven from the document the
/// survivors still sync it on, and each takes it up.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lost_or_stolen_rekeys_a_vault_the_old_key_moved_where_nobody_syncs_it() {
    let net = FakeNet::default();
    let p = pair(&net, tunables()).await;
    let v = vault("v");
    let (old_doc, fv) = indexed_on_both(&p, &v).await;
    let _lost = moved_where_nobody_syncs(&net, &p, fv).await;
    let new_account = Arc::new(p.account.keys().replaced().expect("rng"));
    let (a_id, b_id) = (p.da.fleet_id(), p.db.fleet_id());
    let moved = once_read(|| {
        p.a.service.lost_or_stolen(lost_or_stolen(
            &p,
            &p.a,
            vec![b_id],
            &new_account,
            vec![(fv, vec![a_id, b_id])],
        ))
    })
    .await
    .expect("replaced");
    until("b to follow", || {
        p.b.service.account_status().moved.is_some()
    })
    .await;
    for peer in [&p.a, &p.b] {
        peer.service
            .set_account(Some(named_after(&p, &moved)))
            .await
            .expect("named");
    }
    for peer in [&p.a, &p.b] {
        takes_up(peer, &v, fv, old_doc).await;
        assert_eq!(indexed(peer, fv).expect("indexed").epoch, 3);
    }
}

/// As above, where the lost device also tombstoned a with the old identity
/// key, so the read shows a holding nothing: a proves the move from the
/// one document it syncs the vault on, on its own word, and b takes it up.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lost_or_stolen_by_a_tombstoned_device_proves_from_the_document_it_syncs() {
    let net = FakeNet::default();
    let p = pair(&net, tunables()).await;
    let v = vault("v");
    let (old_doc, fv) = indexed_on_both(&p, &v).await;
    let (_dc, c) = moved_where_nobody_syncs(&net, &p, fv).await;
    c.service
        .write_fleet(FleetRecord::Tombstone(Tombstone::sign(
            &p.account.keys(),
            &p.da.fleet_id(),
        )))
        .await
        .expect("tombstone");
    until("a to read itself tombstoned", || {
        indexed(&p.a, fv).is_some_and(|vault| {
            !vault
                .holdings
                .iter()
                .any(|(holder, _)| *holder == p.da.fleet_id())
        })
    })
    .await;
    let new_account = Arc::new(p.account.keys().replaced().expect("rng"));
    let (a_id, b_id) = (p.da.fleet_id(), p.db.fleet_id());
    let moved = once_read(|| {
        p.a.service.lost_or_stolen(lost_or_stolen(
            &p,
            &p.a,
            vec![a_id, b_id],
            &new_account,
            vec![(fv, vec![a_id, b_id])],
        ))
    })
    .await
    .expect("replaced");
    until("b to follow", || {
        p.b.service.account_status().moved.is_some()
    })
    .await;
    for peer in [&p.a, &p.b] {
        peer.service
            .set_account(Some(named_after(&p, &moved)))
            .await
            .expect("named");
    }
    takes_up(&p.b, &v, fv, old_doc).await;
    assert_eq!(indexed(&p.b, fv).expect("indexed").epoch, 3);
}

/// A removal whose device syncs the vault under two of its client's
/// vaults, on documents neither the account indexes it at nor its holding
/// names, can't tell which it holds: refused before any document is made.
/// With one copy named, it gets past that, and the plan refuses the move
/// as unproven from that copy's document.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_removal_refuses_a_vault_synced_on_two_documents_it_cant_choose_between() {
    let net = FakeNet::default();
    let p = pair(&net, tunables()).await;
    let v = vault("v");
    let (old_doc, fv) = indexed_on_both(&p, &v).await;
    let (dc, _c) = moved_where_nobody_syncs(&net, &p, fv).await;
    let mut copies = Vec::new();
    for name in ["one", "two"] {
        let copy = vault(name);
        p.a.files.set(&copy, name.as_bytes());
        let engine = p.a.unlock(&copy).await;
        let doc = p.a.service.create_doc(copy.clone()).await.expect("create");
        copies.push((copy, doc, engine));
    }
    // v stays synced where it was, named by no id; the first `copies_named`
    // of its copies are named by v's id.
    let listing = |copies_named: usize| {
        let mut list = vec![wanted(&v, Some(old_doc))];
        for (copy, doc, _) in copies.iter().take(copies_named) {
            list.push(VaultSyncWanted {
                fleet_vault: Some(fv),
                ..wanted(copy, Some(*doc))
            });
        }
        list
    };
    let removing_c = || RemoveDevice {
        removed: dc.fleet_id(),
        rekeyed: vec![RekeyedVaultInput {
            vault_id: fv,
            keyfile_key: Zeroizing::new(NEW_KEYFILE_KEY),
            members: vec![p.da.fleet_id(), p.db.fleet_id()],
            new_password: None,
        }],
        ..removing_b(&p, fv)
    };
    p.a.service.set_desired(listing(2)).await.expect("desired");
    let made = net.docs_made();
    assert!(matches!(
        once_read(|| p.a.service.remove_device(removing_c())).await,
        Err(RemoveDeviceError::Refused(RemovalRefused::NotHeldByRemover(id))) if id == fv
    ));
    assert_eq!(net.docs_made(), made);
    // With one copy named, a proves from its document, which its holding
    // doesn't name: the plan refuses it as unproven instead.
    p.a.service.set_desired(listing(1)).await.expect("desired");
    assert!(matches!(
        once_read(|| p.a.service.remove_device(removing_c())).await,
        Err(RemoveDeviceError::Refused(RemovalRefused::MoveUnproven(id))) if id == fv
    ));
}

/// Remove Device after the old identity key alone moved a vault to a
/// document nobody syncs it on: re-keyed again, the move is proven from
/// the document the remaining devices still sync it on, and each takes it
/// up.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_removal_rekeys_a_vault_the_old_key_moved_where_nobody_syncs_it() {
    let net = FakeNet::default();
    let p = pair(&net, tunables()).await;
    let v = vault("v");
    let (old_doc, fv) = indexed_on_both(&p, &v).await;
    let (dc, _c) = moved_where_nobody_syncs(&net, &p, fv).await;
    let removing_c = || RemoveDevice {
        removed: dc.fleet_id(),
        rekeyed: vec![RekeyedVaultInput {
            vault_id: fv,
            keyfile_key: Zeroizing::new(NEW_KEYFILE_KEY),
            members: vec![p.da.fleet_id(), p.db.fleet_id()],
            new_password: None,
        }],
        ..removing_b(&p, fv)
    };
    let moved = once_read(|| p.a.service.remove_device(removing_c()))
        .await
        .expect("removed");
    until("b to follow", || {
        p.b.service.account_status().moved.is_some()
    })
    .await;
    for peer in [&p.a, &p.b] {
        peer.service
            .set_account(Some(config(&p.account, &moved.fleet_key, moved.doc)))
            .await
            .expect("named");
    }
    for peer in [&p.a, &p.b] {
        takes_up(peer, &v, fv, old_doc).await;
        assert_eq!(indexed(peer, fv).expect("indexed").epoch, 3);
    }
}

/// As above, where a's list also names a second copy of the vault by the
/// same id, synced on a document of its own: the move is proven from the
/// document the read shows a holding the vault on, the one b syncs it on,
/// so b takes it up.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_removal_proves_from_the_document_the_remover_holds_a_vault_on() {
    let net = FakeNet::default();
    let p = pair(&net, tunables()).await;
    let v = vault("v");
    let (old_doc, fv) = indexed_on_both(&p, &v).await;
    let copy = vault("copy");
    p.a.files.set(&copy, b"copy");
    let _engine = p.a.unlock(&copy).await;
    let copy_doc = p.a.service.create_doc(copy.clone()).await.expect("create");
    assert_ne!(copy_doc, old_doc);
    let named = |vault: &VaultId, doc| VaultSyncWanted {
        fleet_vault: Some(fv),
        ..wanted(vault, Some(doc))
    };
    p.a.service
        .set_desired(vec![named(&v, old_doc), named(&copy, copy_doc)])
        .await
        .expect("desired");
    let (dc, _c) = moved_where_nobody_syncs(&net, &p, fv).await;
    let moved = once_read(|| {
        p.a.service.remove_device(RemoveDevice {
            removed: dc.fleet_id(),
            rekeyed: vec![RekeyedVaultInput {
                vault_id: fv,
                keyfile_key: Zeroizing::new(NEW_KEYFILE_KEY),
                members: vec![p.da.fleet_id(), p.db.fleet_id()],
                new_password: None,
            }],
            ..removing_b(&p, fv)
        })
    })
    .await
    .expect("removed");
    until("b to follow", || {
        p.b.service.account_status().moved.is_some()
    })
    .await;
    for peer in [&p.a, &p.b] {
        peer.service
            .set_account(Some(config(&p.account, &moved.fleet_key, moved.doc)))
            .await
            .expect("named");
    }
    takes_up(&p.b, &v, fv, old_doc).await;
    assert_eq!(indexed(&p.b, fv).expect("indexed").epoch, 3);
}

/// A vault the old identity key alone moved past any re-key is left out,
/// though the device running it re-keyed it, and the document made for it
/// goes. Once the survivors name the move, whose fleet doesn't index
/// the vault, each reports it not indexed: it publishes nothing more to the
/// document the lost device reads, and shares no ticket to it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_left_out_vault_publishes_nothing_more_to_its_document() {
    let net = FakeNet::default();
    let p = pair(&net, tunables()).await;
    let v = vault("v");
    let (old_doc, fv) = indexed_on_both(&p, &v).await;
    let (_dc, c) = third_device(&net, &p).await;
    c.service
        .write_fleet(FleetRecord::VaultEpoch(p.account.vault_epoch(
            fv,
            net.new_doc(),
            u64::MAX,
        )))
        .await
        .expect("epoch");
    for peer in [&p.a, &p.b] {
        until("the highest epoch there is", || {
            indexed(peer, fv).is_some_and(|vault| vault.epoch == u64::MAX)
        })
        .await;
    }
    let new_account = Arc::new(p.account.keys().replaced().expect("rng"));
    let moved = once_read(|| {
        p.a.service.lost_or_stolen(lost_or_stolen(
            &p,
            &p.a,
            vec![p.db.fleet_id()],
            &new_account,
            vec![(fv, vec![p.da.fleet_id(), p.db.fleet_id()])],
        ))
    })
    .await
    .expect("replaced");
    until("b to follow", || {
        p.b.service.account_status().moved.is_some()
    })
    .await;
    for peer in [&p.a, &p.b] {
        peer.service
            .set_account(Some(named_after(&p, &moved)))
            .await
            .expect("named");
    }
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
    // Indexing it again under its id would sign it a first epoch on the
    // old document, sending both back to publishing there.
    assert_eq!(
        once_read(|| p.a.service.index_vault(IndexVault {
            vault: v.clone(),
            account: Arc::clone(&new_account),
            vault_key: p.da.vault_key(),
        }))
        .await,
        Err(IndexVaultError::NotHandedOut)
    );
    let engine_a = p.a.unlock(&v).await;
    engine_a.save(b"after the replacement");
    tokio::time::sleep(SETTLE).await;
    assert!(!net.offers(old_doc, p.da.author, b"after the replacement"));
    assert_eq!(p.a.status(&v).publish, PublishStatus::NotIndexed);
}
