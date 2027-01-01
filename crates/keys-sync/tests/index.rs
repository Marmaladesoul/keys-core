//! The account's vault index over the fake network: a device indexes a
//! vault both devices sync, the other takes its part, and each is then a
//! member a removal of it re-keys the vault for.

mod common;

use common::index::{
    KEYFILE_KEY, index_alone, index_named, index_request, indexed, naming, once_read,
    password_agrees, switched_on_for_b, take_part_request, taken,
};
use common::{
    FakeEngine, FakeNet, Pair, SETTLE, also_syncing, config, lock, pair, syncing, tunables, until,
    vault, wanted,
};
use keys_account::fleet::{IndexRefused, MemberState, VaultId as FleetVaultId};
use keys_pairing::AccountKeys;
use keys_sync::{
    ContentHash, FailureCode, IndexOutcome, IndexVault, IndexVaultError, IndexedVault, IngestError,
    IngestOutcome, KeyError, PublishStatus, TakePart, TakenPart, VaultId, VaultSyncWanted,
    VerbError,
};

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::too_many_lines)] // One story, step by step.
async fn a_synced_vault_is_indexed_once_and_each_holder_takes_its_part() {
    let net = FakeNet::default();
    let p = pair(&net, tunables()).await;
    let v = vault("v");
    let doc = syncing(&p, &v, None).await;

    // Nothing is written until a's list names the vault by the id the
    // first ask gives; the second writes under it.
    let written = net.hashes_by(p.fleet, p.da.author);
    let Ok(IndexOutcome::ToName(given)) =
        once_read(|| p.a.service.index_vault(index_request(&p, &v))).await
    else {
        panic!("an id to name");
    };
    tokio::time::sleep(SETTLE).await;
    assert_eq!(net.hashes_by(p.fleet, p.da.author), written);
    // Named by the id it minted, the vault is indexed under that id: the
    // second ask takes it from the list, never minting another.
    naming(&p.a, &v, doc, given).await;
    assert_eq!(
        once_read(|| p.a.service.index_vault(index_request(&p, &v))).await,
        Ok(IndexOutcome::Indexed(given))
    );
    let fleet_vault = given;
    let (a_id, b_id) = (p.da.fleet_id(), p.db.fleet_id());
    until("both to read the vault indexed, a ready", || {
        [&p.a, &p.b].iter().all(|peer| {
            indexed(peer, fleet_vault).is_some_and(|vault| {
                vault.doc_id == doc.0 && vault.member_state(&a_id) == Some(MemberState::Ready)
            })
        })
    })
    .await;
    let vault = indexed(&p.b, fleet_vault).expect("indexed");
    assert!(vault.may_hold(&a_id));
    assert!(!vault.may_hold(&b_id));
    let (_, holding) = vault
        .holdings
        .iter()
        .find(|(holder, _)| *holder == a_id)
        .expect("a's holding");
    assert!(holding.own_head.is_some());

    // Indexing again is the same vault, and so is the id given to a list
    // that doesn't name it.
    assert_eq!(
        once_read(|| p.a.service.index_vault(index_request(&p, &v))).await,
        Ok(IndexOutcome::Indexed(fleet_vault))
    );
    p.a.service
        .set_desired(vec![wanted(&v, Some(doc))])
        .await
        .expect("unnamed");
    assert_eq!(
        once_read(|| p.a.service.index_vault(index_request(&p, &v))).await,
        Ok(IndexOutcome::ToName(fleet_vault))
    );
    naming(&p.a, &v, doc, fleet_vault).await;

    // b, holding it too, is first given its id to name: nothing is
    // written for a vault its list names by no id.
    assert_eq!(
        once_read(|| p.b.service.take_part(take_part_request(&p))).await,
        Ok(TakenPart {
            to_name: vec![IndexedVault {
                vault: v.clone(),
                fleet_vault,
            }],
            ..TakenPart::default()
        })
    );
    tokio::time::sleep(SETTLE).await;
    assert!(!indexed(&p.a, fleet_vault).expect("indexed").may_hold(&b_id));

    // Named, b says it holds the vault, so a removal of it re-keys the
    // vault, but it hasn't been given the key the password is sealed under:
    // it is no member until another device switches the vault on for it.
    naming(&p.b, &v, doc, fleet_vault).await;
    assert_eq!(
        once_read(|| p.b.service.take_part(take_part_request(&p))).await,
        Ok(TakenPart {
            not_switched_on: vec![v.clone()],
            ..TakenPart::default()
        })
    );
    until("a to read that b holds the vault", || {
        indexed(&p.a, fleet_vault).is_some_and(|vault| vault.may_hold(&b_id))
    })
    .await;
    assert!(
        !indexed(&p.a, fleet_vault)
            .expect("indexed")
            .members
            .iter()
            .any(|member| member.device_id == b_id)
    );

    // Switched on, b takes its part: it seals itself the secrets.
    switched_on_for_b(&p, &v, fleet_vault).await;
    assert_eq!(
        once_read(|| p.b.service.take_part(take_part_request(&p))).await,
        Ok(taken(vec![IndexedVault {
            vault: v.clone(),
            fleet_vault,
        }]))
    );
    until("a to read b as a member", || {
        indexed(&p.a, fleet_vault).is_some_and(|vault| {
            vault.may_hold(&b_id) && vault.member_state(&b_id) == Some(MemberState::Ready)
        })
    })
    .await;
    // b's own read holds its seal once it has read its own write back.
    let b_opens = || {
        let read = p.b.service.account_status().read?;
        let vault = read
            .view
            .vaults
            .iter()
            .find(|v| v.vault_id == fleet_vault)?;
        vault
            .open_keyfile_key(&read.view.devices, &b_id, &p.db.vault_key())
            .ok()
            .map(|key| *key)
    };
    until("b to open its keyfile key", || b_opens().is_some()).await;
    assert_eq!(b_opens(), Some(KEYFILE_KEY));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn indexing_is_refused_where_it_would_mislead() {
    let net = FakeNet::default();
    let p = pair(&net, tunables()).await;
    let v = vault("v");
    let doc = syncing(&p, &v, None).await;

    // A vault named by an id the account doesn't index and this device
    // didn't hand out left the account, or the id isn't the account's: it
    // isn't indexed under it, and it publishes nothing.
    let not_handed_out: FleetVaultId = [0x33; 16];
    naming(&p.a, &v, doc, not_handed_out).await;
    assert_eq!(
        once_read(|| p.a.service.index_vault(index_request(&p, &v))).await,
        Err(IndexVaultError::NotHandedOut)
    );
    until("the vault not indexed", || {
        p.a.status(&v).publish == PublishStatus::NotIndexed
    })
    .await;

    // Named instead by the id this device hands out, a vault that opens
    // without a keyfile isn't indexed under it.
    p.a.service
        .set_desired(vec![wanted(&v, Some(doc))])
        .await
        .expect("desired");
    let Ok(IndexOutcome::ToName(fleet_vault)) =
        once_read(|| p.a.service.index_vault(index_request(&p, &v))).await
    else {
        panic!("an id to name");
    };
    naming(&p.a, &v, doc, fleet_vault).await;
    p.a.keys.set_keyfile_key(None);
    assert_eq!(
        once_read(|| p.a.service.index_vault(index_request(&p, &v))).await,
        Err(IndexVaultError::Verb(VerbError::KeyfileRequired))
    );
    // With its keyfile back it publishes, named and not indexed yet.
    p.a.keys.set_keyfile_key(Some(KEYFILE_KEY));
    let engine_a = p.a.unlock(&v).await;
    engine_a.save(b"named, not indexed");
    p.a.offers(doc, b"named, not indexed").await;
    assert_ne!(p.a.status(&v).publish, PublishStatus::NotIndexed);
    // A key store that can't give the keyfile now is asked again; one with
    // no key for the vault needs the user.
    for (refused, error) in [
        (KeyError::Locked, VerbError::KeyUnavailable),
        (KeyError::NotFound, VerbError::KeyFactorsUnusable),
    ] {
        p.a.keys
            .keyfile_refused
            .lock()
            .expect("lock")
            .insert(v.clone(), refused);
        assert_eq!(
            once_read(|| p.a.service.index_vault(index_request(&p, &v))).await,
            Err(IndexVaultError::Verb(error))
        );
    }
    p.a.keys.keyfile_refused.lock().expect("lock").clear();
    // A vault the list doesn't sync has no document to index.
    assert_eq!(
        p.a.service
            .index_vault(index_request(&p, &vault("w")))
            .await,
        Err(IndexVaultError::Verb(VerbError::NoDoc))
    );
    // Keys that aren't the account's sign nothing.
    let stranger = std::sync::Arc::new(AccountKeys::generate().expect("rng").0);
    assert_eq!(
        once_read(|| p.a.service.index_vault(IndexVault {
            account: std::sync::Arc::clone(&stranger),
            ..index_request(&p, &v)
        }))
        .await,
        Err(IndexVaultError::Refused(IndexRefused::NotTheAccount))
    );

    assert_eq!(
        once_read(|| p.a.service.index_vault(index_request(&p, &v))).await,
        Ok(IndexOutcome::Indexed(fleet_vault))
    );
}

/// Where another device indexed a vault's document first, the id this
/// device handed out for it is refused naming the index's, and taking part
/// gives that id to name; an id neither indexed nor handed out is refused
/// as one that left the account.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_document_another_device_indexed_first_gives_its_id_to_name() {
    let net = FakeNet::default();
    let p = pair(&net, tunables()).await;
    let v = vault("v");
    let doc = syncing(&p, &v, None).await;
    let Ok(IndexOutcome::ToName(fleet_vault)) =
        once_read(|| p.a.service.index_vault(index_request(&p, &v))).await
    else {
        panic!("an id to name");
    };
    naming(&p.a, &v, doc, fleet_vault).await;

    // b is handed an id of its own for the vault and names it, before a
    // indexes the document under a's.
    let b_request = || IndexVault {
        vault: v.clone(),
        account: p.account.keys(),
        vault_key: p.db.vault_key(),
    };
    let Ok(IndexOutcome::ToName(b_handed_out)) =
        once_read(|| p.b.service.index_vault(b_request())).await
    else {
        panic!("an id to name");
    };
    assert_ne!(b_handed_out, fleet_vault);
    naming(&p.b, &v, doc, b_handed_out).await;
    assert_eq!(
        once_read(|| p.a.service.index_vault(index_request(&p, &v))).await,
        Ok(IndexOutcome::Indexed(fleet_vault))
    );
    until("b to read the vault indexed", || {
        indexed(&p.b, fleet_vault).is_some()
    })
    .await;

    // Once indexed, the document is that vault's: indexing it under the id
    // b was handed out is refused naming the index's, and taking part
    // gives b that id to name.
    assert_eq!(
        once_read(|| p.b.service.index_vault(b_request())).await,
        Err(IndexVaultError::Refused(IndexRefused::DocIndexedAsAnother(
            fleet_vault
        )))
    );
    assert_eq!(
        once_read(|| p.b.service.take_part(take_part_request(&p))).await,
        Ok(TakenPart {
            to_name: vec![IndexedVault {
                vault: v.clone(),
                fleet_vault,
            }],
            ..TakenPart::default()
        })
    );

    // A list naming the vault by an id neither indexed nor handed out is
    // refused as one that left the account, not told the index's id: the
    // old identity key can sign a written-off vault's document into the
    // index under another id, and renaming to it would publish there.
    let other: FleetVaultId = [0xee; 16];
    p.a.service
        .set_desired(vec![VaultSyncWanted {
            fleet_vault: Some(other),
            ..wanted(&v, Some(doc))
        }])
        .await
        .expect("desired");
    assert_eq!(
        once_read(|| p.a.service.index_vault(index_request(&p, &v))).await,
        Err(IndexVaultError::NotHandedOut)
    );
    // Nor does taking part give it the index's id to name.
    assert_eq!(
        once_read(|| p.a.service.take_part(TakePart {
            vault_key: p.da.vault_key(),
        }))
        .await
        .map(|taken| taken.to_name),
        Ok(Vec::new())
    );
}

/// The id a vault is given to name is the same each time it's asked for
/// before the vault is indexed, and is kept across a relaunch: named by
/// it, the vault is indexed under it, never refused as one that left the
/// account.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_id_handed_out_is_kept_until_the_vault_is_indexed_under_it() {
    let net = FakeNet::default();
    let p = pair(&net, tunables()).await;
    let v = vault("v");
    let doc = syncing(&p, &v, None).await;
    let Ok(IndexOutcome::ToName(given)) =
        once_read(|| p.a.service.index_vault(index_request(&p, &v))).await
    else {
        panic!("an id to name");
    };
    assert_eq!(
        once_read(|| p.a.service.index_vault(index_request(&p, &v))).await,
        Ok(IndexOutcome::ToName(given))
    );

    p.a.service.shutdown().await;
    let a = p.a.relaunch();
    a.service
        .set_account(Some(config(&p.account, &p.key, p.fleet)))
        .await
        .expect("account");
    naming(&a, &v, doc, given).await;
    let _engine = a.unlock(&v).await;
    assert_eq!(
        once_read(|| a.service.index_vault(index_request(&p, &v))).await,
        Ok(IndexOutcome::Indexed(given))
    );
    until("the vault indexed", || indexed(&a, given).is_some()).await;
    assert_eq!(a.status(&v).publish, PublishStatus::Current);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn taking_part_skips_a_vault_the_account_doesnt_index() {
    let net = FakeNet::default();
    let p = pair(&net, tunables()).await;
    let v = vault("v");
    syncing(&p, &v, None).await;
    assert_eq!(
        once_read(|| p.b.service.take_part(take_part_request(&p))).await,
        Ok(taken(vec![]))
    );
    tokio::time::sleep(SETTLE).await;
    let read = p.a.service.account_status().read.expect("read");
    assert_eq!(read.view.vaults, Vec::new());
}

/// What a release asked on the device itself writes: its switch-off, then
/// the released holding.
const RELEASE_WRITES: usize = 2;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_vault_being_let_go_keeps_its_released_holding() {
    let net = FakeNet::default();
    let p = pair(&net, tunables()).await;
    let v = vault("v");
    let doc = syncing(&p, &v, None).await;
    let fleet_vault = index_alone(&p, &v, doc).await;
    until("b to read the vault indexed", || {
        indexed(&p.b, fleet_vault).is_some()
    })
    .await;
    // With b down, nobody says it holds a's release, which stays in flight.
    p.b.service.shutdown().await;
    let before = net.hashes_by(p.fleet, p.da.author);
    let a = std::sync::Arc::new(p.a);
    let releasing = {
        let a = std::sync::Arc::clone(&a);
        let v = v.clone();
        tokio::spawn(async move { once_read(|| a.service.release_and_remove(v.clone())).await })
    };
    // The switch-off lands first, in a slot of its own, then the release
    // over a's holding, in the holding's slot. Each goes out only once its
    // sequence is on disk, so each landing gets a wait of its own. The
    // release stays in flight until the account is let go below, so its
    // ending first is the failure, and its answer says why.
    let landed = || {
        net.hashes_by(p.fleet, p.da.author)
            .iter()
            .filter(|hash| !before.contains(hash))
            .count()
    };
    for writes in 1..=RELEASE_WRITES {
        until("a's next release write to land", || {
            releasing.is_finished() || landed() >= writes
        })
        .await;
    }
    assert!(
        !releasing.is_finished(),
        "the release ended before it landed: {:?}",
        releasing.await.expect("joined")
    );
    let released = net.hashes_by(p.fleet, p.da.author);

    // Taking part leaves the vault out rather than write a holding over
    // the release, and indexing it again is refused.
    assert_eq!(
        once_read(|| a.service.take_part(TakePart {
            vault_key: p.da.vault_key(),
        }))
        .await,
        Ok(taken(vec![]))
    );
    assert_eq!(
        once_read(|| a.service.index_vault(IndexVault {
            vault: v.clone(),
            account: p.account.keys(),
            vault_key: p.da.vault_key(),
        }))
        .await,
        Err(IndexVaultError::Verb(VerbError::ReleaseInFlight))
    );
    tokio::time::sleep(SETTLE).await;
    assert_eq!(net.hashes_by(p.fleet, p.da.author), released);
    a.service.set_account(None).await.expect("no account");
    assert_eq!(releasing.await.expect("joined"), Err(VerbError::Superseded));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_vault_named_by_its_id_is_found_by_it_beside_another_on_its_document() {
    let net = FakeNet::default();
    let p = pair(&net, tunables()).await;
    let v = vault("v");
    let doc = syncing(&p, &v, None).await;
    // a names the vault by the id it hands out: the index keeps that id.
    let Ok(IndexOutcome::ToName(named)) =
        once_read(|| p.a.service.index_vault(index_request(&p, &v))).await
    else {
        panic!("an id to name");
    };
    naming(&p.a, &v, doc, named).await;
    assert_eq!(
        once_read(|| p.a.service.index_vault(index_request(&p, &v))).await,
        Ok(IndexOutcome::Indexed(named))
    );
    // Another vault the account indexes on the same document, listed first.
    let first: FleetVaultId = [0x01; 16];
    p.a.service
        .write_fleet(keys_account::fleet::FleetRecord::VaultEpoch(
            p.account.vault_epoch(first, doc, 1),
        ))
        .await
        .expect("epoch written");
    until("b to read both vaults on the document", || {
        indexed(&p.b, named).is_some() && indexed(&p.b, first).is_some()
    })
    .await;

    // b, naming the vault by its id, takes its part in that one.
    naming(&p.b, &v, doc, named).await;
    switched_on_for_b(&p, &v, named).await;
    assert_eq!(
        once_read(|| p.b.service.take_part(take_part_request(&p))).await,
        Ok(taken(vec![IndexedVault {
            vault: v.clone(),
            fleet_vault: named,
        }]))
    );
    let b_id = p.db.fleet_id();
    until("a to read b as a member of the named vault", || {
        indexed(&p.a, named).is_some_and(|vault| vault.may_hold(&b_id))
    })
    .await;
    assert!(!indexed(&p.a, first).expect("indexed").may_hold(&b_id));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn taking_part_lists_an_indexed_vault_that_opens_without_a_keyfile_here() {
    let net = FakeNet::default();
    let p = pair(&net, tunables()).await;
    let v = vault("v");
    let doc = syncing(&p, &v, None).await;
    // Only a's key provider gives the vault a keyfile.
    p.b.keys.set_keyfile_key(None);
    let fleet_vault = index_alone(&p, &v, doc).await;
    until("b to read the vault indexed", || {
        indexed(&p.b, fleet_vault).is_some()
    })
    .await;
    naming(&p.b, &v, doc, fleet_vault).await;
    assert_eq!(
        once_read(|| p.b.service.take_part(take_part_request(&p))).await,
        Ok(TakenPart {
            keyfile_changed: vec![v.clone()],
            ..TakenPart::default()
        })
    );
    tokio::time::sleep(SETTLE).await;
    assert!(
        !indexed(&p.a, fleet_vault)
            .expect("indexed")
            .may_hold(&p.db.fleet_id())
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_vault_whose_keyfile_key_cant_be_had_waits_while_the_others_take_part() {
    let net = FakeNet::default();
    let p = pair(&net, tunables()).await;
    let (v, w) = (vault("v"), vault("w"));
    let v_doc = syncing(&p, &v, None).await;
    let w_doc = also_syncing(&p, &w, &[wanted(&v, Some(v_doc))]).await;
    let v_id = index_named(
        &p,
        &v,
        vec![wanted(&v, Some(v_doc)), wanted(&w, Some(w_doc))],
    )
    .await;
    let v_named = VaultSyncWanted {
        fleet_vault: Some(v_id),
        ..wanted(&v, Some(v_doc))
    };
    let w_id = index_named(&p, &w, vec![v_named, wanted(&w, Some(w_doc))]).await;
    until("b to read both vaults indexed", || {
        indexed(&p.b, v_id).is_some() && indexed(&p.b, w_id).is_some()
    })
    .await;
    p.b.service
        .set_desired(vec![
            VaultSyncWanted {
                fleet_vault: Some(v_id),
                ..wanted(&v, Some(v_doc))
            },
            VaultSyncWanted {
                fleet_vault: Some(w_id),
                ..wanted(&w, Some(w_doc))
            },
        ])
        .await
        .expect("both named");
    switched_on_for_b(&p, &v, v_id).await;
    switched_on_for_b(&p, &w, w_id).await;
    let b_id = p.db.fleet_id();
    let has_part = |fleet_vault: FleetVaultId| {
        indexed(&p.a, fleet_vault).is_some_and(|vault| vault.sealed_by_itself(&b_id).is_some())
    };

    // b's key store can't give v's keyfile key now: w goes ahead, v waits
    // to be asked again.
    let refuse = |refused: KeyError| {
        p.b.keys
            .keyfile_refused
            .lock()
            .expect("lock")
            .insert(v.clone(), refused);
    };
    let only_w = |later: Vec<VaultId>, unusable: Vec<VaultId>| TakenPart {
        indexed: vec![IndexedVault {
            vault: w.clone(),
            fleet_vault: w_id,
        }],
        later,
        unusable,
        ..TakenPart::default()
    };
    refuse(KeyError::Locked);
    assert_eq!(
        once_read(|| p.b.service.take_part(take_part_request(&p))).await,
        Ok(only_w(vec![v.clone()], vec![]))
    );
    // One with no key saved for it waits for the user instead.
    refuse(KeyError::NotFound);
    assert_eq!(
        once_read(|| p.b.service.take_part(take_part_request(&p))).await,
        Ok(only_w(vec![], vec![v.clone()]))
    );
    until("a to read b's part in w", || has_part(w_id)).await;
    assert!(!has_part(v_id));

    // Asked again with it to hand, v takes its part too.
    p.b.keys.keyfile_refused.lock().expect("lock").clear();
    let mut both = once_read(|| p.b.service.take_part(take_part_request(&p)))
        .await
        .expect("took part");
    both.indexed
        .sort_by(|x, y| x.vault.as_str().cmp(y.vault.as_str()));
    assert_eq!(
        both,
        taken(vec![
            IndexedVault {
                vault: v.clone(),
                fleet_vault: v_id,
            },
            IndexedVault {
                vault: w.clone(),
                fleet_vault: w_id,
            },
        ])
    );
    until("a to read b's part in v", || has_part(v_id)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_vault_renamed_while_its_ticket_is_fetched_is_left_alone() {
    let net = FakeNet::default();
    let p = pair(&net, tunables()).await;
    let v = vault("v");
    let doc = syncing(&p, &v, None).await;
    let own_take_part = || TakePart {
        vault_key: p.da.vault_key(),
    };
    // A complete read first, so the verbs below get to their ticket.
    assert_eq!(
        once_read(|| p.a.service.take_part(own_take_part())).await,
        Ok(taken(vec![]))
    );
    let hang = |hung: bool| {
        p.a.faults()
            .hang_share_ticket
            .store(hung, std::sync::atomic::Ordering::SeqCst);
    };
    let other: FleetVaultId = [0xee; 16];
    let Ok(IndexOutcome::ToName(handed_out)) =
        once_read(|| p.a.service.index_vault(index_request(&p, &v))).await
    else {
        panic!("an id to name");
    };

    // Indexing: the list names the vault by another id meanwhile.
    naming(&p.a, &v, doc, handed_out).await;
    hang(true);
    let indexing = p.a.service.index_vault(index_request(&p, &v));
    let renaming = async {
        tokio::time::sleep(SETTLE).await;
        naming(&p.a, &v, doc, other).await;
        hang(false);
    };
    let (indexed_meanwhile, ()) = tokio::join!(indexing, renaming);
    assert_eq!(
        indexed_meanwhile,
        Err(IndexVaultError::Verb(VerbError::Superseded))
    );
    tokio::time::sleep(SETTLE).await;
    let read = p.a.service.account_status().read.expect("read");
    assert_eq!(read.view.vaults, Vec::new());

    // Taking part: indexed under the id the list names, then renamed.
    let fleet_vault = handed_out;
    naming(&p.a, &v, doc, fleet_vault).await;
    assert_eq!(
        once_read(|| p.a.service.index_vault(index_request(&p, &v))).await,
        Ok(IndexOutcome::Indexed(fleet_vault))
    );
    assert_eq!(
        once_read(|| p.a.service.take_part(own_take_part())).await,
        Ok(taken(vec![IndexedVault {
            vault: v.clone(),
            fleet_vault,
        }]))
    );
    let before = net.hashes_by(p.fleet, p.da.author);
    hang(true);
    let taking_part = p.a.service.take_part(own_take_part());
    let renaming = async {
        tokio::time::sleep(SETTLE).await;
        naming(&p.a, &v, doc, [0xdd; 16]).await;
        hang(false);
    };
    let (taken_meanwhile, ()) = tokio::join!(taking_part, renaming);
    assert_eq!(taken_meanwhile, Ok(taken(vec![])));
    tokio::time::sleep(SETTLE).await;
    assert_eq!(net.hashes_by(p.fleet, p.da.author), before);
}

/// What a's fleet read says b holds of a's copies, if b has one of its own.
fn claimed_of_a(p: &Pair, fleet_vault: FleetVaultId) -> Option<Vec<[u8; 32]>> {
    let vault = indexed(&p.a, fleet_vault)?;
    let (_, holding) = (vault.holdings.iter()).find(|(device, _)| *device == p.db.fleet_id())?;
    holding.own_head?;
    let of_a = (holding.peer_heads.iter()).filter(|(device, _)| *device == p.da.fleet_id());
    Some(of_a.map(|(_, copy)| *copy).collect())
}

/// What a device told the account it had merged is taken back once its file
/// was replaced, though the app was killed before it could: another device
/// may let its own copy go on that word.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_claim_from_before_the_file_was_replaced_is_taken_back() {
    let net = FakeNet::default();
    let p = pair(&net, tunables()).await;
    let v = vault("v");
    let doc = syncing(&p, &v, None).await;
    let fleet_vault = index_alone(&p, &v, doc).await;
    naming(&p.b, &v, doc, fleet_vault).await;
    // b takes part on its own read, which may trail a's write: a vault it
    // names that its read doesn't index yet is left out unlisted.
    until("b to read the vault indexed", || {
        indexed(&p.b, fleet_vault).is_some()
    })
    .await;
    let engine_a = p.a.unlock(&v).await;
    engine_a.script(|_| Ok(IngestOutcome::NoChange));
    let engine_b = p.b.unlock(&v).await;
    password_agrees(&p.b, &v).await;
    engine_b.save(b"b's own");
    p.b.offers(doc, b"b's own").await;
    let copy = ContentHash::of(b"one");
    until("b to hold a's copy", || {
        p.b.status(&v).merged_copies == Some(vec![(p.da.id(), copy)])
    })
    .await;
    let taken = once_read(|| p.b.service.take_part(take_part_request(&p)))
        .await
        .expect("takes part");
    // Both answers write b's holding; a vault left out has none written, and
    // nothing below asks again.
    let holding_written = taken.indexed.iter().any(|indexed| indexed.vault == v)
        || taken.not_switched_on.contains(&v);
    assert!(
        holding_written,
        "b wrote no holding of the vault: {taken:?}"
    );
    until("a to read that b holds its copy", || {
        claimed_of_a(&p, fleet_vault) == Some(vec![copy.0])
    })
    .await;

    // Or b would take it back by itself.
    lock(&p.b.faults().fail_set_entry_in).insert(p.fleet);
    engine_b.script(|_| Err(IngestError::Failed(FailureCode(1))));
    engine_b.replace(b"an old backup");
    until("b to claim nothing", || {
        p.b.status(&v).merged_copies == Some(Vec::new())
    })
    .await;
    tokio::time::sleep(SETTLE).await;
    p.b.service.shutdown().await;
    lock(&p.b.faults().fail_set_entry_in).clear();
    let b = p.b.relaunch();
    b.service
        .set_account(Some(config(&p.account, &p.key, p.fleet)))
        .await
        .expect("account");
    naming(&b, &v, doc, fleet_vault).await;
    // Set to fail before it's attached: a round can start as soon as it is.
    let unmerged = FakeEngine::new(&v, &b.files);
    unmerged.script(|_| Err(IngestError::Failed(FailureCode(1))));
    b.attach(&v, &unmerged).await;
    once_read(|| b.service.take_part(take_part_request(&p)))
        .await
        .expect("takes part again");
    until("a to read that b no longer says so", || {
        claimed_of_a(&p, fleet_vault) == Some(Vec::new())
    })
    .await;

    // Merged again, it is left be from the next launch on.
    b.service.detach_engine(v.clone());
    let merged = FakeEngine::new(&v, &b.files);
    merged.script(|_| Ok(IngestOutcome::NoChange));
    b.attach(&v, &merged).await;
    until("b to hold a's copy again", || {
        b.status(&v).merged_copies == Some(vec![(p.da.id(), copy)])
    })
    .await;
    tokio::time::sleep(SETTLE).await;
    b.service.shutdown().await;
    let b = b.relaunch();
    b.service
        .set_account(Some(config(&p.account, &p.key, p.fleet)))
        .await
        .expect("account");
    naming(&b, &v, doc, fleet_vault).await;
    let last = b.unlock(&v).await;
    tokio::time::sleep(SETTLE).await;
    assert_eq!(last.ingest_count(), 0);
}
