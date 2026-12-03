//! The account's vault index over the fake network: a device indexes a
//! vault both devices sync, the other takes its part, and each is then a
//! member a removal of it re-keys the vault for.

mod common;

use common::{FakeNet, Pair, SETTLE, also_syncing, pair, syncing, tunables, until, vault, wanted};
use keys_account::fleet::{FleetVault, IndexRefused, MemberState, VaultId as FleetVaultId};
use keys_pairing::AccountKeys;
use keys_sync::{
    IndexVault, IndexVaultError, IndexedVault, KeyError, TakePart, TakenPart, VaultId,
    VaultSyncWanted, VerbError,
};

const KEYFILE_KEY: [u8; 32] = [0x5a; 32];

fn index_request(p: &Pair, v: &VaultId) -> IndexVault {
    IndexVault {
        vault: v.clone(),
        account: p.account.keys(),
        vault_key: p.da.vault_key(),
    }
}

fn take_part_request(p: &Pair) -> TakePart {
    TakePart {
        vault_key: p.db.vault_key(),
    }
}

/// What taking part answers with every vault's keys to hand.
fn taken(indexed: Vec<IndexedVault>) -> TakenPart {
    TakenPart {
        indexed,
        ..TakenPart::default()
    }
}

/// Both devices' vaults open with the keyfile whose key is [`KEYFILE_KEY`].
fn with_keyfile(p: &Pair) {
    for peer in [&p.a, &p.b] {
        *peer.keys.keyfile_key.lock().expect("lock") = Some(KEYFILE_KEY);
    }
}

/// `ask`'s answer once the fleet has been read since this device's latest
/// write, as a client asks again on [`VerbError::FleetUnread`].
async fn once_read<T, E, F>(mut ask: impl FnMut() -> F) -> Result<T, E>
where
    F: std::future::Future<Output = Result<T, E>>,
    E: Unread,
{
    let deadline = tokio::time::Instant::now() + common::WAIT_LIMIT;
    loop {
        match ask().await {
            Err(e) if e.unread() && tokio::time::Instant::now() < deadline => {
                tokio::time::sleep(SETTLE / 10).await;
            }
            answer => return answer,
        }
    }
}

trait Unread {
    fn unread(&self) -> bool;
}

impl Unread for VerbError {
    fn unread(&self) -> bool {
        *self == VerbError::FleetUnread
    }
}

impl Unread for IndexVaultError {
    fn unread(&self) -> bool {
        *self == IndexVaultError::Verb(VerbError::FleetUnread)
    }
}

/// The vault `peer`'s latest read indexes as `fleet_vault`.
fn indexed(peer: &common::Peer, fleet_vault: FleetVaultId) -> Option<FleetVault> {
    peer.service
        .account_status()
        .read?
        .view
        .vaults
        .iter()
        .find(|v| v.vault_id == fleet_vault)
        .cloned()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_synced_vault_is_indexed_once_and_each_holder_takes_its_part() {
    let net = FakeNet::default();
    let p = pair(&net, tunables()).await;
    let v = vault("v");
    let doc = syncing(&p, &v, None).await;
    with_keyfile(&p);

    let fleet_vault = once_read(|| p.a.service.index_vault(index_request(&p, &v)))
        .await
        .expect("indexed");
    let (a_id, b_id) = (p.da.id().0, p.db.id().0);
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

    // Indexing again, with the id kept or not, is the same vault.
    assert_eq!(
        once_read(|| p.a.service.index_vault(index_request(&p, &v))).await,
        Ok(fleet_vault)
    );

    // b, holding it too, takes its part: it seals itself the secrets, so a
    // removal of it re-keys the vault.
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

    // A vault that opens without a keyfile isn't indexed.
    assert_eq!(
        once_read(|| p.a.service.index_vault(index_request(&p, &v))).await,
        Err(IndexVaultError::Verb(VerbError::KeyfileRequired))
    );
    with_keyfile(&p);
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

    // Once indexed, the document is that vault's: a list naming the vault
    // by another id is refused.
    let fleet_vault = once_read(|| p.a.service.index_vault(index_request(&p, &v)))
        .await
        .expect("indexed");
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
        Err(IndexVaultError::Refused(IndexRefused::DocIndexedAsAnother(
            fleet_vault
        )))
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn taking_part_skips_a_vault_the_account_doesnt_index() {
    let net = FakeNet::default();
    let p = pair(&net, tunables()).await;
    let v = vault("v");
    syncing(&p, &v, None).await;
    with_keyfile(&p);
    assert_eq!(
        once_read(|| p.b.service.take_part(take_part_request(&p))).await,
        Ok(taken(vec![]))
    );
    tokio::time::sleep(SETTLE).await;
    let read = p.a.service.account_status().read.expect("read");
    assert_eq!(read.view.vaults, Vec::new());
}

/// `peer`'s list syncs `v` on `doc`, naming it by `fleet_vault`.
async fn naming(
    peer: &common::Peer,
    v: &VaultId,
    doc: keys_sync::DocId,
    fleet_vault: FleetVaultId,
) {
    peer.service
        .set_desired(vec![VaultSyncWanted {
            fleet_vault: Some(fleet_vault),
            ..wanted(v, Some(doc))
        }])
        .await
        .expect("desired");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_vault_being_let_go_keeps_its_released_holding() {
    let net = FakeNet::default();
    let p = pair(&net, tunables()).await;
    let v = vault("v");
    let doc = syncing(&p, &v, None).await;
    with_keyfile(&p);
    let fleet_vault = once_read(|| p.a.service.index_vault(index_request(&p, &v)))
        .await
        .expect("indexed");
    naming(&p.a, &v, doc, fleet_vault).await;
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
    // It goes over a's holding, in the same slot.
    until("the release to be written", || {
        net.hashes_by(p.fleet, p.da.author)
            .iter()
            .any(|h| !before.contains(h))
    })
    .await;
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
    with_keyfile(&p);
    // a names the vault before indexing it: the index keeps that id.
    let named: FleetVaultId = [0xff; 16];
    naming(&p.a, &v, doc, named).await;
    assert_eq!(
        once_read(|| p.a.service.index_vault(index_request(&p, &v))).await,
        Ok(named)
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
    assert_eq!(
        once_read(|| p.b.service.take_part(take_part_request(&p))).await,
        Ok(taken(vec![IndexedVault {
            vault: v.clone(),
            fleet_vault: named,
        }]))
    );
    let b_id = p.db.id().0;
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
    syncing(&p, &v, None).await;
    // Only a's key provider gives the vault a keyfile.
    *p.a.keys.keyfile_key.lock().expect("lock") = Some(KEYFILE_KEY);
    let fleet_vault = once_read(|| p.a.service.index_vault(index_request(&p, &v)))
        .await
        .expect("indexed");
    until("b to read the vault indexed", || {
        indexed(&p.b, fleet_vault).is_some()
    })
    .await;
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
            .may_hold(&p.db.id().0)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_vault_whose_keyfile_key_cant_be_had_waits_while_the_others_take_part() {
    let net = FakeNet::default();
    let p = pair(&net, tunables()).await;
    let (v, w) = (vault("v"), vault("w"));
    let v_doc = syncing(&p, &v, None).await;
    also_syncing(&p, &w, &[wanted(&v, Some(v_doc))]).await;
    with_keyfile(&p);
    let v_id = once_read(|| p.a.service.index_vault(index_request(&p, &v)))
        .await
        .expect("v indexed");
    let w_id = once_read(|| p.a.service.index_vault(index_request(&p, &w)))
        .await
        .expect("w indexed");
    until("b to read both vaults indexed", || {
        indexed(&p.b, v_id).is_some() && indexed(&p.b, w_id).is_some()
    })
    .await;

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
        keyfile_changed: vec![],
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
    let b_id = p.db.id().0;
    until("a to read b as a member of w", || {
        indexed(&p.a, w_id).is_some_and(|vault| vault.may_hold(&b_id))
    })
    .await;
    assert!(!indexed(&p.a, v_id).expect("indexed").may_hold(&b_id));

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
    until("a to read b as a member of v", || {
        indexed(&p.a, v_id).is_some_and(|vault| vault.may_hold(&b_id))
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_vault_renamed_while_its_ticket_is_fetched_is_left_alone() {
    let net = FakeNet::default();
    let p = pair(&net, tunables()).await;
    let v = vault("v");
    let doc = syncing(&p, &v, None).await;
    with_keyfile(&p);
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

    // Indexing: the list names the vault by another id meanwhile.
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
    let fleet_vault = once_read(|| p.a.service.index_vault(index_request(&p, &v)))
        .await
        .expect("indexed");
    assert_eq!(fleet_vault, other);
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
