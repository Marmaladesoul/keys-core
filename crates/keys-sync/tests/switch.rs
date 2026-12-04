//! Switching an indexed vault on for another device over the fake network:
//! a seals b the vault's secrets, b names the vault, takes its keyfile and
//! takes the vault up on its document, then takes its part.

mod common;

use common::index::{KEYFILE_KEY, index_alone, indexed, naming, once_read, taken, with_keyfile};
use common::rekey::{MoveProof, NEW_KEYFILE_KEY, rekey_by};
use common::{FakeNet, Pair, SETTLE, config, pair, tunables, until, vault, wanted};
use keys_account::fleet::{MemberState, SwitchRefused, VaultId as FleetVaultId};
use keys_sync::state_file::{Loaded, Proof, load};
use keys_sync::{
    DocId, IndexedVault, PublishStatus, RekeyedVault, SwitchOn, SwitchOnError, SwitchedOn,
    SwitchedOnVault, TakePart, TakeUpRefused, VaultId, VaultSyncWanted, VerbError,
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

fn switch_on_for(p: &Pair, v: &VaultId, member: [u8; 32]) -> SwitchOn {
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

impl common::index::Unread for SwitchOnError {
    fn unread(&self) -> bool {
        *self == SwitchOnError::Verb(VerbError::FleetUnread)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_vault_switched_on_for_another_device_is_taken_up_there() {
    let net = FakeNet::default();
    let p = pair(&net, tunables()).await;
    let v = vault("v");
    let doc = syncing_on_a(&p, &v).await;
    with_keyfile(&p);
    let fleet_vault = index_alone(&p, &v, doc).await;
    let (a_id, b_id) = (p.da.id().0, p.db.id().0);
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
        once_read(|| p.b.service.switched_on_keyfile(b_takes_up(&p, &v)))
            .await
            .map(|key| *key),
        Err(TakeUpRefused::NotNamed.into())
    );
    b_names(&p, &v, fleet_vault).await;
    assert_eq!(once_read(|| p.b.service.switched_on()).await, Ok(vec![]));

    // The keyfile sealed to b is the vault's; b's copy must open with it
    // before the document is joined.
    assert_eq!(
        once_read(|| p.b.service.switched_on_keyfile(b_takes_up(&p, &v)))
            .await
            .map(|key| *key),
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn switching_on_and_taking_up_are_refused_where_they_would_mislead() {
    let net = FakeNet::default();
    let p = pair(&net, tunables()).await;
    let v = vault("v");
    let doc = syncing_on_a(&p, &v).await;
    with_keyfile(&p);
    let b_id = p.db.id().0;

    // Not indexed yet: a's list names the vault by no id in the account.
    assert_eq!(
        once_read(|| p.a.service.switch_on(switch_on_for(&p, &v, b_id))).await,
        Err(SwitchRefused::NotIndexedHere.into())
    );
    let fleet_vault = index_alone(&p, &v, doc).await;
    assert_eq!(
        once_read(|| p.a.service.switch_on(switch_on_for(&p, &v, p.da.id().0))).await,
        Err(SwitchRefused::ThisDevice.into())
    );
    let stranger = p.account.device().id().0;
    assert_eq!(
        once_read(|| p.a.service.switch_on(switch_on_for(&p, &v, stranger))).await,
        Err(SwitchRefused::MemberNotCurrent.into())
    );
    // A vault a's list doesn't sync isn't a's to switch on.
    assert_eq!(
        once_read(|| p.a.service.switch_on(switch_on_for(&p, &vault("w"), b_id))).await,
        Err(VerbError::NoDoc.into())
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
        once_read(|| p.b.service.switched_on_keyfile(b_takes_up(&p, &v)))
            .await
            .map(|key| *key),
        Err(TakeUpRefused::AlreadySynced.into())
    );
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
    with_keyfile(&p);
    let fleet_vault = index_alone(&p, &v, doc).await;
    let b_id = p.db.id().0;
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
    with_keyfile(&p);
    let fleet_vault = index_alone(&p, &v, doc).await;
    let b_id = p.db.id().0;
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
    };
    let opened = once_read(|| p.b.service.rekeyed_keyfile(rekeyed()))
        .await
        .expect("opened");
    assert_eq!(*opened, NEW_KEYFILE_KEY);
    *p.b.keys.keyfile_key.lock().expect("lock") = Some(NEW_KEYFILE_KEY);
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
