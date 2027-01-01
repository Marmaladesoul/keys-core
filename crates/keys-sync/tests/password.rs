//! A vault's master password travelling with it over the fake network: to a
//! device the vault is switched on for, and to one taking a re-key up; and
//! where it doesn't, because the device had the vault before, the user
//! vouched for the move, or the vault opens with another password here.

mod common;

use common::index::{
    PASSWORD, index_alone, index_request, indexed, indexed_on_both, naming, once_read,
    switched_on_for_b, take_part_request, taken,
};
use common::rekey::{
    MoveProof, NEW_KEYFILE_KEY, rekey_with_password, rekeyed, sealed_to, vouched, word_for,
};
use common::{
    FakeNet, Pair, Peer, SETTLE, config, lock, pair, syncing, tunables, until, vault, wanted,
};
use keys_account::fleet::{
    CurrentPassword, IndexRefused, MemberState, PasswordRefused, SwitchIntent, SwitchRefused,
    VaultId as FleetVaultId, VaultRekeyRefused,
};
use keys_sync::{
    AccountProblem, AuthorId, ChangePassword, DocId, IndexOutcome, IndexVaultError, IngestError,
    IngestOutcome, KeyError, PasswordError, PublishStatus, RekeyRefused, RekeyVault,
    RekeyVaultError, RekeyedVaultInput, RekeyedVaultIs, Removal, RemoveDevice, RemoveDeviceError,
    SealedFactors, SwitchOn, SwitchOnError, SwitchedOn, SwitchedOnVault, TakePart, TakeUpRefused,
    TakenPart, Tunables, VaultId, VaultSyncWanted, VerbError,
};
use zeroize::Zeroizing;

/// A password that isn't [`PASSWORD`].
const ANOTHER: &[u8] = b"another";

/// `typed`, as a client passes on what its user typed.
fn typed(password: Option<&[u8]>) -> Option<Zeroizing<Vec<u8>>> {
    password.map(|password| Zeroizing::new(password.to_vec()))
}

fn password_of(factors: Result<SealedFactors, VerbError>) -> Result<Option<Vec<u8>>, VerbError> {
    factors.map(|factors| factors.password.map(|password| password.to_vec()))
}

fn opens_with(peer: &Peer, password: &[u8]) {
    *lock(&peer.keys.password) = password.to_vec();
}

fn switched_on(p: &Pair, v: &VaultId, password: Option<&[u8]>) -> SwitchedOnVault {
    SwitchedOnVault {
        vault: v.clone(),
        vault_key: p.db.vault_key(),
        typed_password: typed(password),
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

/// A device a vault is switched on for is given its password with its
/// keyfile, without asking its user, and joins nothing until its copy opens
/// with both.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_switched_on_device_is_given_the_password() {
    let net = FakeNet::default();
    let p = pair(&net, tunables()).await;
    let v = vault("v");
    p.a.files.set(&v, b"one");
    let _engine = p.a.unlock(&v).await;
    let doc = p.a.service.create_doc(v.clone()).await.expect("create");
    let fleet_vault = index_alone(&p, &v, doc).await;
    switched_on_for_b(&p, &v, fleet_vault).await;
    b_names(&p, &v, fleet_vault).await;

    opens_with(&p.b, ANOTHER);
    assert_eq!(
        password_of(once_read(|| p.b.service.switched_on_factors(switched_on(&p, &v, None))).await),
        Ok(Some(PASSWORD.to_vec()))
    );
    assert_eq!(
        once_read(|| p.b.service.take_up_switch_on(switched_on(&p, &v, None))).await,
        Err(TakeUpRefused::PasswordNotTaken.into())
    );
    opens_with(&p.b, PASSWORD);
    assert_eq!(
        once_read(|| p.b.service.take_up_switch_on(switched_on(&p, &v, None))).await,
        Ok(doc)
    );
}

/// A device that let the vault go isn't given its password when it is
/// switched on again: its user types it. Otherwise a vault shut there would
/// open by removing it and adding it back.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_device_that_had_the_vault_before_must_be_given_its_password() {
    let net = FakeNet::default();
    let p = pair(&net, tunables()).await;
    let v = vault("v");
    let (_, fleet_vault) = indexed_on_both(&p, &v).await;
    let b = p.db.fleet_id();
    until("b to read its own part", || {
        indexed(&p.b, fleet_vault).is_some_and(|vault| vault.sealed_by_itself(&b).is_some())
    })
    .await;
    assert_eq!(
        once_read(|| p.b.service.release_and_remove(v.clone())).await,
        Ok(Removal::Done)
    );
    until("a to read b's release", || {
        indexed(&p.a, fleet_vault)
            .is_some_and(|vault| vault.member_state(&b) == Some(MemberState::Released))
    })
    .await;
    let on = || SwitchOn {
        vault: v.clone(),
        member: b,
        vault_key: p.da.vault_key(),
    };
    assert_eq!(
        once_read(|| p.a.service.switch_on(on())).await,
        Ok(SwitchedOn::AlreadySealed)
    );
    until("b to read it switched on again", || {
        indexed(&p.b, fleet_vault)
            .is_some_and(|vault| vault.switch_of(&b).is_some_and(|switch| switch.on))
    })
    .await;
    b_names(&p, &v, fleet_vault).await;

    let asked = async |given: Option<&[u8]>| {
        password_of(once_read(|| p.b.service.switched_on_factors(switched_on(&p, &v, given))).await)
    };
    let needed = Err(TakeUpRefused::PasswordNeeded.into());
    assert_eq!(asked(None).await, needed);
    let wrong = Err(TakeUpRefused::PasswordWrong.into());
    assert_eq!(asked(Some(ANOTHER)).await, wrong);
    assert_eq!(asked(Some(PASSWORD)).await, Ok(Some(PASSWORD.to_vec())));
}

/// Letting the vault go counts whatever happened to it since: re-keyed
/// for this device in between, before it let the vault go or after, it still
/// isn't given the password unasked.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_rekey_in_between_does_not_hand_over_the_password() {
    for released_first in [true, false] {
        let net = FakeNet::default();
        let p = pair(&net, tunables()).await;
        let v = vault("v");
        let (_, fleet_vault) = indexed_on_both(&p, &v).await;
        let b = p.db.fleet_id();
        until("both to read b's holding", || {
            [&p.a, &p.b]
                .iter()
                .all(|peer| indexed(peer, fleet_vault).is_some_and(|vault| vault.syncs(&b)))
        })
        .await;
        if released_first {
            assert_eq!(
                once_read(|| p.b.service.release_and_remove(v.clone())).await,
                Ok(Removal::Done)
            );
            until("both to read b's release", || {
                [&p.a, &p.b]
                    .iter()
                    .all(|peer| indexed(peer, fleet_vault).is_some_and(|vault| !vault.syncs(&b)))
            })
            .await;
        }
        rekeyed_for_b(&p, fleet_vault, MoveProof::FromIndexed, Some(PASSWORD)).await;
        if released_first {
            // As a re-key does for each member it seals to.
            let on = SwitchIntent {
                vault_id: fleet_vault,
                device_id: b,
                on: true,
            };
            assert_eq!(once_read(|| p.a.service.write_switch(on)).await, Ok(()));
            until("b to read it switched on again", || {
                indexed(&p.b, fleet_vault)
                    .is_some_and(|vault| vault.switch_of(&b).is_some_and(|switch| switch.on))
            })
            .await;
        } else {
            assert_eq!(p.b.service.remove(v.clone()).await, Ok(Removal::Done));
        }
        b_names(&p, &v, fleet_vault).await;

        let asked = async |given: Option<&[u8]>| {
            let request = || switched_on(&p, &v, given);
            password_of(once_read(|| p.b.service.switched_on_factors(request())).await)
        };
        let needed = Err(TakeUpRefused::PasswordNeeded.into());
        assert_eq!(asked(None).await, needed, "{released_first}");
        assert_eq!(asked(Some(PASSWORD)).await, Ok(Some(PASSWORD.to_vec())));
    }
}

/// The vault `p.a` re-keyed by hand for b, `password` the vault's there, once
/// b reads its seal.
async fn rekeyed_for_b(
    p: &Pair,
    fleet_vault: FleetVaultId,
    proof: MoveProof,
    password: Option<&[u8]>,
) -> DocId {
    let doc = rekey_with_password(p, fleet_vault, &[&p.a, &p.b], proof, password).await;
    until("b to read its seal", || {
        sealed_to(&p.b, fleet_vault, 1)
            && password.is_none_or(|_| {
                indexed(&p.b, fleet_vault).is_some_and(|vault| !vault.passwords.is_empty())
            })
    })
    .await;
    doc
}

/// A proven re-key brings the vault's password with its keyfile, whatever
/// password the copy opens with now, and its document is joined only once the
/// copy opens with both.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_proven_rekey_brings_the_password() {
    let net = FakeNet::default();
    let p = pair(&net, tunables()).await;
    let v = vault("v");
    let (_, fleet_vault) = indexed_on_both(&p, &v).await;
    let moved = rekeyed_for_b(&p, fleet_vault, MoveProof::FromIndexed, Some(ANOTHER)).await;
    assert_eq!(
        password_of(once_read(|| p.b.service.rekeyed_factors(rekeyed(&p.b, &v))).await),
        Ok(Some(ANOTHER.to_vec()))
    );
    p.b.keys.change_copy(NEW_KEYFILE_KEY);
    assert_eq!(
        once_read(|| p.b.service.take_up_rekey(rekeyed(&p.b, &v))).await,
        Err(RekeyRefused::PasswordNotRekeyed.into())
    );
    opens_with(&p.b, ANOTHER);
    assert_eq!(
        once_read(|| p.b.service.take_up_rekey(rekeyed(&p.b, &v))).await,
        Ok(moved)
    );
}

/// A re-key whose password hasn't reached this device gives the keyfile
/// alone: the copy keeps its password.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_rekey_with_no_password_to_read_gives_the_keyfile_alone() {
    let net = FakeNet::default();
    let p = pair(&net, tunables()).await;
    let v = vault("v");
    let (_, fleet_vault) = indexed_on_both(&p, &v).await;
    let moved = rekeyed_for_b(&p, fleet_vault, MoveProof::FromIndexed, None).await;
    let factors = once_read(|| p.b.service.rekeyed_factors(rekeyed(&p.b, &v)))
        .await
        .expect("opened");
    assert_eq!(*factors.keyfile_key, NEW_KEYFILE_KEY);
    assert!(factors.password.is_none());
    p.b.keys.change_copy(NEW_KEYFILE_KEY);
    assert_eq!(
        once_read(|| p.b.service.take_up_rekey(rekeyed(&p.b, &v))).await,
        Ok(moved)
    );
}

/// On the user's word alone, a move that brings another password than the
/// copy opens with gives nothing until they type it; one that brings the same
/// password doesn't ask.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_vouched_move_to_another_password_must_be_given_it() {
    for (password, asks) in [(ANOTHER, true), (PASSWORD, false)] {
        let net = FakeNet::default();
        let p = pair(&net, tunables()).await;
        let v = vault("v");
        let (_, fleet_vault) = indexed_on_both(&p, &v).await;
        rekeyed_for_b(&p, fleet_vault, MoveProof::Unproven, Some(password)).await;
        let word = word_for(&p.b, &v, &p.da).await;
        let asked = async |given: Option<&[u8]>| {
            password_of(
                once_read(|| {
                    p.b.service.rekeyed_factors(keys_sync::RekeyedVault {
                        typed_password: typed(given),
                        ..vouched(&p.b, &v, word)
                    })
                })
                .await,
            )
        };
        if asks {
            assert_eq!(asked(None).await, Err(RekeyRefused::PasswordNeeded.into()));
            let wrong = Err(RekeyRefused::PasswordWrong.into());
            assert_eq!(asked(Some(PASSWORD)).await, wrong);
            assert_eq!(asked(Some(ANOTHER)).await, Ok(Some(ANOTHER.to_vec())));
        } else {
            assert_eq!(asked(None).await, Ok(Some(PASSWORD.to_vec())));
        }
    }
}

/// A vault that opens with another password here than the account's says so
/// when the device takes its part, and nothing is done with it from here:
/// it isn't indexed again, switched on or re-keyed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_vault_with_another_password_here_is_left_alone() {
    let net = FakeNet::default();
    let p = pair(&net, tunables()).await;
    let v = vault("v");
    let (doc, fleet_vault) = indexed_on_both(&p, &v).await;
    let written = net.docs_made();

    opens_with(&p.b, ANOTHER);
    let part = taken(vec![keys_sync::IndexedVault {
        vault: v.clone(),
        fleet_vault,
    }]);
    assert_eq!(
        once_read(|| p.b.service.take_part(take_part_request(&p))).await,
        Ok(TakenPart {
            password_differs: vec![v.clone()],
            ..part.clone()
        })
    );
    opens_with(&p.a, ANOTHER);
    assert_eq!(
        once_read(|| p.a.service.index_vault(index_request(&p, &v))).await,
        Err(IndexVaultError::Refused(IndexRefused::PasswordDiffers))
    );
    assert_eq!(
        once_read(|| p.a.service.switch_on(SwitchOn {
            vault: v.clone(),
            member: p.db.fleet_id(),
            vault_key: p.da.vault_key(),
        }))
        .await,
        Err(SwitchOnError::Refused(SwitchRefused::PasswordDiffers))
    );
    assert_eq!(
        rekey_for_a(&p, &v).await,
        Err(VaultRekeyRefused::PasswordDiffers.into())
    );
    assert_eq!(indexed(&p.a, fleet_vault).expect("indexed").doc_id, doc.0);
    // The document made for the re-key is gone again.
    assert_eq!(net.docs_made(), written + 1);
    opens_with(&p.b, PASSWORD);
    assert_eq!(
        once_read(|| p.b.service.take_part(take_part_request(&p))).await,
        Ok(part)
    );
}

async fn rekey_for_a(p: &Pair, v: &VaultId) -> Result<(), RekeyVaultError> {
    once_read(|| {
        p.a.service.rekey_vault(RekeyVault {
            vault: v.clone(),
            account: p.account.keys(),
            vault_key: p.da.vault_key(),
            members: vec![p.da.fleet_id()],
            new_password: None,
            vault_is: RekeyedVaultIs::Indexed,
        })
    })
    .await
}

/// A vault the user has shut, whose password the key provider doesn't have,
/// waits: it isn't indexed, switched on or re-keyed, and the device takes its
/// part once it is opened.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_shut_vault_waits_until_it_is_opened() {
    let net = FakeNet::default();
    let p = pair(&net, tunables()).await;
    let v = vault("v");
    let doc = syncing(&p, &v, None).await;
    let shut = |refused| *lock(&p.a.keys.vault_key_refused) = refused;
    let index = || once_read(|| p.a.service.index_vault(index_request(&p, &v)));
    let Ok(IndexOutcome::ToName(fleet_vault)) = index().await else {
        panic!("an id to name");
    };
    naming(&p.a, &v, doc, fleet_vault).await;
    shut(Some(KeyError::NotFound));
    assert_eq!(index().await, Err(VerbError::KeyFactorsUnusable.into()));
    shut(None);
    assert_eq!(index().await, Ok(IndexOutcome::Indexed(fleet_vault)));
    naming(&p.b, &v, doc, fleet_vault).await;

    shut(Some(KeyError::Locked));
    assert_eq!(
        once_read(|| p.a.service.switch_on(SwitchOn {
            vault: v.clone(),
            member: p.db.fleet_id(),
            vault_key: p.da.vault_key(),
        }))
        .await,
        Err(VerbError::KeyUnavailable.into())
    );
    assert_eq!(
        rekey_for_a(&p, &v).await,
        Err(VerbError::KeyUnavailable.into())
    );
    shut(None);
    switched_on_for_b(&p, &v, fleet_vault).await;

    *lock(&p.b.keys.vault_key_refused) = Some(KeyError::Locked);
    assert_eq!(
        once_read(|| p.b.service.take_part(take_part_request(&p))).await,
        Ok(TakenPart {
            later: vec![v.clone()],
            ..TakenPart::default()
        })
    );
    *lock(&p.b.keys.vault_key_refused) = None;
    assert_eq!(
        once_read(|| p.b.service.take_part(take_part_request(&p))).await,
        Ok(taken(vec![keys_sync::IndexedVault {
            vault: v.clone(),
            fleet_vault,
        }]))
    );
}

async fn change(peer: &Peer, v: &VaultId, new: &[u8]) -> Result<(), PasswordError> {
    once_read(|| {
        peer.service.change_password(ChangePassword {
            vault: v.clone(),
            vault_key: peer.device.vault_key(),
            new_password: Zeroizing::new(new.to_vec()),
        })
    })
    .await
}

async fn current(peer: &Peer, v: &VaultId) -> Result<CurrentPassword, PasswordError> {
    once_read(|| {
        peer.service
            .current_password(v.clone(), peer.device.vault_key())
    })
    .await
}

/// Whether `peer` finds `v`'s password isn't the account's, as it takes its
/// part.
async fn differs(peer: &Peer, v: &VaultId) -> bool {
    let part = once_read(|| {
        peer.service.take_part(TakePart {
            vault_key: peer.device.vault_key(),
        })
    });
    part.await.expect("takes part").password_differs.contains(v)
}

/// A device that changed the password publishes nothing more until its own
/// copy has changed, and one following it nothing until its has; the copies
/// that wouldn't open meanwhile are then merged.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_changed_password_reaches_the_other_device() {
    let net = FakeNet::default();
    // b can find its password agrees before it hears of the change, and then
    // tries a's copy once more than it otherwise would.
    let p = pair(
        &net,
        Tunables {
            derive_burst: 10,
            ..tunables()
        },
    )
    .await;
    let v = vault("v");
    let (doc, _) = indexed_on_both(&p, &v).await;
    let (on_a, on_b) = (p.a.unlock(&v).await, p.b.unlock(&v).await);
    let holds_back = |peer: &Peer| peer.status(&v).publish == PublishStatus::PasswordDiffers;

    assert_eq!(change(&p.a, &v, ANOTHER).await, Ok(()));
    on_a.save(b"under the old password");
    until("a to hold its copy back", || holds_back(&p.a)).await;
    // Asked again, its answer lost, and what a stop before its copy changed
    // leaves it to ask.
    assert_eq!(change(&p.a, &v, ANOTHER).await, Ok(()));
    let own = current(&p.a, &v).await.expect("reads it");
    assert_eq!(own.password.as_deref().map(Vec::as_slice), Some(ANOTHER));
    assert_eq!(own.had_by, [p.da.fleet_id()]);
    assert!(!net.offers(doc, p.da.author, b"under the old password"));

    let b_opens = std::sync::Arc::clone(&p.b.keys);
    on_b.script(move |copy| {
        if copy == b"under the new password" && *lock(&b_opens.password) != ANOTHER {
            return Err(IngestError::VaultKeyRefused);
        }
        Ok(IngestOutcome::Merged)
    });
    // As a client does: its copy changes, and then it asks.
    opens_with(&p.a, ANOTHER);
    on_a.save(b"under the new password");
    assert!(!differs(&p.a, &v).await);
    p.a.offers(doc, b"under the new password").await;

    let mut found = None;
    for _ in 0..100 {
        found = current(&p.b, &v).await.expect("reads it").password;
        if found.is_some() {
            break;
        }
        tokio::time::sleep(SETTLE / 10).await;
    }
    let found = found.expect("b never read the change");
    on_b.save(b"b's under the old password");
    until("b to hold its copy back", || holds_back(&p.b)).await;
    // Asking wrote nothing, so a stop there leaves it as it was.
    let again = current(&p.b, &v).await.expect("reads it");
    assert_eq!(again.had_by, [p.da.fleet_id()]);
    assert_eq!(change(&p.b, &v, &found).await, Ok(()));
    let followed = current(&p.b, &v).await.expect("reads it");
    assert_eq!(
        followed.password.as_deref().map(Vec::as_slice),
        Some(ANOTHER)
    );
    assert!(followed.had_by.contains(&p.db.fleet_id()));
    let merged = on_b.ingest_count();
    opens_with(&p.b, ANOTHER);
    on_b.save(b"b's under the new password");
    assert!(!differs(&p.b, &v).await);
    until("b to try a's copy again and publish", || {
        on_b.ingest_count() > merged && !holds_back(&p.b)
    })
    .await;
    assert!(!net.offers(doc, p.da.author, b"under the old password"));
    assert!(!net.offers(doc, p.db.author, b"b's under the old password"));
}

/// Until a run has found that the vault opens with the account's password,
/// it publishes no new file.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nothing_new_is_published_before_the_password_is_known_to_agree() {
    let net = FakeNet::default();
    let p = pair(&net, tunables()).await;
    let v = vault("v");
    let (doc, fleet_vault) = indexed_on_both(&p, &v).await;
    p.a.service.shutdown().await;
    let a = p.a.relaunch();
    a.service
        .set_account(Some(config(&p.account, &p.key, p.fleet)))
        .await
        .expect("account");
    naming(&a, &v, doc, fleet_vault).await;
    opens_with(&a, ANOTHER);
    a.unlock(&v).await.save(b"under another password");
    let publish = |status| {
        let (a, v) = (&a, &v);
        until("a to hold its copy back", move || {
            a.status(v).publish == status
        })
    };
    publish(PublishStatus::WaitingForUnlock).await;
    assert!(differs(&a, &v).await);
    publish(PublishStatus::PasswordDiffers).await;
    assert!(!net.offers(doc, p.da.author, b"under another password"));
}

/// What was found of the password holds for one opening of the vault: one
/// changed by something else while it was shut isn't published, nor spread by
/// a removal, though the two agreed before in the same run. What was owed
/// when it was shut still goes out.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_password_changed_while_the_vault_was_shut_stays_on_the_device() {
    let net = FakeNet::default();
    let p = pair(&net, tunables()).await;
    let v = vault("v");
    let (doc, fleet_vault) = indexed_on_both(&p, &v).await;
    let engine = p.a.unlock(&v).await;
    assert!(!differs(&p.a, &v).await);
    engine.save(b"saved, then shut");
    p.a.service.detach_engine(v.clone());
    p.a.offers(doc, b"saved, then shut").await;

    // Asked while it is shut with the password it had, as after an unlock
    // that failed.
    let asked = current(&p.a, &v).await.expect("reads it");
    assert!(asked.password.is_none());
    opens_with(&p.a, ANOTHER);
    let removed = || async {
        once_read(|| p.a.service.remove_device(removing_b(&p, fleet_vault, None)))
            .await
            .map(drop)
    };
    let refused = Err(RemoveDeviceError::PasswordDiffers(fleet_vault));
    assert_eq!(removed().await, refused);
    p.a.unlock(&v).await.save(b"under another password");
    until("a to wait for its part", || {
        p.a.status(&v).publish == PublishStatus::WaitingForUnlock
    })
    .await;
    assert_eq!(removed().await, refused);
    assert!(differs(&p.a, &v).await);
    assert!(!net.offers(doc, p.da.author, b"under another password"));
}

/// Neither following a change nor making one waits for a device that is
/// away, whose entry nobody can serve.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_password_changes_while_the_account_is_read_in_part() {
    const UNSERVED: AuthorId = AuthorId([0x5a; 32]);
    let net = FakeNet::default();
    let p = pair(&net, tunables()).await;
    let v = vault("v");
    indexed_on_both(&p, &v).await;
    let hash = net.write(p.fleet, UNSERVED, b"unserved", b"unserved".repeat(4));
    net.hang_fetch(hash);
    for peer in [&p.a, &p.b] {
        until("each read to miss entries", || {
            let problems = peer.service.account_status().problems;
            problems.contains(&AccountProblem::Incomplete)
        })
        .await;
    }
    assert_eq!(change(&p.a, &v, ANOTHER).await, Ok(()));
    let mut given = None;
    for _ in 0..100 {
        given = current(&p.b, &v).await.expect("reads it").password;
        if given.is_some() {
            break;
        }
        tokio::time::sleep(SETTLE / 10).await;
    }
    assert_eq!(given.as_deref().map(Vec::as_slice), Some(ANOTHER));
    assert_eq!(change(&p.b, &v, ANOTHER).await, Ok(()));
    opens_with(&p.b, ANOTHER);
    assert!(
        current(&p.b, &v)
            .await
            .expect("reads it")
            .password
            .is_none()
    );
}

/// a removing b, re-keying `fleet_vault` for itself alone.
fn removing_b(p: &Pair, fleet_vault: FleetVaultId, new: Option<&[u8]>) -> RemoveDevice {
    RemoveDevice {
        removed: p.db.fleet_id(),
        account: p.account.keys(),
        rekeyed: vec![RekeyedVaultInput {
            vault_id: fleet_vault,
            keyfile_key: Zeroizing::new(NEW_KEYFILE_KEY),
            members: vec![p.da.fleet_id()],
            new_password: typed(new),
        }],
        written_off: Vec::new(),
    }
}

/// A removal doesn't re-key a vault with a password that isn't the account's,
/// unless the user gives it a new one; and one cut short finishes with the
/// password it was first asked with.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_removal_never_spreads_a_password_changed_elsewhere() {
    let net = FakeNet::default();
    let p = pair(&net, tunables()).await;
    let v = vault("v");
    let (_, fleet_vault) = indexed_on_both(&p, &v).await;
    opens_with(&p.a, ANOTHER);
    assert!(differs(&p.a, &v).await);
    let remove = |new| {
        let p = &p;
        once_read(move || p.a.service.remove_device(removing_b(p, fleet_vault, new)))
    };
    assert_eq!(
        remove(None).await.map(drop),
        Err(RemoveDeviceError::PasswordDiffers(fleet_vault))
    );
    // Nothing lands on the old document.
    *lock(&p.a.faults().fail_set_entry_in_after) = Some((p.fleet, 0));
    let cut_short = remove(Some(b"a third")).await;
    assert!(
        matches!(
            cut_short,
            Err(RemoveDeviceError::Verb(VerbError::Transport(_)))
        ),
        "{cut_short:?}"
    );
    *lock(&p.a.faults().fail_set_entry_in_after) = None;
    let made = net.docs_made();
    let moved = remove(Some(b"a fourth")).await.expect("finished");
    assert_eq!(net.docs_made(), made, "the removal was planned again");
    let named = config(&p.account, &moved.fleet_key, moved.doc);
    (p.a.service.set_account(Some(named)).await).expect("named");
    let brought = once_read(|| p.a.service.rekeyed_factors(rekeyed(&p.a, &v)))
        .await
        .expect("a's own re-key");
    assert_eq!(
        brought.password.as_deref().map(Vec::as_slice),
        Some(&b"a third"[..])
    );
}

/// Neither call does anything for a vault that is shut, nor changes the
/// password from one that isn't the account's, but it passes on the one the
/// vault opens with.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_password_changed_elsewhere_can_only_be_passed_on() {
    let net = FakeNet::default();
    let p = pair(&net, tunables()).await;
    let v = vault("v");
    indexed_on_both(&p, &v).await;
    *lock(&p.a.keys.vault_key_refused) = Some(KeyError::Locked);
    let shut = Err(VerbError::KeyUnavailable.into());
    assert_eq!(change(&p.a, &v, ANOTHER).await, shut);
    assert_eq!(current(&p.a, &v).await.map(|_| ()), shut);
    *lock(&p.a.keys.vault_key_refused) = None;

    opens_with(&p.a, ANOTHER);
    assert_eq!(
        change(&p.a, &v, b"a third").await,
        Err(PasswordRefused::PasswordDiffers.into())
    );
    assert!(differs(&p.a, &v).await);
    let kept = current(&p.a, &v).await.expect("reads it");
    assert_eq!(kept.password.as_deref().map(Vec::as_slice), Some(PASSWORD));
    assert!(kept.had_by.contains(&p.da.fleet_id()));
    assert_eq!(change(&p.a, &v, ANOTHER).await, Ok(()));
    let passed_on = current(&p.a, &v).await.expect("reads it");
    assert!(passed_on.password.is_none());
    assert!(!differs(&p.a, &v).await);
}

/// A re-key can change the password on the way.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_rekey_can_bring_a_new_password() {
    let net = FakeNet::default();
    let p = pair(&net, tunables()).await;
    let v = vault("v");
    indexed_on_both(&p, &v).await;
    let rekeyed_to = once_read(|| {
        p.a.service.rekey_vault(RekeyVault {
            vault: v.clone(),
            account: p.account.keys(),
            vault_key: p.da.vault_key(),
            members: vec![p.da.fleet_id(), p.db.fleet_id()],
            new_password: typed(Some(ANOTHER)),
            vault_is: RekeyedVaultIs::Indexed,
        })
    });
    assert_eq!(rekeyed_to.await, Ok(()));
    for peer in [&p.a, &p.b] {
        until("each to read the vault moved", || {
            peer.status(&v).publish == PublishStatus::MovedOn
        })
        .await;
        assert_eq!(
            password_of(once_read(|| peer.service.rekeyed_factors(rekeyed(peer, &v))).await),
            Ok(Some(ANOTHER.to_vec()))
        );
    }
}
