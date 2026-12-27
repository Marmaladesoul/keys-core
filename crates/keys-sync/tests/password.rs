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
use common::{FakeNet, Pair, Peer, lock, pair, syncing, tunables, until, vault, wanted};
use keys_account::fleet::{
    IndexRefused, MemberState, SwitchIntent, SwitchRefused, VaultId as FleetVaultId,
    VaultRekeyRefused,
};
use keys_sync::{
    DocId, IndexOutcome, IndexVaultError, KeyError, RekeyRefused, RekeyVault, RekeyVaultError,
    RekeyedVaultIs, Removal, SealedFactors, SwitchOn, SwitchOnError, SwitchedOn, SwitchedOnVault,
    TakeUpRefused, TakenPart, VaultId, VaultSyncWanted, VerbError,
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
