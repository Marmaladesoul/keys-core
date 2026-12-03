//! The account's vault index over the fake network: a device indexes a
//! vault both devices sync, the other takes its part, and each is then a
//! member a removal of it re-keys the vault for.

mod common;

use common::{FakeNet, Pair, SETTLE, pair, syncing, tunables, until, vault, wanted};
use keys_account::fleet::{FleetVault, IndexRefused, MemberState, VaultId as FleetVaultId};
use keys_pairing::AccountKeys;
use keys_sync::{
    HeldKeyfile, IndexVault, IndexVaultError, IndexedVault, TakePart, VaultId, VaultSyncWanted,
    VerbError,
};
use zeroize::Zeroizing;

const KEYFILE_KEY: [u8; 32] = [0x5a; 32];

fn index_request(p: &Pair, v: &VaultId) -> IndexVault {
    IndexVault {
        vault: v.clone(),
        account: p.account.keys(),
        vault_key: p.da.vault_key(),
        keyfile_key: Zeroizing::new(KEYFILE_KEY),
    }
}

fn take_part_request(p: &Pair, v: &VaultId) -> TakePart {
    TakePart {
        vault_key: p.db.vault_key(),
        held: vec![HeldKeyfile {
            vault: v.clone(),
            keyfile_key: Zeroizing::new(KEYFILE_KEY),
        }],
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
        once_read(|| p.b.service.take_part(take_part_request(&p, &v))).await,
        Ok(vec![IndexedVault {
            vault: v.clone(),
            fleet_vault,
        }])
    );
    until("a to read b as a member", || {
        indexed(&p.a, fleet_vault).is_some_and(|vault| {
            vault.may_hold(&b_id) && vault.member_state(&b_id) == Some(MemberState::Ready)
        })
    })
    .await;
    let opened = indexed(&p.b, fleet_vault)
        .expect("indexed")
        .open_keyfile_key(
            &p.b.service
                .account_status()
                .read
                .expect("read")
                .view
                .devices,
            &b_id,
            &p.db.vault_key(),
        )
        .expect("b's keyfile key opens");
    assert_eq!(*opened, KEYFILE_KEY);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn indexing_is_refused_where_it_would_mislead() {
    let net = FakeNet::default();
    let p = pair(&net, tunables()).await;
    let v = vault("v");
    let doc = syncing(&p, &v, None).await;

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
    assert_eq!(
        once_read(|| p.b.service.take_part(take_part_request(&p, &v))).await,
        Ok(vec![])
    );
    tokio::time::sleep(SETTLE).await;
    let read = p.a.service.account_status().read.expect("read");
    assert!(read.view.vaults.is_empty());
}
