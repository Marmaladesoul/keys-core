//! Helpers for the account's vault index: requests, what vaults open with,
//! and asking again on an unread fleet.

use std::sync::{Arc, LazyLock};

use keys_account::fleet::{FleetVault, PasswordRefused, VaultId as FleetVaultId};
use keys_pairing::vault_seal::{PasswordKey, VaultFactors};
use keys_sync::{
    DocId, IndexOutcome, IndexVault, IndexVaultError, IndexedVault, PasswordError, RekeyVaultError,
    RemoveDeviceError, SwitchOn, SwitchOnError, SwitchedOn, TakePart, TakenPart, VaultId,
    VaultSyncWanted, VerbError,
};

use super::{FakeEngine, Pair, Peer, SETTLE, WAIT_LIMIT, syncing, until, wanted};

pub const KEYFILE_KEY: [u8; 32] = [0x5a; 32];

/// The vaults' master password.
pub const PASSWORD: &[u8] = b"test-only";

/// The key a vault's password is sealed under at an epoch signed by hand.
static PASSWORD_KEY: LazyLock<PasswordKey> = LazyLock::new(|| PasswordKey::mint().expect("rng"));

/// The factors of an epoch signed by hand: `keyfile_key`, beside the key
/// such an epoch's password is sealed under.
pub fn factors(keyfile_key: [u8; 32]) -> VaultFactors {
    VaultFactors {
        keyfile_key: keyfile_key.into(),
        password_key: PASSWORD_KEY.clone(),
    }
}

pub fn index_request(p: &Pair, v: &VaultId) -> IndexVault {
    IndexVault {
        vault: v.clone(),
        account: p.account.keys(),
        vault_key: p.da.vault_key(),
    }
}

/// Indexes `v` on a as a client does: the first ask writes nothing and
/// gives the id to name; a names `v` by it in `list` (its whole list, `v`'s
/// entry among it), and the second ask indexes under that same id.
pub async fn index_named(p: &Pair, v: &VaultId, list: Vec<VaultSyncWanted>) -> FleetVaultId {
    let Ok(IndexOutcome::ToName(id)) =
        once_read(|| p.a.service.index_vault(index_request(p, v))).await
    else {
        panic!("indexing a vault the list names by no id gives an id to name");
    };
    let named = list
        .into_iter()
        .map(|wanted| {
            if wanted.vault == *v {
                VaultSyncWanted {
                    fleet_vault: Some(id),
                    ..wanted
                }
            } else {
                wanted
            }
        })
        .collect();
    p.a.service.set_desired(named).await.expect("named");
    assert_eq!(
        once_read(|| p.a.service.index_vault(index_request(p, v))).await,
        Ok(IndexOutcome::Indexed(id))
    );
    id
}

/// [`index_named`] for a list syncing only `v`, on `doc`.
pub async fn index_alone(p: &Pair, v: &VaultId, doc: DocId) -> FleetVaultId {
    index_named(p, v, vec![wanted(v, Some(doc))]).await
}

/// a switches `v`, indexed as `fleet_vault`, on for b, whose read then has
/// what a sealed it. A vault both already sync takes this too: only a member
/// can give b the key its password is sealed under.
pub async fn switched_on_for_b(p: &Pair, v: &VaultId, fleet_vault: FleetVaultId) {
    let b = p.db.fleet_id();
    let request = || SwitchOn {
        vault: v.clone(),
        member: b,
        vault_key: p.da.vault_key(),
    };
    assert_eq!(
        once_read(|| p.a.service.switch_on(request())).await,
        Ok(SwitchedOn::Sealed)
    );
    until("each to read b sealed the vault", || {
        [&p.a, &p.b].iter().all(|peer| {
            indexed(peer, fleet_vault)
                .is_some_and(|vault| vault.members.iter().any(|m| m.device_id == b))
        })
    })
    .await;
}

pub fn take_part_request(p: &Pair) -> TakePart {
    TakePart {
        vault_key: p.db.vault_key(),
    }
}

/// What taking part answers with every vault's keys to hand, each switched
/// on for the device.
pub fn taken(indexed: Vec<IndexedVault>) -> TakenPart {
    TakenPart {
        indexed,
        ..TakenPart::default()
    }
}

/// `ask`'s answer once the fleet has been read since this device's latest
/// write, as a client asks again on [`VerbError::FleetUnread`].
pub async fn once_read<T, E, F>(mut ask: impl FnMut() -> F) -> Result<T, E>
where
    F: std::future::Future<Output = Result<T, E>>,
    E: Unread,
{
    let deadline = tokio::time::Instant::now() + WAIT_LIMIT;
    loop {
        match ask().await {
            Err(e) if e.unread() && tokio::time::Instant::now() < deadline => {
                tokio::time::sleep(SETTLE / 10).await;
            }
            answer => return answer,
        }
    }
}

impl Unread for RekeyVaultError {
    fn unread(&self) -> bool {
        *self == Self::Verb(VerbError::FleetUnread)
    }
}

pub trait Unread {
    fn unread(&self) -> bool;
}

impl Unread for VerbError {
    fn unread(&self) -> bool {
        *self == VerbError::FleetUnread
    }
}

impl Unread for RemoveDeviceError {
    fn unread(&self) -> bool {
        *self == RemoveDeviceError::Verb(VerbError::FleetUnread)
    }
}

impl Unread for SwitchOnError {
    fn unread(&self) -> bool {
        *self == SwitchOnError::Verb(VerbError::FleetUnread)
    }
}

impl Unread for PasswordError {
    fn unread(&self) -> bool {
        *self == PasswordError::Verb(VerbError::FleetUnread)
    }
}

impl Unread for IndexVaultError {
    fn unread(&self) -> bool {
        *self == IndexVaultError::Verb(VerbError::FleetUnread)
    }
}

/// The vault `peer`'s latest read indexes as `fleet_vault`.
pub fn indexed(peer: &Peer, fleet_vault: FleetVaultId) -> Option<FleetVault> {
    peer.service
        .account_status()
        .read?
        .view
        .vaults
        .iter()
        .find(|v| v.vault_id == fleet_vault)
        .cloned()
}

/// `peer`'s list syncs `v` on `doc`, naming it by `fleet_vault`.
pub async fn naming(peer: &Peer, v: &VaultId, doc: keys_sync::DocId, fleet_vault: FleetVaultId) {
    peer.service
        .set_desired(vec![VaultSyncWanted {
            fleet_vault: Some(fleet_vault),
            ..wanted(v, Some(doc))
        }])
        .await
        .expect("desired");
}

/// A vault both devices sync, indexed by a, named by its id in the account
/// on both, and taken part in by b.
pub async fn indexed_on_both(p: &Pair, v: &VaultId) -> (DocId, FleetVaultId) {
    let doc = syncing(p, v, None).await;
    let fleet_vault = index_alone(p, v, doc).await;
    naming(&p.b, v, doc, fleet_vault).await;
    // Each acts on its own read next, and a's may trail its own write.
    for peer in [&p.a, &p.b] {
        until("each to read the vault indexed", || {
            indexed(peer, fleet_vault).is_some()
        })
        .await;
    }
    switched_on_for_b(p, v, fleet_vault).await;
    assert_eq!(
        once_read(|| p.b.service.take_part(take_part_request(p))).await,
        Ok(taken(vec![IndexedVault {
            vault: v.clone(),
            fleet_vault,
        }]))
    );
    (doc, fleet_vault)
}

/// Has `peer` find that `v` opens there with the account's password, as a
/// client does on opening it: until then it publishes nothing new. Waits for
/// its read to index the vault. One the account has no password of, for this
/// device, has none to differ from.
pub async fn password_agrees(peer: &Peer, v: &VaultId) {
    let deadline = tokio::time::Instant::now() + WAIT_LIMIT;
    loop {
        let ask = || {
            let key = peer.device.vault_key();
            peer.service.current_password(v.clone(), key)
        };
        match once_read(ask).await {
            Ok(current) => return assert!(current.password.is_none(), "another password"),
            Err(PasswordError::Refused(
                PasswordRefused::NotSwitchedOn | PasswordRefused::PasswordUnread,
            )) => return,
            Err(PasswordError::Refused(PasswordRefused::NotIndexedHere))
                if tokio::time::Instant::now() < deadline =>
            {
                tokio::time::sleep(SETTLE / 10).await;
            }
            Err(e) => panic!("no word of the password: {e:?}"),
        }
    }
}

/// Opens `v`, which the account indexes, on `peer` as a client does: engine
/// attached, then the password asked about.
pub async fn unlock_agreeing(peer: &Peer, v: &VaultId) -> Arc<FakeEngine> {
    let engine = peer.unlock(v).await;
    password_agrees(peer, v).await;
    engine
}
