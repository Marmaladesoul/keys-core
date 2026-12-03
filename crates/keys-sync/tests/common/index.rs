//! Helpers for the account's vault index: requests, keyfile keys, and
//! asking again on an unread fleet.

use keys_account::fleet::{FleetVault, VaultId as FleetVaultId};
use keys_sync::{
    IndexVault, IndexVaultError, IndexedVault, RemoveDeviceError, TakePart, TakenPart, VaultId,
    VaultSyncWanted, VerbError,
};

use super::{Pair, Peer, SETTLE, WAIT_LIMIT, wanted};

pub const KEYFILE_KEY: [u8; 32] = [0x5a; 32];
pub fn index_request(p: &Pair, v: &VaultId) -> IndexVault {
    IndexVault {
        vault: v.clone(),
        account: p.account.keys(),
        vault_key: p.da.vault_key(),
    }
}

pub fn take_part_request(p: &Pair) -> TakePart {
    TakePart {
        vault_key: p.db.vault_key(),
    }
}

/// What taking part answers with every vault's keys to hand.
pub fn taken(indexed: Vec<IndexedVault>) -> TakenPart {
    TakenPart {
        indexed,
        ..TakenPart::default()
    }
}

/// Both devices' vaults open with the keyfile whose key is [`KEYFILE_KEY`].
pub fn with_keyfile(p: &Pair) {
    for peer in [&p.a, &p.b] {
        *peer.keys.keyfile_key.lock().expect("lock") = Some(KEYFILE_KEY);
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
