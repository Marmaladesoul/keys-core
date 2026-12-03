//! The account's vault index, run by the sync service: indexing a vault
//! this device syncs ([`crate::SyncService::index_vault`]), and this device
//! taking its part in each indexed vault it holds
//! ([`crate::SyncService::take_part`]).
//!
//! **Indexing** is a user-present act on one device: the account identity
//! key signs the vault's first epoch on the document the vault already
//! syncs through, and this device seals itself the vault's secrets and says
//! it holds them ([`keys_account::fleet::plan_index`]). The vault's id in
//! the account is minted here unless the client already names one, and the
//! client keeps it beside the vault and names it in its list
//! ([`crate::VaultSyncWanted::fleet_vault`]): what the core does with a
//! vault's index entry (standing, a release) it does only for a vault the
//! client names by that id.
//!
//! **Taking part** is every other holder's half, done once the app is
//! unlocked: each device seals itself the secrets of each indexed vault it
//! holds, so it is a member, and a removal of it re-keys the vault
//! ([`keys_account::fleet::plan_take_part`]). It seals to nobody else.

use std::fmt;
use std::sync::Arc;

use keys_account::fleet::{IndexRefused, VaultId as FleetVaultId};
use keys_pairing::vault_seal::KEYFILE_KEY_BYTES;
use keys_pairing::{AccountKeys, DeviceVaultKey};
use zeroize::Zeroizing;

use crate::ids::VaultId;
use crate::service::VerbError;

/// What indexing a vault takes: the vault, the account's keys and this
/// device's vault key (indexing is user-present, so the app is unlocked),
/// and the vault's keyfile key.
pub struct IndexVault {
    pub vault: VaultId,
    pub account: Arc<AccountKeys>,
    pub vault_key: Arc<DeviceVaultKey>,
    pub keyfile_key: Zeroizing<[u8; KEYFILE_KEY_BYTES]>,
}

impl fmt::Debug for IndexVault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IndexVault")
            .field("vault", &self.vault)
            .finish_non_exhaustive()
    }
}

/// A vault this device holds, by the client's id, with its keyfile key.
pub struct HeldKeyfile {
    pub vault: VaultId,
    pub keyfile_key: Zeroizing<[u8; KEYFILE_KEY_BYTES]>,
}

/// What taking part takes: this device's vault key (the app is unlocked)
/// and the vaults it holds.
pub struct TakePart {
    pub vault_key: Arc<DeviceVaultKey>,
    pub held: Vec<HeldKeyfile>,
}

impl fmt::Debug for TakePart {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TakePart")
            .field("held", &self.held.len())
            .finish_non_exhaustive()
    }
}

/// A vault of the client's that the account indexes, by its id in the
/// account: the client keeps it beside the vault and names it in its list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexedVault {
    pub vault: VaultId,
    pub fleet_vault: FleetVaultId,
}

/// Why indexing didn't finish.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum IndexVaultError {
    /// The vault can't be indexed as asked; nothing was written.
    #[error(transparent)]
    Refused(#[from] IndexRefused),
    /// The verb failed; ask again. Indexing again with the same vault
    /// finishes what was written.
    #[error(transparent)]
    Verb(#[from] VerbError),
}
