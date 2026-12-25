//! The account's vault index, run by the sync service: indexing a vault
//! this device syncs ([`crate::SyncService::index_vault`]), and this device
//! taking its part in each indexed vault it holds
//! ([`crate::SyncService::take_part`]).
//!
//! **Indexing** is a user-present act on one device: the account identity
//! key signs the vault's first epoch on the document the vault already
//! syncs through, and this device seals itself the vault's secrets and says
//! it holds them ([`keys_account::fleet::plan_index`]), under the id in the
//! account the client's list names the vault by
//! ([`crate::VaultSyncWanted::fleet_vault`]). For a vault it names by none,
//! nothing is written: the id (the index's for the document, else one
//! minted here) comes back for the client to keep beside the vault and name
//! before indexing again ([`IndexOutcome::ToName`]). What the core does
//! with a vault's index entry (standing, a release, a re-key) it does only
//! for a vault the client names by that id.
//!
//! **Taking part** is every other holder's half, done once the app is
//! unlocked: each device seals itself the secrets of each indexed vault it
//! holds, so it is a member, and a removal of it re-keys the vault
//! ([`keys_account::fleet::plan_take_part`]). Only a vault the client names
//! by its id takes part (one it names by none is given its id to name
//! first), as only that one stops publishing to a document a re-key moves
//! it off. It seals to nobody else. A
//! device that syncs an indexed vault but hasn't taken part is tied to it
//! by nothing in the fleet: removing it doesn't re-key the vault.
//!
//! Both seal the key of the keyfile the vault opens with, and its master
//! password ([`keys_account::fleet::VaultPassword`]), which the core asks
//! the client's key provider for ([`crate::VaultKeyProvider`]), so what a
//! member is given is what opens the vault. A vault that opens without a
//! keyfile isn't indexed ([`VerbError::KeyfileRequired`]): the client adds
//! one first. Nor is one the user has shut, whose password the provider
//! doesn't have ([`VerbError::KeyUnavailable`]), and this device takes its
//! part in it once it is next opened.

use std::fmt;
use std::sync::Arc;

use keys_account::fleet::{IndexRefused, VaultId as FleetVaultId};
use keys_pairing::vault_seal::KEYFILE_KEY_BYTES;
use keys_pairing::{AccountKeys, DeviceVaultKey};
use zeroize::Zeroizing;

use crate::ids::VaultId;
use crate::service::VerbError;

/// What indexing a vault takes: the vault, the account's keys and this
/// device's vault key (indexing is user-present, so the app is unlocked).
pub struct IndexVault {
    pub vault: VaultId,
    pub account: Arc<AccountKeys>,
    pub vault_key: Arc<DeviceVaultKey>,
}

impl fmt::Debug for IndexVault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IndexVault")
            .field("vault", &self.vault)
            .finish_non_exhaustive()
    }
}

/// What indexing a vault did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IndexOutcome {
    /// The vault is indexed by this id, the one the list names it by.
    Indexed(FleetVaultId),
    /// The list names the vault by no id: nothing was written. Name it by
    /// this id in the list ([`crate::VaultSyncWanted::fleet_vault`]), then
    /// index it again, which writes under that id. Only a vault the list
    /// names by its id is indexed, as only that one stops publishing to a
    /// document a re-key moves it off. A new id is remembered (in the
    /// state file, for the vault on its document) as the one it may be
    /// indexed under, and until a read shows it indexed the vault
    /// publishes as it did unnamed, though it holds its edits while the
    /// account is unread or moving. The id is given before the vault's
    /// keyfile is asked for or the index planned, so the next index can
    /// still be refused ([`VerbError::KeyfileRequired`], say): keep the
    /// name and ask again once that's seen to, or drop it. Asking with no
    /// name again gives the same id. Drop it too if the vault's document
    /// changes before it is indexed (it is paired again): the id was handed
    /// out for the document before. Refused
    /// [`IndexRefused::DocIndexedAsAnother`] (another device indexed the
    /// document first), take part: it gives the index's id to name instead. A vault named by an id the account
    /// doesn't index and this device didn't hand out is a vault that left
    /// the account ([`IndexVaultError::NotHandedOut`]): its name is never
    /// dropped.
    ToName(FleetVaultId),
}

/// What taking part takes: this device's vault key (the app is
/// unlocked).
pub struct TakePart {
    pub vault_key: Arc<DeviceVaultKey>,
}

impl fmt::Debug for TakePart {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TakePart").finish_non_exhaustive()
    }
}

/// A held vault's keyfile key, as the key provider gave it.
pub(crate) type KeyfileKey = Zeroizing<[u8; KEYFILE_KEY_BYTES]>;

/// A vault of the client's that the account indexes, by its id in the
/// account: the client keeps it beside the vault and names it in its list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexedVault {
    pub vault: VaultId,
    pub fleet_vault: FleetVaultId,
}

/// What taking part did: the vaults this device took its part in, and
/// those it couldn't, by why.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TakenPart {
    /// Each vault the account indexes that this device took its part in
    /// (or had already), by its id in the account.
    pub indexed: Vec<IndexedVault>,
    /// Each vault the account indexes whose key factors or document ticket
    /// this device couldn't have (or seal) now: nothing was written for it;
    /// ask again.
    pub later: Vec<VaultId>,
    /// Each vault the account indexes whose key factors the key provider
    /// has none of or can't read ([`VerbError::KeyFactorsUnusable`]):
    /// nothing was written for it, and asking again won't help until the
    /// user sees to it.
    pub unusable: Vec<VaultId>,
    /// Each vault the account indexes whose keyfile here isn't the one
    /// sealed for it in the account: it opens without one, or a key sealed
    /// to this device there differs
    /// ([`IndexRefused::KeyfileDiffers`]). Nothing was written for it;
    /// indexing it again is refused the same way. The user's to see to.
    pub keyfile_changed: Vec<VaultId>,
    /// Each of [`Self::indexed`] whose password here isn't the account's
    /// current one. This device wrote its part but the password; indexing
    /// the vault again, or switching it on for another device, is refused.
    /// The user's to see to.
    pub password_differs: Vec<VaultId>,
    /// Each vault the account indexes and this device holds, but no member
    /// has sealed it the key the vault's password is sealed under. It wrote
    /// that it holds the vault, so removing this device re-keys it, but is no
    /// member until another device switches the vault on for it, or it
    /// re-keys the vault itself.
    pub not_switched_on: Vec<VaultId>,
    /// Each vault the account indexes on the document the list syncs it on
    /// that the list names by no id in the account, or by the id this device
    /// handed out for it ([`IndexOutcome::ToName`]) where another device
    /// indexed the document first, with the index's id. Nothing was written
    /// for it: name it by that id in the list, then take part
    /// again. Only a vault the list names by its id takes part, as only
    /// that one stops publishing to a document a re-key moves it off.
    pub to_name: Vec<IndexedVault>,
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
    /// The list names the vault by an id the account doesn't index and
    /// this device didn't hand out for it on its document
    /// ([`IndexOutcome::ToName`]): the vault left the account (a move wrote
    /// it off, or the index dropped it), or the id isn't this account's.
    /// Nothing was written, and asking again is refused the same way:
    /// indexing it there would send every device still syncing it back to
    /// publishing on a document a removed device may read. Its status is
    /// [`crate::PublishStatus::NotIndexed`]; re-add it as a new vault.
    #[error("the vault is named by an id this device didn't hand out")]
    NotHandedOut,
}
