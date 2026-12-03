//! The account's vault index across the FFI ([`keys_sync::index`]).
//!
//! **Indexing** ([`SyncService::index_vault`]) is a user-present act on one
//! device, for a vault this device syncs: the account signs the vault's
//! first epoch on its document, and this device seals itself the vault's
//! secrets and says what it holds. It returns the vault's id in the
//! account: keep it beside the vault (it is the same on every device), then
//! name it in the list ([`crate::SyncVaultWanted::fleet_vault_id`]). From
//! then on the vault is the account's: removing this device re-keys it, and
//! a device letting it go says so ([`SyncService::release_and_remove`]).
//!
//! **Taking part** ([`SyncService::take_part`]) is every holder's half,
//! once the app is unlocked (at each unlock, and after naming a move): for
//! each vault it syncs that the account indexes, this device seals itself
//! its secrets there and says what it holds, so a removal of it re-keys the
//! vault. It returns each such vault's id in the account, to keep and name
//! as above. It seals to no other device.
//!
//! **A removal re-keys a vault only for a device that has taken part.** A
//! device that syncs an indexed vault but hasn't been unlocked since it was
//! indexed (or runs a client that doesn't take part) is tied to it by
//! nothing in the fleet, so removing it neither re-keys the vault nor
//! refuses for it, though it still holds the document's ticket and the
//! keyfile. Before a removal, a client offers to re-key every indexed vault
//! this device holds that the removed device may have synced, not only
//! those `vaults_to_rekey` names. If `take_part` leaves out a vault the
//! client keeps an id for, the index lost it (a move carried over a read
//! from before it was indexed): index it again.
//!
//! A vault is indexed only with a keyfile: its secrets carry the keyfile's
//! key, which is what a device the vault is switched on for opens it with.
//! Both verbs take the keyfile from [`crate::SyncVaultKeys`], the factors
//! the vault opens with, so what is sealed is what opens it; a vault that
//! opens without a keyfile is refused [`SyncVerbError::KeyfileRequired`]
//! by indexing and left out by taking part. The core never makes a
//! keyfile: adding one to a vault is the client's, a user-present re-key.

// uniffi exports take owned arguments.
#![allow(clippy::needless_pass_by_value)]

use std::sync::Arc;

use keys_account::fleet::IndexRefused;
use keys_sync as ks;

use crate::account::DeviceVaultKey;
use crate::pairing::PairingAccountKeys;
use crate::sync_service::{SyncService, SyncVerbError, vault_id};

/// Why a vault can't be indexed as asked; nothing was written.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum SyncIndexRefused {
    /// The account keys given aren't the ones that enrolled this device.
    NotTheAccount,
    /// This device isn't a current device of the account.
    NotCurrent,
    /// The vault document's ticket isn't its write ticket.
    TicketNotForDocument,
    /// The account indexes the vault's document as another vault: name the
    /// vault by that id, or by none.
    DocIndexedAsAnother { fleet_vault_id: Vec<u8> },
    /// The account indexes the vault on another document: a re-key moved it
    /// on, or the id named is another vault's.
    IndexedElsewhere,
    /// This device sealed itself another key for the vault's keyfile: the
    /// vault's keyfile changed without a re-key.
    KeyfileDiffers,
}

impl From<IndexRefused> for SyncVerbError {
    fn from(refused: IndexRefused) -> Self {
        use SyncIndexRefused as R;
        let reason = match refused {
            IndexRefused::NotTheAccount => R::NotTheAccount,
            IndexRefused::NotCurrent => R::NotCurrent,
            IndexRefused::TicketNotForDocument => R::TicketNotForDocument,
            IndexRefused::DocIndexedAsAnother(id) => R::DocIndexedAsAnother {
                fleet_vault_id: id.to_vec(),
            },
            IndexRefused::IndexedElsewhere => R::IndexedElsewhere,
            IndexRefused::KeyfileDiffers => R::KeyfileDiffers,
            // Sealing failed: no record was made.
            IndexRefused::Seal(_) => return Self::Unsealable,
        };
        Self::IndexRefused { reason }
    }
}

impl From<ks::IndexVaultError> for SyncVerbError {
    fn from(error: ks::IndexVaultError) -> Self {
        match error {
            ks::IndexVaultError::Refused(refused) => refused.into(),
            ks::IndexVaultError::Verb(verb) => verb.into(),
        }
    }
}

/// A vault the account indexes, by the client's id and its id in the
/// account.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct SyncIndexedVault {
    pub vault_id: String,
    pub fleet_vault_id: Vec<u8>,
}

#[uniffi::export(async_runtime = "tokio")]
impl SyncService {
    /// Puts the vault `vault_id`, which the list syncs on a document, into
    /// the account's vault index, with the key of the keyfile it opens with
    /// sealed to this device. A user-present act: `account`
    /// and `my_key` are the account's keys and this device's vault key.
    /// Returns the vault's id in the account: the one the list names, else
    /// the index's for the vault's document, else a new one. Keep it beside
    /// the vault, then name it in the list.
    ///
    /// On an error, ask again: indexing again finishes what was written.
    ///
    /// # Errors
    /// [`SyncVerbError::IndexRefused`] with the reason (nothing written);
    /// [`SyncVerbError::KeyfileRequired`] for a vault that opens without a
    /// keyfile; [`SyncVerbError::KeyUnavailable`] if the key store can't
    /// give its keyfile now (ask again); [`SyncVerbError::NoDoc`]
    /// unless the list syncs the vault on a document the core holds it on;
    /// [`SyncVerbError::FleetUnread`] before a complete read holding this
    /// device's latest fleet write (ask again);
    /// [`SyncVerbError::MoveInFlight`], [`SyncVerbError::NoAccount`],
    /// [`SyncVerbError::NotEnrolled`], [`SyncVerbError::Superseded`] (the
    /// vault moved meanwhile), [`SyncVerbError::NodeUnavailable`],
    /// [`SyncVerbError::Unsealable`], or a write's.
    pub async fn index_vault(
        &self,
        vault_id: String,
        account: Arc<PairingAccountKeys>,
        my_key: Arc<DeviceVaultKey>,
    ) -> Result<Vec<u8>, SyncVerbError> {
        let request = ks::IndexVault {
            vault: self::vault_id(vault_id)?,
            account: Arc::clone(&account.inner),
            vault_key: my_key.shared(),
        };
        Ok(self.inner.index_vault(request).await?.to_vec())
    }

    /// This device takes its part in each vault the list syncs that the
    /// account indexes on the document the list syncs it on: it seals
    /// itself the vault's secrets there (with the key of the keyfile the
    /// vault opens with), unless it already has, and writes its holding,
    /// unless it says the same already. Call it once the app is unlocked:
    /// at each unlock, and after naming a move. Returns each such vault
    /// with its id in the account, to keep and name in the list. Left out:
    /// a vault the account doesn't index there (or not by the id the list
    /// names), one that opens without a keyfile, one whose keyfile changed
    /// without a re-key ([`SyncIndexRefused::KeyfileDiffers`] from
    /// `index_vault`), one this device is letting go, and one that moved
    /// meanwhile.
    ///
    /// # Errors
    /// [`SyncVerbError::KeyUnavailable`] if the key store can't give a
    /// vault's keyfile now (ask again); [`SyncVerbError::FleetUnread`]
    /// (ask again); [`SyncVerbError::MoveInFlight`],
    /// [`SyncVerbError::NoAccount`], [`SyncVerbError::NotEnrolled`] (also
    /// if this device isn't a current device),
    /// [`SyncVerbError::NodeUnavailable`], [`SyncVerbError::Unsealable`],
    /// or a write's.
    pub async fn take_part(
        &self,
        my_key: Arc<DeviceVaultKey>,
    ) -> Result<Vec<SyncIndexedVault>, SyncVerbError> {
        let indexed = self
            .inner
            .take_part(ks::TakePart {
                vault_key: my_key.shared(),
            })
            .await?;
        Ok(indexed
            .into_iter()
            .map(|vault| SyncIndexedVault {
                vault_id: vault.vault.as_str().to_owned(),
                fleet_vault_id: vault.fleet_vault.to_vec(),
            })
            .collect())
    }
}
