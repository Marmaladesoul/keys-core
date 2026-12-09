//! Taking up a re-key across the FFI ([`keys_sync::rekey`]).
//!
//! When the account moves a vault this device syncs to a new document under
//! a new keyfile (a removal that re-keys it, to leave the removed device
//! out), the vault's status says [`crate::SyncPublishStatus::MovedOn`]:
//! nothing more is published to the old document. (Until the account is
//! first read at each launch, and while it moves to a new fleet document,
//! a vault the list names an id for says
//! [`crate::SyncPublishStatus::AwaitingFleetRead`] and publishes nothing.)
//! Each member, the device that re-keyed included, then takes it up:
//!
//! 1. [`SyncService::rekeyed_keyfile`] gives the new keyfile (a `KeePass`
//!    `.keyx`), from its key sealed to this device. Store it beside the old
//!    one first, then change this device's copy of the vault to it, keeping
//!    the password, and only then make it the vault's keyfile, so
//!    [`crate::SyncVaultKeys`] gives it, and let the old one go. A crash
//!    part-way leaves a vault that opens with one of the two kept; if
//!    neither opens it, ask [`SyncService::rekeyed_keyfile`] again while
//!    the status still says moved on: it gives the same keyfile back.
//! 2. [`SyncService::take_up_rekey`] joins the new document (the ticket
//!    never leaves the core) once the key store gives that keyfile, and
//!    switches the vault to it. Record the document it returns in the list,
//!    as for [`SyncService::join`].
//! 3. [`SyncService::take_part`] says this device holds the vault at the new
//!    epoch.
//!
//! A device nothing is sealed to at the new epoch is refused
//! [`SyncRekeyRefused::NotSealedHere`], and its vault stays moved on,
//! publishing nothing: ask again once the account changes (a later fleet
//! document may not have the seal carried into it yet), and if the re-key
//! left this device out, the user stops syncing the vault there.

// uniffi exports take owned arguments.
#![allow(clippy::needless_pass_by_value)]

use std::sync::Arc;

use keys_sync as ks;
use zeroize::Zeroizing;

use crate::account::DeviceVaultKey;
use crate::sync_service::{SyncService, SyncVerbError, vault_id};

/// Why a re-key can't be taken up.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum SyncRekeyRefused {
    /// The account doesn't index the vault, by the id the list names it by,
    /// on a document other than the one the list syncs it on: there's no
    /// re-key to take up (or it has been taken up).
    NotMovedOn,
    /// Nothing sealed to this device at the vault's new epoch opens here:
    /// the re-key left it out, or the account has moved to a later fleet
    /// document its sealer hasn't carried the seal into yet (ask again once
    /// the account has changed).
    NotSealedHere,
    /// The account's move of the vault isn't proven from the document this
    /// device syncs it on, under the keyfile key the vault opens with here,
    /// as the device that re-keys always proves it: the re-key isn't taken, and the vault stays moved on. A device
    /// that skipped an earlier re-key of the vault is refused this way too;
    /// the user pairs the vault there again.
    MoveUnproven,
    /// The key store doesn't give the new keyfile for the vault yet: change
    /// the vault to the keyfile [`SyncService::rekeyed_keyfile`] gives, and
    /// store it, first.
    KeyfileNotRekeyed,
}

impl From<ks::RekeyRefused> for SyncVerbError {
    fn from(refused: ks::RekeyRefused) -> Self {
        use SyncRekeyRefused as R;
        let reason = match refused {
            ks::RekeyRefused::NotMovedOn => R::NotMovedOn,
            ks::RekeyRefused::NotSealedHere => R::NotSealedHere,
            ks::RekeyRefused::MoveUnproven => R::MoveUnproven,
            ks::RekeyRefused::KeyfileNotRekeyed => R::KeyfileNotRekeyed,
        };
        Self::RekeyRefused { reason }
    }
}

#[uniffi::export(async_runtime = "tokio")]
impl SyncService {
    /// The new keyfile a re-key of the vault `vault_id` sealed to this
    /// device, as a `KeePass` `.keyx` file's contents (every member's is the
    /// same). `my_key` is this device's vault key (the app is unlocked).
    /// Change this device's copy of the vault to it, keeping the password,
    /// and store it as the vault's keyfile, then
    /// [`Self::take_up_rekey`]. Ask once the vault's status says
    /// [`crate::SyncPublishStatus::MovedOn`].
    ///
    /// # Errors
    /// [`SyncVerbError::RekeyRefused`] with the reason;
    /// [`SyncVerbError::FleetUnread`] (ask again);
    /// [`SyncVerbError::MoveInFlight`], [`SyncVerbError::NoAccount`],
    /// [`SyncVerbError::NotEnrolled`] (also if this device isn't a current
    /// device), [`SyncVerbError::NodeUnavailable`];
    /// [`SyncVerbError::KeyUnavailable`] (ask again) or
    /// [`SyncVerbError::KeyFactorsUnusable`] from [`crate::SyncVaultKeys`]
    /// for the key the move is proven under.
    pub async fn rekeyed_keyfile(
        &self,
        vault_id: String,
        my_key: Arc<DeviceVaultKey>,
    ) -> Result<Vec<u8>, SyncVerbError> {
        let key = self
            .inner
            .rekeyed_keyfile(ks::RekeyedVault {
                vault: self::vault_id(vault_id)?,
                vault_key: my_key.shared(),
            })
            .await?;
        let keyfile = Zeroizing::new(keepass_core::keyfile_to_keyx_v2(&key));
        Ok(keyfile.as_bytes().to_vec())
    }

    /// Takes up a re-key of the vault `vault_id`: once the key store gives
    /// the keyfile [`Self::rekeyed_keyfile`] gives, joins the vault's new
    /// document with the ticket sealed to this device there and switches
    /// the vault to it, letting go of the old one. Record the document it
    /// returns in the list, as for [`Self::join`], then
    /// [`Self::take_part`]. Asked again once the vault has switched, it is
    /// refused [`SyncRekeyRefused::NotMovedOn`].
    ///
    /// # Errors
    /// [`SyncVerbError::RekeyRefused`] with the reason
    /// ([`SyncRekeyRefused::KeyfileNotRekeyed`] while the key store gives
    /// another keyfile or none); [`SyncVerbError::KeyUnavailable`] (ask
    /// again); [`SyncVerbError::KeyFactorsUnusable`];
    /// [`SyncVerbError::FleetUnread`] (ask again);
    /// [`SyncVerbError::MoveInFlight`], [`SyncVerbError::NoAccount`],
    /// [`SyncVerbError::NotEnrolled`], [`SyncVerbError::NodeUnavailable`],
    /// [`SyncVerbError::PairingInFlight`], or a join's.
    pub async fn take_up_rekey(
        &self,
        vault_id: String,
        my_key: Arc<DeviceVaultKey>,
    ) -> Result<Vec<u8>, SyncVerbError> {
        let doc = self
            .inner
            .take_up_rekey(ks::RekeyedVault {
                vault: self::vault_id(vault_id)?,
                vault_key: my_key.shared(),
            })
            .await?;
        Ok(doc.0.to_vec())
    }
}
