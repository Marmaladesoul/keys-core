//! The account moving to a new fleet document, run by the sync service:
//! removing a device ([`SyncService::remove_device`]), every remaining
//! device following on its own, the move reported for the client to store
//! ([`SyncFleetMove`], in [`crate::sync_account::SyncAccountStatus`]), and
//! forgetting the account ([`SyncService::forget_account`]).
//!
//! **Removing.** From the account's status the client works out which
//! vaults to re-key, as the removal planned by hand does
//! ([`crate::removal::FleetSuccession::vaults_to_rekey`] on the status's
//! read): a new vault document and keyfile each, the KDBX re-encrypted
//! under it. It keeps those before calling, then calls
//! [`SyncService::remove_device`]; the service makes the new fleet document
//! and key, writes it, carries this device's word over, and writes the old
//! document's successor and tombstone. On an error, ask again with the same
//! vaults: once the new document is written, asking again finishes the same
//! removal rather than starting another.
//!
//! **Following** needs nothing from the client: a device whose read of the
//! fleet document names a successor sealed to it joins the new document,
//! locked or not, and carries its own word over. Either way the move
//! appears in the account's status as [`SyncFleetMove`]: name it with
//! [`SyncService::set_account`] (its document and key, and the new identity
//! key under Lost or Stolen), then, once that returns `Ok`, store them in
//! place of the old. Naming the very move is what the service takes as
//! accepting it, and the call returns only once that is on disk (so does
//! naming it again after an error); a crash before the client stored it
//! finds the old document's successor again. Until it is named,
//! [`SyncService::write_fleet`] and [`SyncService::release_and_remove`]
//! are refused with [`SyncVerbError::MoveInFlight`]. Once unlocked, seal
//! each vault this device holds that it isn't yet a member of in the new
//! document, as after any move.
//!
//! **Forgetting.** [`SyncService::forget_account`] gives the node new ids, as
//! a removed device's stay spent: the client then deletes the account's keys
//! and this device's sync keys, as it does to leave an account.

// uniffi exports take owned arguments.
#![allow(clippy::needless_pass_by_value)]

use std::sync::Arc;

use keys_account::fleet::RemovalRefused;
use keys_sync as ks;

use crate::account::{DeviceVaultKey, key32};
use crate::fleet::{FleetKey, vault_id};
use crate::pairing::PairingAccountKeys;
use crate::removal::{HeldVaultInput, RekeyedVaultInput};
use crate::sync_service::{SyncIdKind, SyncService, SyncVerbError};

/// The account moved to a new fleet document: what the client names
/// ([`SyncService::set_account`]), then stores in place of its fleet key
/// and document.
#[derive(uniffi::Record)]
pub struct SyncFleetMove {
    /// The new fleet document.
    pub doc_id: Vec<u8>,
    /// Its fleet key.
    pub fleet_key: Arc<FleetKey>,
    /// Its fleet epoch.
    pub epoch: u64,
    /// The account's new identity public key, if Lost or Stolen replaced
    /// it: name the account with it, then store it in place of the old one.
    pub new_identity: Option<Vec<u8>>,
}

impl From<ks::FleetMove> for SyncFleetMove {
    fn from(moved: ks::FleetMove) -> Self {
        Self {
            doc_id: moved.doc.0.to_vec(),
            fleet_key: FleetKey::from_shared(moved.fleet_key),
            epoch: moved.epoch,
            new_identity: moved.new_identity.map(|key| key.to_vec()),
        }
    }
}

/// Why a removal can't run as asked.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum SyncRemovalRefused {
    /// The device to remove isn't a current device: already removed, or
    /// never the account's.
    TargetNotCurrent,
    /// A device can't remove itself.
    Itself,
    /// This device isn't a current device of the account.
    RemoverNotCurrent,
    /// The account keys given aren't the ones that enrolled this device.
    NotTheAccount,
    /// The fleet document already names another successor: the account
    /// moved on. Name the move once it is reported, then ask again.
    MovedOn,
    /// The read isn't at the fleet epoch this device accepted. Ask again
    /// once the account has been read again.
    OutOfStep,
    /// The read names vaults whose epoch records haven't arrived. Ask again
    /// once they have; one that never does is written off by name.
    VaultsUnindexed { vault_ids: Vec<Vec<u8>> },
    /// The new document is the old one.
    SameDocument,
    /// The removed device may hold these vaults, and they're neither
    /// re-keyed nor written off.
    VaultsNotRekeyed { vault_ids: Vec<Vec<u8>> },
    /// A re-keyed or written-off vault isn't the account's.
    UnknownVault { vault_id: Vec<u8> },
    /// A vault is given twice.
    GivenTwice { vault_id: Vec<u8> },
    /// A remaining device may hold a vault to write off.
    AnotherDeviceMayHold { vault_id: Vec<u8> },
    /// This device may not hold a vault it re-keys, or isn't among the
    /// members chosen for it.
    NotHeldByRemover { vault_id: Vec<u8> },
    /// A vault's epoch can go no higher: write it off and add it again.
    VaultEpochExhausted { vault_id: Vec<u8> },
    /// A re-keyed vault's chosen member isn't a remaining device.
    MemberNotCurrent { device_id: Vec<u8> },
    /// Lost or Stolen: the recovery key isn't the account's.
    NotTheRecoveryKey,
    /// Lost or Stolen: a device chosen to remain isn't enrolled.
    SurvivorNotEnrolled { device_id: Vec<u8> },
    /// Lost or Stolen: a device chosen to remain was removed.
    SurvivorRemoved { device_id: Vec<u8> },
    /// The new fleet document's ticket isn't its write ticket.
    FleetTicketInvalid,
    /// A re-keyed vault's ticket isn't the write ticket of its new
    /// document.
    VaultTicketInvalid { vault_id: Vec<u8> },
}

fn ids(vaults: Vec<keys_account::fleet::VaultId>) -> Vec<Vec<u8>> {
    vaults.iter().map(|id| id.to_vec()).collect()
}

impl From<RemovalRefused> for SyncVerbError {
    fn from(refused: RemovalRefused) -> Self {
        use SyncRemovalRefused as R;
        let reason = match refused {
            RemovalRefused::NotCurrent => R::TargetNotCurrent,
            RemovalRefused::Itself => R::Itself,
            RemovalRefused::RemoverNotCurrent => R::RemoverNotCurrent,
            RemovalRefused::NotTheAccount => R::NotTheAccount,
            RemovalRefused::MovedOn => R::MovedOn,
            RemovalRefused::OutOfStep => R::OutOfStep,
            RemovalRefused::VaultsUnindexed(vaults) => R::VaultsUnindexed {
                vault_ids: ids(vaults),
            },
            RemovalRefused::SameDocument => R::SameDocument,
            RemovalRefused::VaultsNotRekeyed(vaults) => R::VaultsNotRekeyed {
                vault_ids: ids(vaults),
            },
            RemovalRefused::UnknownVault(id) => R::UnknownVault {
                vault_id: id.to_vec(),
            },
            RemovalRefused::GivenTwice(id) => R::GivenTwice {
                vault_id: id.to_vec(),
            },
            RemovalRefused::AnotherDeviceMayHold(id) => R::AnotherDeviceMayHold {
                vault_id: id.to_vec(),
            },
            RemovalRefused::NotHeldByRemover(id) => R::NotHeldByRemover {
                vault_id: id.to_vec(),
            },
            RemovalRefused::VaultEpochExhausted(id) => R::VaultEpochExhausted {
                vault_id: id.to_vec(),
            },
            RemovalRefused::MemberNotCurrent(id) => R::MemberNotCurrent {
                device_id: id.to_vec(),
            },
            RemovalRefused::NotTheRecoveryKey => R::NotTheRecoveryKey,
            RemovalRefused::SurvivorNotEnrolled(id) => R::SurvivorNotEnrolled {
                device_id: id.to_vec(),
            },
            RemovalRefused::SurvivorRemoved(id) => R::SurvivorRemoved {
                device_id: id.to_vec(),
            },
            RemovalRefused::FleetTicketNotForDocument => R::FleetTicketInvalid,
            RemovalRefused::VaultTicketNotForDocument(id) => R::VaultTicketInvalid {
                vault_id: id.to_vec(),
            },
            // Sealing failed: no record was made.
            RemovalRefused::Seal(_) | RemovalRefused::Record(_) => return Self::Unsealable,
        };
        Self::RemovalRefused { reason }
    }
}

impl From<ks::RemoveDeviceError> for SyncVerbError {
    fn from(error: ks::RemoveDeviceError) -> Self {
        match error {
            ks::RemoveDeviceError::Refused(refused) => refused.into(),
            ks::RemoveDeviceError::Verb(verb) => verb.into(),
        }
    }
}

#[uniffi::export(async_runtime = "tokio")]
impl SyncService {
    /// Removes the device `removed` (its device id) from the account,
    /// moving the account to a new fleet document under a new key the
    /// removed device is never given. `rekeyed` is every vault the removed
    /// device may hold that isn't written off, each with its new document's
    /// write ticket, new keyfile and chosen members; `held` every other
    /// vault this device holds, with its ticket and keyfile, sealed to
    /// itself again in the new document; `written_off` the vaults only the
    /// removed device held, which the user confirmed by name. A user-present
    /// act: `account` and `my_key` are the account's keys and this device's
    /// vault key.
    ///
    /// On `Ok` the removal is done; name the move, then store it
    /// ([`SyncService::set_account`]), as for any move. On an error nothing
    /// has changed for the client: asking again to remove the same device
    /// finishes the same removal once its new document was written.
    ///
    /// # Errors
    /// [`SyncVerbError::RemovalRefused`] with the reason (nothing written
    /// to the old document); [`SyncVerbError::InvalidId`],
    /// [`SyncVerbError::KeyfileUnreadable`];
    /// [`SyncVerbError::MoveInFlight`] while a removal runs or a move
    /// waits to be named; [`SyncVerbError::FleetUnread`] before the fleet
    /// has been read in full, or since this device's latest fleet write
    /// (ask again); [`SyncVerbError::NoAccount`],
    /// [`SyncVerbError::NotEnrolled`], [`SyncVerbError::Superseded`],
    /// [`SyncVerbError::NodeUnavailable`], [`SyncVerbError::Unsealable`],
    /// or a write's.
    pub async fn remove_device(
        &self,
        removed: Vec<u8>,
        account: Arc<PairingAccountKeys>,
        my_key: Arc<DeviceVaultKey>,
        rekeyed: Vec<RekeyedVaultInput>,
        held: Vec<HeldVaultInput>,
        written_off: Vec<Vec<u8>>,
    ) -> Result<SyncFleetMove, SyncVerbError> {
        let request = ks::RemoveDevice {
            removed: key32(&removed).map_err(|_| SyncVerbError::InvalidId {
                kind: SyncIdKind::Device,
            })?,
            account: Arc::clone(&account.inner),
            vault_key: my_key.shared(),
            rekeyed: rekeyed
                .into_iter()
                .map(RekeyedVaultInput::into_sync)
                .collect::<Result<_, _>>()?,
            held: held
                .into_iter()
                .map(HeldVaultInput::into_sync)
                .collect::<Result<_, _>>()?,
            written_off: written_off
                .iter()
                .map(|id| {
                    vault_id(id).map_err(|_| SyncVerbError::InvalidId {
                        kind: SyncIdKind::Vault,
                    })
                })
                .collect::<Result<_, _>>()?,
        };
        Ok(self.inner.remove_device(request).await?.into())
    }

    /// Forgets the account on this device: unnames it, deletes the fleet
    /// documents it holds (the named one, the stored one and one being
    /// served; those earlier moves left behind stay closed in the store)
    /// and the service's record of them, and gives the node a new
    /// author and identity (stored through the identity store), so the
    /// device can join an account again under ids no account has seen. Then
    /// delete the account's keys and this device's sync keys; vault
    /// documents are the client's list's to remove.
    ///
    /// A move's new document waiting to be named is closed, not deleted:
    /// other devices may need this device's copy. Record that the device is
    /// leaving before calling, and call again at launch until it returns
    /// `Ok`: a crash part way leaves the node under an author its enrolment
    /// doesn't bind.
    ///
    /// # Errors
    /// [`SyncVerbError::MoveInFlight`] while a removal runs or a move is
    /// being followed (ask again); [`SyncVerbError::NodeUnavailable`] if the
    /// node isn't running or the new identity couldn't be stored,
    /// [`SyncVerbError::StateUnwritable`], [`SyncVerbError::Transport`] if
    /// the author couldn't be replaced, or [`SyncVerbError::ShutDown`].
    pub async fn forget_account(&self) -> Result<(), SyncVerbError> {
        Ok(self.inner.forget_account().await?)
    }
}
