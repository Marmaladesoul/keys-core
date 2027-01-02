//! The account moving to a new fleet document, run by the sync service:
//! removing a device ([`SyncService::remove_device`]), every remaining
//! device following on its own, the move reported for the client to store
//! ([`SyncFleetMove`], in [`crate::sync_account::SyncAccountStatus`]), and
//! forgetting the account ([`SyncService::forget_account`]).
//!
//! **Removing.** From the account's status the client works out which
//! vaults to re-key, as the removal planned by hand does
//! ([`crate::removal::FleetSuccession::vaults_to_rekey`] on the status's
//! read), and mints a new keyfile for each ([`crate::generate_keyfile`]);
//! taking the re-key up gives the same file back, so it needn't be kept.
//! Then it calls
//! [`SyncService::remove_device`]; the service makes the new fleet document
//! and key and each re-keyed vault's new document, writes the new fleet
//! document (each re-keyed vault there at a new epoch on its new document,
//! sealed to the members chosen; every other vault carried over with its
//! members, as for a device that follows), carries this device's word
//! over, and writes the old document's successor and tombstone. On an
//! error, ask again with the same vaults: once the new document is written,
//! asking again finishes the same removal rather than starting another,
//! unless newer records have overtaken it.
//! A re-keyed vault goes to its members under the password it opens with
//! here, so a vault the user has shut must be opened first.
//! Nothing about the vaults changes on this device until the move is named:
//! then each re-keyed vault reports [`crate::SyncPublishStatus::MovedOn`],
//! and every member, this device included, takes the re-key up
//! ([`crate::SyncService::rekeyed_factors`],
//! [`crate::SyncService::take_up_rekey`]).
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
//! **The backup key goes first.** A move that replaced the account's keys,
//! run here or followed, carries that replacement
//! ([`SyncFleetMove::replacement`]): carry the backup key past it and store
//! it, then name the move. Naming it is the one call that leaves the old
//! document, so a client that stopped at any point before then is handed the
//! same move and replacement at its next launch, and carrying past it again
//! is harmless. A move still waiting gives way to a replacement the recovery
//! code signed: the status then reports that one in its place, and the backup
//! key, carried past the first or not, is carried past it the same way. That
//! is until the client names one: see [`SyncService::set_account`].
//!
//! **Lost or Stolen** ([`SyncService::lost_or_stolen`]) runs the same way:
//! the vaults to re-key are those this device holds and can open, every other
//! vault is left out of the account
//! ([`crate::removal::FleetSuccession::vaults_left_out`]), and the
//! client makes the new account keys
//! ([`crate::account::PairingAccountKeys::replaced`]) and keeps them before
//! calling. The move carries the new identity: name the account with it,
//! then store it and the new account keys in place of the old ones.
//!
//! **A new recovery code** ([`SyncService::change_recovery_code`]) is the
//! same again, with a new code the user has typed back
//! ([`CheckedRecoveryCode`]), and the old one if they have it: the move
//! carries the new recovery key, to name the account with and store beside
//! the new identity, and the backup key that starts again under the new code.
//! Every other device that stays follows it by itself if the old code signed
//! it, and otherwise once its user says yes there, having compared its
//! characters ([`SyncService::follow_new_recovery_code`]).
//!
//! **Following a key replacement** works as any follow, locked or not; the
//! move names the new identity. Once the app is unlocked, the replacement
//! account keys sealed to this device are in the new document's read
//! ([`crate::removal::FleetSuccession::take_up_account_keys`] on the
//! account status's read, once it is of the new document): store them in
//! place of the old account keys. Until then this device syncs but can't
//! act as the account (add a device, remove one).
//!
//! **Forgetting.** [`SyncService::forget_account`] gives the node new ids, so
//! a device paired again is a new device: the client then deletes the account's keys
//! and this device's sync keys, as it does to leave an account.

// uniffi exports take owned arguments.
#![allow(clippy::needless_pass_by_value)]

use std::sync::Arc;

use keys_account::fleet::{DeviceId, RecoveryChangeId, RemovalRefused};
use keys_pairing::RecoverySecret;
use keys_pairing::vault_seal::KEYFILE_KEY_BYTES;
use keys_sync as ks;

use crate::account::{id32, key32};
use crate::backup::{AccountKeysReplacement, BackupKey, code_link_generation};
use crate::fleet::{FleetKey, vault_id};
use crate::new_recovery_code::CheckedRecoveryCode;
use crate::pairing::PairingAccountKeys;
use crate::removal::keyfile_key;
use crate::sync_service::{SyncIdKind, SyncService, SyncVerbError};
use zeroize::Zeroizing;

/// A vault a removal re-keys: its id in the account, its new `keyfile`
/// (the file contents, in any format a vault's keyfile may take, as
/// [`crate::generate_keyfile`] mints one), and the remaining devices the
/// user chose as its `members` by device id, this one among them. With a
/// `new_password`, its password changes too: each member gets it as it takes
/// the re-key up. The removal makes its new document. Asked again to finish a
/// removal cut short, the keyfile and password it was first asked with stand.
#[derive(uniffi::Record)]
pub struct SyncRekeyedVault {
    pub vault_id: Vec<u8>,
    pub keyfile: Vec<u8>,
    pub members: Vec<Vec<u8>>,
    #[uniffi(default = None)]
    pub new_password: Option<Vec<u8>>,
}

/// Device ids as a client gives them.
pub(crate) fn device_ids(ids: &[Vec<u8>]) -> Result<Vec<DeviceId>, SyncVerbError> {
    ids.iter().map(|id| fleet_device_id(id)).collect()
}

/// A device id as a client gives it.
pub(crate) fn fleet_device_id(id: &[u8]) -> Result<DeviceId, SyncVerbError> {
    id32(id).map_err(|_| SyncVerbError::InvalidId {
        kind: SyncIdKind::Device,
    })
}

/// The key of `keyfile`, given as its file contents, which are wiped once
/// read.
pub(crate) fn synced_keyfile_key(
    keyfile: Vec<u8>,
) -> Result<Zeroizing<[u8; KEYFILE_KEY_BYTES]>, SyncVerbError> {
    keyfile_key(&Zeroizing::new(keyfile)).map_err(|_| SyncVerbError::KeyfileUnreadable)
}

impl SyncRekeyedVault {
    /// As the sync service's removal takes it: the keyfile read to its key.
    fn into_sync(self) -> Result<ks::RekeyedVaultInput, SyncVerbError> {
        let new_password = self.new_password.map(Zeroizing::new);
        let keyfile_key = synced_keyfile_key(self.keyfile)?;
        let vault_id = vault_id(&self.vault_id).map_err(|_| SyncVerbError::InvalidId {
            kind: SyncIdKind::Vault,
        })?;
        let members = device_ids(&self.members)?;
        Ok(ks::RekeyedVaultInput {
            vault_id,
            keyfile_key,
            members,
            new_password,
        })
    }
}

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
    /// The new account encryption key the replacement signed, beside
    /// `new_identity`: keep it until the new account keys are taken up
    /// ([`crate::removal::FleetSuccession::take_up_account_keys`]), which
    /// must hold exactly it.
    pub new_encryption: Option<Vec<u8>>,
    /// The replacement itself, beside `new_identity`: carry the backup key
    /// past it ([`AccountKeysReplacement::carry_backup_key`]) and store it
    /// before naming the move, unless there is a `new_backup_key`.
    pub replacement: Option<Arc<AccountKeysReplacement>>,
    /// The account's new recovery public key, if the move changes its
    /// recovery code: name the account with it, then store it in place of
    /// the old one, in one write with the new document, key and identity.
    /// Named with the old one, the move is refused.
    #[uniffi(default = None)]
    pub new_recovery: Option<Vec<u8>>,
    /// The backup key under the new recovery code, beside `new_recovery`:
    /// store it in place of this device's own before naming the move,
    /// instead of carrying that past `replacement`.
    #[uniffi(default = None)]
    pub new_backup_key: Option<Arc<BackupKey>>,
}

impl From<ks::FleetMove> for SyncFleetMove {
    fn from(moved: ks::FleetMove) -> Self {
        Self {
            new_identity: moved.new_identity().map(|key| key.to_vec()),
            new_recovery: moved.new_recovery().map(|key| key.to_vec()),
            new_backup_key: moved
                .new_backup_key
                .as_deref()
                .map(|key| BackupKey::wrap(key.clone().into())),
            new_encryption: moved
                .replacement
                .as_ref()
                .map(|replacement| replacement.encryption().as_bytes().to_vec()),
            replacement: moved.replacement.map(AccountKeysReplacement::wrap),
            doc_id: moved.doc.0.to_vec(),
            fleet_key: FleetKey::from_shared(moved.fleet_key),
            epoch: moved.epoch,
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
    /// A re-keyed vault's new keyfile is the one it moves off.
    SameKeyfile { vault_id: Vec<u8> },
    /// The removed device may hold these vaults, and they're neither
    /// re-keyed nor written off.
    VaultsNotRekeyed { vault_ids: Vec<Vec<u8>> },
    /// A re-keyed or written-off vault isn't the account's.
    UnknownVault { vault_id: Vec<u8> },
    /// A vault is given twice.
    GivenTwice { vault_id: Vec<u8> },
    /// A remaining device may hold a vault to write off (at its epoch, or
    /// by its own holding at any epoch).
    AnotherDeviceMayHold { vault_id: Vec<u8> },
    /// This device may not hold a vault it re-keys, isn't among the
    /// members chosen for it, or doesn't sync it, by its id in the account,
    /// on a document the move can be proven from: the one the account
    /// indexes it at, or one below the vault's epoch (removing a device,
    /// one its holding names; Lost or Stolen, on its word), where no
    /// remaining device may hold the vault at that epoch (an epoch the
    /// account identity key alone moved it to). It hasn't taken the vault's
    /// latest re-key up yet (take it up first), its list doesn't name the
    /// vault by that id (name it first), its list names the vault by that
    /// id under two vaults on different documents, neither the indexed one
    /// nor the one its holding names (keep one), its sync for the vault is
    /// off, or the client hasn't given its list of vaults since launch.
    NotHeldByRemover { vault_id: Vec<u8> },
    /// A re-keyed vault given no new password opens here with one that isn't
    /// known to be the account's current one, which its members would all
    /// change to: open it if it is shut, then ask
    /// [`SyncService::current_password`] and settle what it says, or give
    /// the vault a new password. Ask for the current one just before a
    /// removal too: a change another device has only now made isn't refused,
    /// and the removal would undo it. Never from Lost or Stolen, which
    /// re-keys it with the password it opens with here.
    PasswordDiffers { vault_id: Vec<u8> },
    /// A vault's move to its new document isn't proven by the document it
    /// is at, nor by one below its epoch this device holds it on (removing
    /// a device, as its holding says; Lost or Stolen, as it syncs it):
    /// this device's copy of that document doesn't sign for it.
    MoveUnproven { vault_id: Vec<u8> },
    /// A vault's epoch can go no higher: write it off and add it again.
    VaultEpochExhausted { vault_id: Vec<u8> },
    /// A re-keyed vault's password is longer than the account can send its
    /// devices ([`crate::max_vault_password_bytes`]).
    PasswordTooLong { vault_id: Vec<u8> },
    /// A re-keyed vault's chosen member isn't a remaining device.
    MemberNotCurrent { device_id: Vec<u8> },
    /// Lost or Stolen: the recovery key isn't the account's.
    NotTheRecoveryKey,
    /// Lost or Stolen with the recovery code: the backup key given doesn't
    /// vouch for the account's keys as they stand (set it up again from the
    /// code first), or its generation can't go higher.
    BackupKeyNotVouched,
    /// Lost or Stolen: a device chosen to remain isn't enrolled.
    SurvivorNotEnrolled { device_id: Vec<u8> },
    /// Lost or Stolen: a device chosen to remain was removed.
    SurvivorRemoved { device_id: Vec<u8> },
    /// The new fleet document's ticket isn't its write ticket.
    FleetTicketInvalid,
    /// A re-keyed vault's ticket isn't the write ticket of its new
    /// document.
    VaultTicketInvalid { vault_id: Vec<u8> },
    /// This device would write more to the account's new document than a
    /// reader takes from one device, less what it needs free after. What it
    /// carries grows with the account's vaults (released or not), its
    /// devices past and present, its People and its settings. Nothing was
    /// written. What can make it fit, depending on which of those it is: writing off vaults no remaining device
    /// holds (released on every remaining device first), or Lost or Stolen
    /// keeping fewer devices, which then pair again.
    TooLarge,
    /// Removing a device waits for every writer but that device, and the
    /// only ones unread are writers the account doesn't count among its
    /// devices, which a removed or lost device can keep writing. Nothing
    /// was written: point the user to Lost or Stolen, which doesn't wait
    /// for them.
    UnknownWritersUnread,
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
            RemovalRefused::SameKeyfile(id) => R::SameKeyfile {
                vault_id: id.to_vec(),
            },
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
            RemovalRefused::MoveUnproven(id) => R::MoveUnproven {
                vault_id: id.to_vec(),
            },
            RemovalRefused::VaultEpochExhausted(id) => R::VaultEpochExhausted {
                vault_id: id.to_vec(),
            },
            RemovalRefused::PasswordTooLong(id) => R::PasswordTooLong {
                vault_id: id.to_vec(),
            },
            RemovalRefused::MemberNotCurrent(id) => R::MemberNotCurrent {
                device_id: id.as_bytes().to_vec(),
            },
            RemovalRefused::NotTheRecoveryKey => R::NotTheRecoveryKey,
            RemovalRefused::SurvivorNotEnrolled(id) => R::SurvivorNotEnrolled {
                device_id: id.as_bytes().to_vec(),
            },
            RemovalRefused::SurvivorRemoved(id) => R::SurvivorRemoved {
                device_id: id.as_bytes().to_vec(),
            },
            RemovalRefused::FleetTicketNotForDocument => R::FleetTicketInvalid,
            RemovalRefused::VaultTicketNotForDocument(id) => R::VaultTicketInvalid {
                vault_id: id.to_vec(),
            },
            RemovalRefused::TooLarge => R::TooLarge,
            RemovalRefused::UnknownWritersUnread => R::UnknownWritersUnread,
            // Sealing or signing failed: no record was made.
            RemovalRefused::Seal(_) | RemovalRefused::Record(_) | RemovalRefused::Random => {
                return Self::Unsealable;
            }
        };
        Self::RemovalRefused { reason }
    }
}

impl From<ks::RemoveDeviceError> for SyncVerbError {
    fn from(error: ks::RemoveDeviceError) -> Self {
        match error {
            ks::RemoveDeviceError::Refused(refused) => refused.into(),
            ks::RemoveDeviceError::PasswordDiffers(id) => Self::RemovalRefused {
                reason: SyncRemovalRefused::PasswordDiffers {
                    vault_id: id.to_vec(),
                },
            },
            ks::RemoveDeviceError::Verb(verb) => verb.into(),
        }
    }
}

#[uniffi::export(async_runtime = "tokio")]
impl SyncService {
    /// Removes the device `removed` (its device id) from the account,
    /// moving the account to a new fleet document under a new key the
    /// removed device is never given. `rekeyed` is every vault the removed
    /// device may hold that isn't written off, each with its new keyfile
    /// and chosen members (the service makes its new document);
    /// `written_off` the vaults only the removed device held, which the
    /// user confirmed by name. Every other vault is carried over with its
    /// members, as for a device that follows the move: once the move is
    /// named, [`SyncService::take_part`] seals it again to this device in
    /// the new document. A user-present act: `account` is the account's
    /// keys.
    ///
    /// On `Ok` the removal is done; name the move, then store it
    /// ([`SyncService::set_account`]), as for any move. On an error nothing
    /// has changed for the client: within this run, asking again to remove
    /// the same device with the same vaults finishes the same removal once
    /// its new document was written, or plans it afresh if newer records
    /// have overtaken it (see
    /// [`keys_sync::SyncService::remove_device`] for a restart).
    ///
    /// # Errors
    /// [`SyncVerbError::RemovalRefused`] with the reason (this call wrote
    /// nothing to the old document); [`SyncVerbError::InvalidId`],
    /// [`SyncVerbError::KeyfileUnreadable`];
    /// [`SyncVerbError::MoveInFlight`] while a removal runs or a move
    /// waits to be named; [`SyncVerbError::FleetUnread`] before the fleet
    /// has been read in full (a move removing exactly one device may miss
    /// that device's entries), since this device's latest fleet write, or
    /// since newer records reached this device from any but the one being
    /// removed (ask again); [`SyncVerbError::NoAccount`],
    /// [`SyncVerbError::NotEnrolled`], [`SyncVerbError::Superseded`],
    /// [`SyncVerbError::NodeUnavailable`], [`SyncVerbError::Unsealable`];
    /// [`SyncVerbError::KeyUnavailable`] (ask again) or
    /// [`SyncVerbError::KeyFactorsUnusable`] from [`crate::SyncVaultKeys`]
    /// for what a re-keyed vault opens with here, and
    /// [`SyncVerbError::KeyfileRequired`] if that vault opens without one;
    /// or a write's.
    pub async fn remove_device(
        &self,
        removed: Vec<u8>,
        account: Arc<PairingAccountKeys>,
        rekeyed: Vec<SyncRekeyedVault>,
        written_off: Vec<Vec<u8>>,
    ) -> Result<SyncFleetMove, SyncVerbError> {
        let request = ks::RemoveDevice {
            removed: id32(&removed).map_err(|_| SyncVerbError::InvalidId {
                kind: SyncIdKind::Device,
            })?,
            account: Arc::clone(&account.inner),
            rekeyed: rekeyed
                .into_iter()
                .map(SyncRekeyedVault::into_sync)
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

    /// Lost or Stolen: removes every device but `survivors` (device ids the
    /// user chose; this device remains whether named or not) and replaces
    /// the account's keys (`account`) with `new_account` (from
    /// [`PairingAccountKeys::replaced`], kept by the client before calling),
    /// under the recovery key from `recovery_code`, which the user typed, or
    /// for a user without it (`None`) under the key being replaced. This
    /// device names itself by `my_enrolment`, the enrolment it stored when
    /// it paired. `rekeyed` as for [`Self::remove_device`]: every vault this
    /// device holds and can open.
    /// A user-present act: `account` is the account's keys.
    ///
    /// With the recovery code, the replacement signs the backup generation
    /// it raises the account to: one past that of the backup key this
    /// device holds, `backup_key` (`None` for a device without one; ignored
    /// without the code), as
    /// [`crate::removal::FleetSuccession::plan_lost_or_stolen`] says: pass
    /// the one it held before the run.
    ///
    /// This device re-keys only vaults it syncs on the document the account
    /// indexes them at (or, past an epoch the account identity key alone
    /// moved a vault to, which no device that remains holds, on the one
    /// below it that it still syncs). Every other vault is left out of the
    /// account, one given in `rekeyed` included: each device stops syncing it
    /// as it follows, and the user can put it back from one that holds it
    /// ([`SyncService::put_back_vault`]). Show those first, from
    /// [`crate::removal::FleetSuccession::vaults_left_out`] on the account
    /// status's read.
    ///
    /// On `Ok` the move carries the new identity: name it
    /// ([`SyncService::set_account`] with the new identity, the move's key
    /// and document), then store it and `new_account` in place of the old.
    /// On an error nothing has changed for the client: within this run,
    /// asking again with the same `new_account`, `survivors`, authority and
    /// vaults finishes the same replacement once its new document was
    /// written (see [`keys_sync::SyncService::lost_or_stolen`] for a
    /// restart).
    ///
    /// # Errors
    /// As [`Self::remove_device`];
    /// [`SyncVerbError::RemovalRefused`] with
    /// [`SyncRemovalRefused::NotTheRecoveryKey`] if `recovery_code` doesn't
    /// read as a recovery code or isn't this account's (check it first with
    /// [`PairingAccountKeys::check_recovery_code`] to tell the two apart);
    /// [`SyncRemovalRefused::BackupKeyNotVouched`] if, with it, `backup_key`
    /// doesn't vouch for `account` (set it up again from the code first);
    /// [`SyncRemovalRefused::NotTheAccount`] if `account` isn't the account
    /// as named;
    /// [`SyncVerbError::NotEnrolled`] if `my_enrolment` isn't this device's
    /// under `account`.
    #[allow(clippy::too_many_arguments)]
    pub async fn lost_or_stolen(
        &self,
        survivors: Vec<Vec<u8>>,
        account: Arc<PairingAccountKeys>,
        new_account: Arc<PairingAccountKeys>,
        recovery_code: Option<String>,
        backup_key: Option<Arc<BackupKey>>,
        my_enrolment: Vec<u8>,
        rekeyed: Vec<SyncRekeyedVault>,
    ) -> Result<SyncFleetMove, SyncVerbError> {
        let by = match recovery_code {
            None => ks::KeysReplacedBy::AccountKeys,
            Some(code) => ks::KeysReplacedBy::Code(ks::ByCode {
                secret: accounts_recovery_secret(&account, code)?,
                generation: code_link_generation(backup_key.as_deref(), &account).map_err(
                    |_| SyncVerbError::RemovalRefused {
                        reason: SyncRemovalRefused::BackupKeyNotVouched,
                    },
                )?,
            }),
        };
        self.replace_keys(by, survivors, account, new_account, my_enrolment, rekeyed)
            .await
    }

    /// Changes the account's recovery code to `new_code`, which the user has
    /// typed back, replacing the account's keys (`account`) with the ones
    /// made with it ([`CheckedRecoveryCode::new_account`], kept by the client
    /// before calling) as [`Self::lost_or_stolen`] does, `survivors`,
    /// `my_enrolment` and `rekeyed` as there. With `old_code`, which the user
    /// typed, every other device that stays follows by itself. Without it
    /// (`None`) the key being replaced signs the change, and each of them
    /// asks its user first ([`crate::SyncAccountStatus::new_recovery_code`]).
    /// A user-present act: `account` is the account's keys.
    ///
    /// What [`Self::lost_or_stolen`] leaves out, this does, and everyone the
    /// account verified too, to be verified again: show
    /// [`crate::removal::FleetSuccession::people_left_out`] of the new
    /// account first. Backups written before open with the old code only.
    ///
    /// On `Ok` the move also carries the new recovery key and backup key:
    /// store the backup key, name the move, then store the rest. Asked again
    /// within this run it finishes the same change. After a restart, type
    /// the new code again ([`CheckedRecoveryCode::again`] with the keys
    /// kept), unless the change had got far enough for this device to follow
    /// it as the others do: a move is waiting, or, without the old code, this
    /// device is asked about its own change, which it knows by the new keys
    /// it kept ([`crate::NewRecoveryCodeAsks::change`]) and says yes to.
    ///
    /// # Errors
    /// As [`Self::lost_or_stolen`], but never for a backup key;
    /// [`SyncRemovalRefused::NotTheRecoveryKey`] also if `new_code` is the
    /// account's recovery code already.
    pub async fn change_recovery_code(
        &self,
        survivors: Vec<Vec<u8>>,
        account: Arc<PairingAccountKeys>,
        old_code: Option<String>,
        new_code: Arc<CheckedRecoveryCode>,
        my_enrolment: Vec<u8>,
        rekeyed: Vec<SyncRekeyedVault>,
    ) -> Result<SyncFleetMove, SyncVerbError> {
        let by = ks::KeysReplacedBy::NewCode {
            old: old_code
                .map(|code| accounts_recovery_secret(&account, code))
                .transpose()?,
            new: Arc::clone(new_code.secret()),
        };
        let new_account = new_code.new_account();
        self.replace_keys(by, survivors, account, new_account, my_enrolment, rekeyed)
            .await
    }

    /// The user's yes, on this device, to the new recovery code
    /// [`crate::SyncAccountStatus::new_recovery_code`] was asking about on
    /// their screen, by its [`crate::NewRecoveryCodeAsks::change`], and to no
    /// other: this device then follows the change, and hands over its move as
    /// any other.
    /// `Ok` is the yes taken, not yet the move: that comes once a device
    /// already on the new document is online (if the one that made the change
    /// stopped before its move was named, once it says yes too), and
    /// another replacement of the account's keys may still outrank the
    /// change. Kept until the process ends; after that the status asks again.
    ///
    /// # Errors
    /// [`SyncVerbError::RemovalRefused`] with
    /// [`SyncRemovalRefused::MovedOn`] if that change doesn't wait here any
    /// more, or doesn't keep this device (read the status again);
    /// [`SyncVerbError::InvalidId`];
    /// [`SyncVerbError::FleetUnread`] before the account's first read (ask
    /// again); [`SyncVerbError::NodeUnavailable`],
    /// [`SyncVerbError::NoAccount`], [`SyncVerbError::NotEnrolled`] or
    /// [`SyncVerbError::ShutDown`].
    pub async fn follow_new_recovery_code(&self, change: Vec<u8>) -> Result<(), SyncVerbError> {
        let change = key32(&change).map_err(|_| SyncVerbError::InvalidId {
            kind: SyncIdKind::Account,
        })?;
        let yes = RecoveryChangeId::of(change);
        Ok(self.inner.follow_new_recovery_code(yes).await?)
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

/// The account's recovery secret, from `code` as the user typed it.
fn accounts_recovery_secret(
    account: &PairingAccountKeys,
    code: String,
) -> Result<Arc<RecoverySecret>, SyncVerbError> {
    keys_account::check_recovery_code(&Zeroizing::new(code), &account.inner.recovery_public_key())
        .map(Arc::new)
        .map_err(|_| SyncVerbError::RemovalRefused {
            reason: SyncRemovalRefused::NotTheRecoveryKey,
        })
}

impl SyncService {
    /// Runs the replacement of the account's keys `account` by `new_account`
    /// that `by` signs.
    async fn replace_keys(
        &self,
        by: ks::KeysReplacedBy,
        survivors: Vec<Vec<u8>>,
        account: Arc<PairingAccountKeys>,
        new_account: Arc<PairingAccountKeys>,
        my_enrolment: Vec<u8>,
        rekeyed: Vec<SyncRekeyedVault>,
    ) -> Result<SyncFleetMove, SyncVerbError> {
        // Whether it is this device's is the service's to check.
        let my_enrolment = keys_account::DeviceEnrolment::open(
            &my_enrolment,
            &account.inner.identity_public_key(),
        )
        .map_err(|_| SyncVerbError::NotEnrolled)?;
        let request = ks::LostOrStolen {
            survivors: device_ids(&survivors)?,
            account: Arc::clone(&account.inner),
            new_account: Arc::clone(&new_account.inner),
            by,
            my_enrolment,
            rekeyed: rekeyed
                .into_iter()
                .map(SyncRekeyedVault::into_sync)
                .collect::<Result<_, _>>()?,
        };
        Ok(self.inner.lost_or_stolen(request).await?.into())
    }
}
