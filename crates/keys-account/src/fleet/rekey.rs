//! Re-keying one vault of the account on its own, with no device removed: to
//! leave out a device the user took the vault off, or to change who holds it.
//!
//! The vault moves to a new document under a new keyfile, as a removal moves
//! the ones it re-keys ([`super::plan_removal`]), but the account stays in
//! its fleet document. A device left out keeps what it had, and is sealed
//! nothing at the new epoch.
//!
//! **The epoch proves the move from each of the last documents the vault
//! left**, not only the one it is on ([`super::MAX_MOVE_PROOFS`]), so a
//! member that was away for a few re-keys takes the latest one up by itself.
//! The proofs for the earlier ones are made under their move keys, which
//! travel in each member's sealed secrets
//! ([`super::FleetVault::left_documents`]). A member checks only the proof
//! made under the keyfile key it holds, so this gives nobody a way to move a
//! device that is already past a document.
//!
//! **Two re-keys at once**, each made before the other reaches it, sign two
//! epochs of one number: every reader takes the same one. The device that
//! made the other, and any that took it up, are on a document the winning
//! epoch doesn't name, so they refuse it and are given the vault again.
//! Letting them follow would mean taking a proof from a document they have
//! left, and so from a device since left out of the vault.
//!
//! **A vault the account doesn't index is put back the same way**
//! ([`plan_vault_put_back`]), where the recovery code signed the account's
//! last replacement: still held here on its old document. It keeps its id, so
//! the other devices that hold it on that document find it moved on, with the
//! proof, and take it up by themselves. One still on a document the vault left
//! before that can't check the move, as the proofs from older documents went
//! with the vault's old epoch, and needs its user's word. Two devices that each
//! put it back before the other's reaches them are two re-keys at once.
//!
//! Pure, like the other planners.

use keys_pairing::{AccountKeys, DeviceVaultKey};

use super::index::{FIRST_VAULT_EPOCH, is_current};
use super::intent::SwitchIntent;
use super::limits::AccountFull;
use super::password::PasswordSlot;
use super::read::FleetView;
use super::record::{DeviceId, FleetRecord, LeftDocument};
use super::removal::{RekeyedVault, moved_epoch, next_epoch};
use super::secrets::SealSecretsError;
use crate::DeviceEnrolment;
use crate::backup::BackupKeyRecord;
use crate::ticket::WriteAccess;

/// Why a vault can't be re-keyed as asked. Nothing is planned.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum VaultRekeyRefused {
    /// The account keys given aren't the ones that enrolled this device.
    #[error("the account keys aren't the ones that enrolled this device")]
    NotTheAccount,
    /// This device isn't a current device of the account.
    #[error("this device isn't a current device of the account")]
    NotCurrent,
    /// The account doesn't index the vault on the document this device moves
    /// it from: a re-key this device hasn't taken up, or a vault the account
    /// doesn't index.
    #[error("the vault isn't indexed on the document this device holds it on")]
    NotIndexedHere,
    /// The account indexes the vault being put back: it is re-keyed, or its
    /// re-key taken up, instead.
    #[error("the account indexes the vault already")]
    AlreadyIndexed,
    /// The backup key given doesn't show that the recovery code signed the
    /// last replacement of the account's keys, so a lost device may have, and
    /// chosen which devices the account has: a vault isn't put back for them.
    #[error("the recovery code didn't sign the account's last replacement")]
    NotReplacedByCode,
    /// The account indexes the most vaults it may.
    #[error(transparent)]
    Full(#[from] AccountFull),
    /// The keyfile key the vault opens with here isn't the one the account
    /// committed to for the vault's current epoch.
    #[error("the vault's keyfile key isn't the one the account committed to")]
    KeyfileDiffers,
    /// The master password given isn't the vault's current one in the
    /// account.
    #[error("the vault's password isn't the account's current one")]
    PasswordDiffers,
    /// This device isn't among the members chosen: whoever re-keys a vault
    /// stays a member of it.
    #[error("this device isn't among the members chosen")]
    LeavesItselfOut,
    /// A member chosen isn't a current device of the account.
    #[error("a member chosen isn't a current device of the account")]
    MemberNotCurrent(DeviceId),
    /// The new document is one the vault is on or left, or its ticket isn't
    /// its write ticket.
    #[error("the new document isn't a new one with its write ticket")]
    NotANewDocument,
    /// The new keyfile key is the one the vault opens with now: whoever has
    /// it would open the vault at the new epoch too.
    #[error("the new keyfile is the vault's present one")]
    SameKeyfile,
    /// The vault's epoch is already the highest there is (only the account
    /// identity key can sign one there): take it out of the account and add
    /// it again.
    #[error("the vault's epoch can't go any higher")]
    EpochExhausted,
    #[error(transparent)]
    Seal(#[from] SealSecretsError),
}

/// The records that re-key `vault`, by this device (`me`, vault key
/// `vault_key`), as read in `view`, in the order to write them: a switch
/// intent for each member whose latest one says it shouldn't sync the vault,
/// or it would never be offered what it is sealed; the vault's secrets at its
/// next epoch sealed to each member, this device's own after the others'; its
/// password there; and last the epoch, signed by `account`, which is what
/// moves the vault.
///
/// `vault.factors` must be newly minted for each call
/// ([`keys_pairing::vault_seal::VaultFactors::mint`]), a call repeated after a
/// failure included. One used before may be held by a device this re-key
/// leaves out: one left out since, or one sealed it by the call that failed.
/// Nothing here can tell.
///
/// `write_access` reads a ticket: what it gives, if it is a write ticket.
///
/// Cut short before the epoch is in, nothing has moved, and asking again
/// plans another new document above it. A device's seals to one member share
/// a slot, though, so once this device's own is in, the one it replaces is
/// gone, and with it the move keys of the documents the vault left before
/// (unless another device sealed it them): the next re-key then proves its
/// move from the vault's present document alone. The epoch is written
/// straight after for that reason. The present password's record isn't, being in
/// this device's other slot, but its key goes with the seal: unless another
/// device sealed it that, this device is no member at the present epoch until
/// the re-key is asked again. In the same way a member that hasn't
/// taken up the present epoch yet, and was sealed it by this device alone,
/// has nothing for it until the re-key is asked again. Once the epoch is in, the re-key is done: this
/// device takes it up as every member does, from the secrets sealed to it,
/// so there is nothing else to keep.
///
/// # Errors
/// [`VaultRekeyRefused`].
pub fn plan_vault_rekey(
    view: &FleetView,
    account: &AccountKeys,
    me: &DeviceEnrolment,
    vault_key: &DeviceVaultKey,
    vault: &RekeyedVault<'_>,
    write_access: impl Fn(&[u8]) -> Option<WriteAccess>,
) -> Result<Vec<FleetRecord>, VaultRekeyRefused> {
    check_account(view, account, me)?;
    let me_id = me.device_id();
    let current = view
        .vaults
        .iter()
        .find(|v| v.vault_id == vault.vault_id && v.doc_id == vault.from.access.doc_id)
        .ok_or(VaultRekeyRefused::NotIndexedHere)?;
    if !current.commits_to(vault.from.keyfile_key) {
        return Err(VaultRekeyRefused::KeyfileDiffers);
    }
    // Where no record opens, there is nothing to check the password against.
    if current
        .factors_by_sealer(&view.devices, me_id, vault_key, vault.from.access)
        .next()
        .and_then(|(_, factors)| current.open_password(&factors.password_key))
        .is_some_and(|password| *password.password != *vault.password)
    {
        return Err(VaultRekeyRefused::PasswordDiffers);
    }
    if current.claims_moved_from(&vault.doc_id) {
        return Err(VaultRekeyRefused::NotANewDocument);
    }
    let next = next_epoch(view, current).ok_or(VaultRekeyRefused::EpochExhausted)?;
    let mut left = vec![LeftDocument::from(&vault.from)];
    left.extend(current.left_documents(&view.devices, &me_id, vault_key));
    left.truncate(super::MAX_MOVE_PROOFS);
    let slot = current
        .password_slot_of(&me_id)
        .map_or(PasswordSlot::A, PasswordSlot::other);
    let moved = move_vault(view, account, me, vault, write_access, next, &left, slot)?;
    let switched_on = vault
        .members
        .iter()
        .filter(|member| current.switched_off_for(member))
        .map(|member| {
            FleetRecord::SwitchIntent(SwitchIntent {
                vault_id: vault.vault_id,
                device_id: *member,
                on: true,
            })
        });
    Ok(switched_on.chain(moved).collect())
}

/// The records that put `vault`, which the account doesn't index, back into
/// it, by this device (`me`), as read in `view`, in the order to write them:
/// the vault's secrets at its first epoch there sealed to each member, this
/// device's own after the others'; its password; and last the epoch, signed
/// by `account` and proven from the document this device holds the vault on.
///
/// The account has nothing to check the vault's keyfile against, so a device
/// that holds it under another one finds the move unproven. `view` must have
/// missed nothing: an epoch it missed would be another re-key of the vault,
/// made at once with this one.
///
/// `backup_key` is the account's as this device keeps it: a vault is put back
/// only where it shows that the recovery code signed the last replacement of
/// the account's keys ([`BackupKeyRecord::replaced_by_code`]), so that whoever
/// had the code chose the devices it is sealed to.
///
/// `vault.factors` and `write_access` are as for [`plan_vault_rekey`]. Cut
/// short before the epoch is in, nothing has moved: ask again.
///
/// # Errors
/// [`VaultRekeyRefused`].
pub fn plan_vault_put_back(
    view: &FleetView,
    account: &AccountKeys,
    backup_key: &BackupKeyRecord,
    me: &DeviceEnrolment,
    vault: &RekeyedVault<'_>,
    write_access: impl Fn(&[u8]) -> Option<WriteAccess>,
) -> Result<Vec<FleetRecord>, VaultRekeyRefused> {
    check_account(view, account, me)?;
    if view.vaults.iter().any(|v| v.vault_id == vault.vault_id) {
        return Err(VaultRekeyRefused::AlreadyIndexed);
    }
    if !backup_key.replaced_by_code(account) {
        return Err(VaultRekeyRefused::NotReplacedByCode);
    }
    view.room_for_vault()?;
    move_vault(
        view,
        account,
        me,
        vault,
        write_access,
        FIRST_VAULT_EPOCH,
        &[LeftDocument::from(&vault.from)],
        PasswordSlot::A,
    )
}

/// Refuses keys that aren't the account's, or a device that isn't one of its
/// current ones.
fn check_account(
    view: &FleetView,
    account: &AccountKeys,
    me: &DeviceEnrolment,
) -> Result<(), VaultRekeyRefused> {
    if DeviceEnrolment::open(&me.to_bytes(), &account.identity_public_key()).is_err() {
        return Err(VaultRekeyRefused::NotTheAccount);
    }
    if !is_current(view, me) {
        return Err(VaultRekeyRefused::NotCurrent);
    }
    Ok(())
}

/// The records that move `vault` to its new document at the epoch `next`,
/// proven from each of `left`: sealed to each member chosen, this device
/// (`me`) last, with its password in this device's slot `slot`.
#[allow(clippy::too_many_arguments)]
fn move_vault(
    view: &FleetView,
    account: &AccountKeys,
    me: &DeviceEnrolment,
    vault: &RekeyedVault<'_>,
    write_access: impl Fn(&[u8]) -> Option<WriteAccess>,
    next: u64,
    left: &[LeftDocument],
    slot: PasswordSlot,
) -> Result<Vec<FleetRecord>, VaultRekeyRefused> {
    let me_id = me.device_id();
    let access = write_access(vault.ticket)
        .filter(|access| access.doc_id == vault.doc_id)
        .filter(|access| access.doc_id != vault.from.access.doc_id)
        .ok_or(VaultRekeyRefused::NotANewDocument)?;
    if *vault.factors.keyfile_key == *vault.from.keyfile_key {
        return Err(VaultRekeyRefused::SameKeyfile);
    }
    if !vault.members.contains(&me_id) {
        return Err(VaultRekeyRefused::LeavesItselfOut);
    }
    let others = vault.members.iter().filter(|member| **member != me_id);
    let members = others
        .chain(std::iter::once(&me_id))
        .map(|member| {
            view.devices
                .iter()
                .map(|device| &device.enrolment)
                .find(|enrolment| enrolment.device_id() == *member)
                .ok_or(VaultRekeyRefused::MemberNotCurrent(*member))
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(moved_epoch(
        account, &me_id, vault, &access, next, left, &members, slot,
    )?)
}
