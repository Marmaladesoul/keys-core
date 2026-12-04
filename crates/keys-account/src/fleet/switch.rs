//! Switching an indexed vault on for another of the account's devices.
//!
//! **Switching on** ([`plan_switch_on`]) is a device that holds a vault
//! sealing the vault's secrets at its current epoch (the epoch document's
//! write ticket and the keyfile's key) to another current device the user
//! chose. From then on that device is a member: it can take the vault up
//! ([`switched_on`] lists it there), and a removal of it re-keys the vault.
//!
//! Sealing to a device gives it the vault, so the member is the user's
//! choice of that device, named by its device id as the client knows it
//! from outside the fleet: never the member list, a member's state or
//! holdings, a name or device details (the rule, "Whom to seal to", is in
//! KNOWN-SECURITY-LIMITATIONS.md §5). The planner checks only that the
//! choice is a current device other than this one.
//!
//! The device switching it on must hold the vault as the account indexes
//! it: a ticket for the epoch's document, and a keyfile key that agrees
//! with every one sealed to it there, its own seal among them (it has
//! taken its part, [`super::plan_take_part`]). So it hands on exactly what
//! the account's members already hold.
//!
//! A device whose own holding at the current epoch says it let the vault
//! go isn't switched on again from here: the seal it was given before it
//! let go still stands at that epoch, so a new one would read the same to
//! it as the old, and it would have no way to tell the user's new choice
//! from the one it already acted on.
//!
//! Pure, like the index planners: it plans the record for this device to
//! write from the read it is given.

use keys_pairing::DeviceVaultKey;

use super::index::{is_current, keys_sealed_to};
use super::read::FleetView;
use super::record::{DeviceId, FleetRecord, VaultId};
use super::removal::HeldVault;
use super::secrets::{SealSecretsError, VaultSecrets};
use crate::DeviceEnrolment;
use crate::statement::DOC_ID_BYTES;

/// Why a vault can't be switched on for a device as asked.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SwitchRefused {
    /// This device isn't a current device of the account.
    #[error("this device isn't a current device of the account")]
    NotCurrent,
    /// The device named is this one: a device switches a vault on for
    /// itself by taking its part, not by sealing to itself here.
    #[error("the device named is this one")]
    ThisDevice,
    /// The device named isn't a current device of the account.
    #[error("the device named isn't a current device of the account")]
    MemberNotCurrent,
    /// The device named says it let the vault go at its current epoch; it
    /// switches the vault back on itself.
    #[error("the device named let the vault go")]
    MemberReleased,
    /// The account doesn't index the vault on the document this device's
    /// ticket is for: a re-key this device hasn't taken up, or a vault the
    /// account doesn't index.
    #[error("the vault isn't indexed on the document this device holds it on")]
    NotIndexedHere,
    /// Nothing sealed to this device at the vault's current epoch opens
    /// here: it hasn't taken its part yet.
    #[error("this device isn't a member of the vault at its current epoch")]
    NotMemberHere,
    /// A keyfile key sealed to this device at the vault's current epoch
    /// differs from the one the vault opens with here.
    #[error("a keyfile key sealed to this device differs")]
    KeyfileDiffers,
    #[error(transparent)]
    Seal(#[from] SealSecretsError),
}

/// What switching a vault on for a device takes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SwitchOn {
    /// This device's seal of the vault's secrets for the member, to write.
    Seal(Box<FleetRecord>),
    /// A record of this device's sealing the member the vault's secrets at
    /// its current epoch is there already (the sealer can't open it to
    /// check): there is nothing to write.
    AlreadySealed,
}

/// Switching `held` on for `member`, by this device (`me`, vault key
/// `vault_key`), as read in `view`. `write_document` reads a ticket: the
/// document it gives write access to, if any.
///
/// # Errors
/// [`SwitchRefused`].
pub fn plan_switch_on(
    view: &FleetView,
    me: &DeviceEnrolment,
    vault_key: &DeviceVaultKey,
    held: &HeldVault<'_>,
    member: &DeviceId,
    write_document: impl Fn(&[u8]) -> Option<[u8; DOC_ID_BYTES]>,
) -> Result<SwitchOn, SwitchRefused> {
    if !is_current(view, me) {
        return Err(SwitchRefused::NotCurrent);
    }
    let me_id = me.device_id();
    if *member == me_id {
        return Err(SwitchRefused::ThisDevice);
    }
    let member_enrolment = view
        .devices
        .iter()
        .find(|device| device.enrolment.device_id() == *member)
        .ok_or(SwitchRefused::MemberNotCurrent)?
        .enrolment;
    let vault = view
        .vaults
        .iter()
        .find(|v| v.vault_id == held.vault_id)
        .filter(|v| write_document(held.ticket) == Some(v.doc_id))
        .ok_or(SwitchRefused::NotIndexedHere)?;
    let binding = vault.binding();
    let opened = keys_sealed_to(Some(vault), &view.devices, &binding, &me_id, vault_key);
    if !opened.iter().any(|(sealer, _)| *sealer == me_id) {
        return Err(SwitchRefused::NotMemberHere);
    }
    if opened.iter().any(|(_, key)| **key != *held.keyfile_key) {
        return Err(SwitchRefused::KeyfileDiffers);
    }
    if vault
        .current_holding(member)
        .is_some_and(|holding| holding.released)
    {
        return Err(SwitchRefused::MemberReleased);
    }
    let sealed_already = vault
        .members
        .iter()
        .filter(|m| m.device_id == *member)
        .flat_map(|m| &m.sealed)
        .any(|(sealer, _)| *sealer == me_id);
    if sealed_already {
        return Ok(SwitchOn::AlreadySealed);
    }
    Ok(SwitchOn::Seal(Box::new(FleetRecord::VaultSecrets(
        VaultSecrets::seal(
            me,
            vault_key,
            &binding,
            &member_enrolment,
            held.ticket,
            held.keyfile_key,
        )?,
    ))))
}

/// The vaults switched on for this device (`me`) as read in `view`: each
/// whose current epoch has secrets some current device sealed to it, unless
/// its own holding there says it let the vault go. Whether they open is
/// for taking the vault up to find; listing one opens nothing.
#[must_use]
pub fn switched_on(view: &FleetView, me: &DeviceId) -> Vec<VaultId> {
    view.vaults
        .iter()
        .filter(|vault| vault.members.iter().any(|m| m.device_id == *me))
        .filter(|vault| {
            vault
                .current_holding(me)
                .is_none_or(|holding| !holding.released)
        })
        .map(|vault| vault.vault_id)
        .collect()
}
