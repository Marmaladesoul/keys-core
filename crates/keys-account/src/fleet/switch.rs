//! Switching an indexed vault on or off for one of the account's devices.
//!
//! **Switching on** ([`plan_switch_on`]) is a device that holds a vault
//! sealing the vault's secrets at its current epoch (the epoch document's
//! write ticket and the keyfile's key) to another current device the user
//! chose, and saying that device should sync it (a switch intent,
//! [`super::SwitchIntent`]). From then on that device is a member: it can
//! take the vault up ([`switched_on`] lists it there), and a removal of it
//! re-keys the vault.
//!
//! **A switch intent alone** ([`plan_switch_intent`]) is any current
//! device's word that a device should, or shouldn't, sync a vault: the
//! user's desired state, which the device converges on when it next reads
//! the fleet document. On, it gives nothing: it only brings back a seal
//! that already stands at the current epoch, for a device that let the
//! vault go. Off, the device lets the vault go when its own guard allows
//! ([`super::FleetVault::switched_off_copies`]), and the writer refuses one that
//! would leave no device holding the vault
//! ([`super::FleetVault::leaves_a_holder`]).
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
//! A device that let the vault go is switched on again by the intent: the
//! seal it was given before still stands at that epoch, and the intent,
//! later than its own switch-off, tells the user's new choice from the one
//! it already acted on.
//!
//! Pure, like the index planners: they plan the records for this device to
//! write from the read they are given.

use keys_pairing::DeviceVaultKey;

use super::index::{committed_sealers, is_current};
use super::intent::SwitchIntent;
use super::read::FleetView;
use super::record::{DeviceId, FleetRecord, VaultId, move_keys};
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
    /// The account doesn't index the vault on the document this device's
    /// ticket is for: a re-key this device hasn't taken up, or a vault the
    /// account doesn't index.
    #[error("the vault isn't indexed on the document this device holds it on")]
    NotIndexedHere,
    /// This device's own seal to itself at the vault's current epoch
    /// doesn't open here as the key the account committed to: it hasn't
    /// taken its part yet.
    #[error("this device isn't a member of the vault at its current epoch")]
    NotMemberHere,
    /// The keyfile key the vault opens with here isn't the one the account
    /// committed to for the vault's current epoch.
    #[error("the vault's keyfile key isn't the one the account committed to")]
    KeyfileDiffers,
    #[error(transparent)]
    Seal(#[from] SealSecretsError),
}

/// What switching a vault on for a device takes: the records to write.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SwitchOn {
    /// This device's seal of the vault's secrets for the member; none where
    /// a record of this device's sealing it the secrets at the vault's
    /// current epoch is there already (the sealer can't open it to check).
    pub seal: Option<Box<FleetRecord>>,
    /// The switch intent saying the member should sync the vault.
    pub intent: FleetRecord,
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
        .enrolment
        .clone();
    let vault = view
        .vaults
        .iter()
        .find(|v| v.vault_id == held.vault_id)
        .filter(|v| write_document(held.ticket) == Some(v.doc_id))
        .ok_or(SwitchRefused::NotIndexedHere)?;
    let binding = vault.binding();
    let commitment = &vault.keyfile_commitment;
    let sealers = committed_sealers(
        Some(vault),
        &view.devices,
        &binding,
        commitment,
        &me_id,
        vault_key,
    );
    if !sealers.contains(&me_id) {
        return Err(SwitchRefused::NotMemberHere);
    }
    // Sealing to another device only ever passes on the committed key.
    if !binding.commits_to(held.keyfile_key, commitment) {
        return Err(SwitchRefused::KeyfileDiffers);
    }
    let sealed_already = vault
        .members
        .iter()
        .filter(|m| m.device_id == *member)
        .flat_map(|m| &m.sealed)
        .any(|(sealer, _)| *sealer == me_id);
    let seal = if sealed_already {
        None
    } else {
        Some(Box::new(FleetRecord::VaultSecrets(VaultSecrets::seal(
            &me_id,
            &binding,
            commitment,
            &member_enrolment,
            held.ticket,
            held.keyfile_key,
            &move_keys(&vault.left_documents(&view.devices, &me_id, vault_key)),
        )?)))
    };
    Ok(SwitchOn {
        seal,
        intent: FleetRecord::SwitchIntent(SwitchIntent {
            vault_id: vault.vault_id,
            device_id: *member,
            on: true,
        }),
    })
}

/// Why a switch intent can't be written as asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SwitchIntentRefused {
    /// This device isn't a current device of the account.
    #[error("this device isn't a current device of the account")]
    NotCurrent,
    /// The device named isn't a current device of the account.
    #[error("the device named isn't a current device of the account")]
    DeviceNotCurrent,
    /// The account doesn't index the vault.
    #[error("the account doesn't index the vault")]
    NotIndexed,
    /// On, for a device no current device sealed the vault's secrets to at
    /// its current epoch: an intent gives nothing, so a holder switches it
    /// on ([`plan_switch_on`]).
    #[error("the device named isn't a member of the vault at its current epoch")]
    NotMember,
    /// Off, where it would leave no device holding the vault's current
    /// copy, counting switch-offs already written as carried out.
    #[error("switching the vault off there would leave no device holding it")]
    WouldLeaveNoHolder,
    /// Off, for this device itself while it syncs the vault: it switches
    /// the vault off for itself by letting it go, which writes its
    /// switch-off with its release. Syncing none of it (a switch-on it never
    /// took up), it may write one, declining the vault. A holding it never
    /// released (a vault dropped without a release, or one a re-key left
    /// it out of) still counts as syncing, so such an offer is declined
    /// from another device.
    #[error("this device switches a vault off for itself by letting it go")]
    ThisDevice,
}

/// The switch intent saying whether `device` (this one or another) should
/// sync `vault_id`, written by this device (`me`), as read in `view`.
///
/// # Errors
/// [`SwitchIntentRefused`].
pub fn plan_switch_intent(
    view: &FleetView,
    me: &DeviceEnrolment,
    vault_id: &VaultId,
    device: &DeviceId,
    on: bool,
) -> Result<FleetRecord, SwitchIntentRefused> {
    if !is_current(view, me) {
        return Err(SwitchIntentRefused::NotCurrent);
    }
    if !view
        .devices
        .iter()
        .any(|current| current.enrolment.device_id() == *device)
    {
        return Err(SwitchIntentRefused::DeviceNotCurrent);
    }
    let vault = view
        .vaults
        .iter()
        .find(|v| v.vault_id == *vault_id)
        .ok_or(SwitchIntentRefused::NotIndexed)?;
    if on && !vault.members.iter().any(|m| m.device_id == *device) {
        return Err(SwitchIntentRefused::NotMember);
    }
    if !on && *device == me.device_id() {
        // Declining a vault it doesn't sync strands no copy.
        if vault.syncs(device) {
            return Err(SwitchIntentRefused::ThisDevice);
        }
    } else if !on && !vault.leaves_a_holder(device) {
        return Err(SwitchIntentRefused::WouldLeaveNoHolder);
    }
    Ok(FleetRecord::SwitchIntent(SwitchIntent {
        vault_id: *vault_id,
        device_id: *device,
        on,
    }))
}

/// The vaults switched on for this device (`me`) as read in `view`: each
/// whose current epoch has secrets some current device sealed to it, as
/// the latest switch intent for it says, or, where none has been written,
/// unless its own holding there says it let the vault go. Whether they
/// open is for taking the vault up to find; listing one opens nothing.
#[must_use]
pub fn switched_on(view: &FleetView, me: &DeviceId) -> Vec<VaultId> {
    view.vaults
        .iter()
        .filter(|vault| vault.members.iter().any(|m| m.device_id == *me))
        .filter(|vault| match vault.switch_of(me) {
            Some(switch) => switch.on,
            None => vault
                .current_holding(me)
                .is_none_or(|holding| !holding.released),
        })
        .map(|vault| vault.vault_id)
        .collect()
}
