//! Changing the master password of a vault the account's devices share, and
//! a device following a change another made ([`super::password`]).
//!
//! **A change is one record**: the next version of the vault's password, in
//! the changing device's own word. The vault stays on its document, at its
//! epoch, under its keyfile, and nobody is sealed anything, so exactly the
//! devices that have the vault get the new password.
//!
//! **A device writes a version before its file changes to it**, whether it
//! made the change or follows one. Its own word then never says less than its
//! file, and it takes that word along to each new fleet document
//! ([`super::carry_over`]), so it can't meet an older version there and
//! change its file back. Both are [`plan_password_change`]: following is
//! asking for the password the vault has already. What a change cut short
//! leaves is a file that opens with the password before, on a device whose
//! word has the new one, and [`current_password`] says so.
//!
//! **Two changes at once** make two records of one version, and every device
//! takes the same one ([`super::PasswordVersion`]), the device that made the
//! other included.
//!
//! Pure, like the other planners.

use keys_pairing::DeviceVaultKey;
use keys_pairing::vault_seal::PasswordKey;
use zeroize::Zeroizing;

use super::index::{HeldVault, is_current};
use super::password::{PasswordSlot, PasswordVersion, VaultPassword};
use super::read::{FleetVault, FleetView, OpenedPassword};
use super::record::{DeviceId, FleetRecord};
use super::secrets::SealSecretsError;
use crate::DeviceEnrolment;
use crate::ticket::WriteAccess;

/// Why a vault's password can't be changed, or its current one given.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PasswordRefused {
    /// This device isn't a current device of the account.
    #[error("this device isn't a current device of the account")]
    NotCurrent,
    /// The account doesn't index the vault on the document this device holds
    /// it on.
    #[error("the vault isn't indexed on the document this device holds it on")]
    NotIndexedHere,
    /// The keyfile key the vault opens with here isn't the one the account
    /// committed to for its current epoch.
    #[error("the vault's keyfile key isn't the one the account committed to")]
    KeyfileDiffers,
    /// No member has sealed this device the key the password is sealed under.
    #[error("the vault hasn't been switched on for this device")]
    NotSwitchedOn,
    /// No record of the password that opens has reached this device.
    #[error("the vault's password hasn't reached this device yet")]
    PasswordUnread,
    /// The vault opens here with a password that is neither the account's
    /// current one nor the one asked for: follow the change first.
    #[error("the vault's password isn't the account's current one")]
    PasswordDiffers,
    /// The password is at the highest version there is, which only a member
    /// can bring about: a re-key starts the count again.
    #[error("the password's version can't go any higher")]
    VersionsExhausted,
    #[error(transparent)]
    Seal(#[from] SealSecretsError),
}

/// A vault's password in the account, as this device reads it. No `Debug`: it
/// is secret.
pub struct CurrentPassword {
    /// The password, if the vault opens with another here.
    pub password: Option<Zeroizing<Vec<u8>>>,
    /// The devices whose own word has it, in ascending order of id. Another
    /// device alone made the change; of several, nothing says which. With
    /// this device among them, and another password here, either a change was
    /// cut short here, or the file's password was changed since by something
    /// that doesn't sync.
    pub had_by: Vec<DeviceId>,
}

/// The records that change the password of `vault`, which this device (`me`,
/// vault key `vault_key`) holds, to `new_password`, as read in `view`: the
/// next version of it, in this device's own word. Where it is the vault's
/// password already (another device's change followed, or one asked again
/// after its answer was lost), the same version, or none if this device's word
/// has it.
///
/// `vault.password`, what the vault opens with here, must be the account's
/// current password, or already be `new_password`: a password changed by
/// something that doesn't sync, which the user passes on.
///
/// # Errors
/// [`PasswordRefused`].
pub fn plan_password_change(
    view: &FleetView,
    me: &DeviceEnrolment,
    vault_key: &DeviceVaultKey,
    vault: &HeldVault<'_>,
    new_password: &[u8],
    write_access: impl Fn(&[u8]) -> Option<WriteAccess>,
) -> Result<Vec<FleetRecord>, PasswordRefused> {
    let (indexed, key, current) = opened(view, me, vault_key, vault, write_access)?;
    let me_id = me.device_id();
    let version = if *current.password == *new_password {
        if (indexed.has_password(&key, &current)).contains(&me_id) {
            return Ok(Vec::new());
        }
        current.version
    } else if *current.password == *vault.password || *vault.password == *new_password {
        (current.version.next()?).ok_or(PasswordRefused::VersionsExhausted)?
    } else {
        return Err(PasswordRefused::PasswordDiffers);
    };
    let record = own_password(indexed, &me_id, &key, version, new_password)?;
    Ok(vec![record])
}

/// The current password of `vault`, which this device (`me`, vault key
/// `vault_key`) holds, as read in `view`.
///
/// # Errors
/// [`PasswordRefused`].
pub fn current_password(
    view: &FleetView,
    me: &DeviceEnrolment,
    vault_key: &DeviceVaultKey,
    vault: &HeldVault<'_>,
    write_access: impl Fn(&[u8]) -> Option<WriteAccess>,
) -> Result<CurrentPassword, PasswordRefused> {
    let (indexed, key, current) = opened(view, me, vault_key, vault, write_access)?;
    Ok(CurrentPassword {
        had_by: indexed.has_password(&key, &current),
        password: (*current.password != *vault.password).then_some(current.password),
    })
}

/// `held` as `view` indexes it, the key its password is sealed under, and the
/// password.
fn opened<'v>(
    view: &'v FleetView,
    me: &DeviceEnrolment,
    vault_key: &DeviceVaultKey,
    held: &HeldVault<'_>,
    write_access: impl Fn(&[u8]) -> Option<WriteAccess>,
) -> Result<(&'v FleetVault, PasswordKey, OpenedPassword), PasswordRefused> {
    if !is_current(view, me) {
        return Err(PasswordRefused::NotCurrent);
    }
    let (vault, access) = view
        .vaults
        .iter()
        .find(|vault| vault.vault_id == held.vault_id)
        .and_then(|vault| Some((vault, vault.access(held.ticket, &write_access)?)))
        .ok_or(PasswordRefused::NotIndexedHere)?;
    if !vault.commits_to(held.keyfile_key) {
        return Err(PasswordRefused::KeyfileDiffers);
    }
    let (_, factors) = vault
        .factors_by_sealer(&view.devices, me.device_id(), vault_key, &access)
        .next()
        .ok_or(PasswordRefused::NotSwitchedOn)?;
    let current = vault
        .open_password(&factors.password_key)
        .ok_or(PasswordRefused::PasswordUnread)?;
    Ok((vault, factors.password_key, current))
}

/// `password`, version `version` of `vault`'s at its epoch, in `writer`'s own
/// word: over the one it has there, if it has one.
pub(super) fn own_password(
    vault: &FleetVault,
    writer: &DeviceId,
    key: &PasswordKey,
    version: PasswordVersion,
    password: &[u8],
) -> Result<FleetRecord, SealSecretsError> {
    let slot = vault.password_slot_of(writer).unwrap_or(PasswordSlot::A);
    let sealed = VaultPassword::seal(writer, &vault.binding(), slot, version, key, password)?;
    Ok(FleetRecord::VaultPassword(Box::new(sealed)))
}
