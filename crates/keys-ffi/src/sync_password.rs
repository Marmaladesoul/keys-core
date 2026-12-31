//! A synced vault's master password across the FFI ([`keys_sync::password`]).
//!
//! **Changing it.** The user chooses a new password for a vault that is open:
//!
//! 1. Keep the new password aside, where this device's own unlock can reach
//!    it. From the next step on the vault may already open with it on the
//!    other devices, so a stop here must not lose it.
//! 2. [`SyncService::change_password`]. Refused, nothing changed: let the one
//!    aside go. Failed otherwise, it may have landed: ask again.
//! 3. Change the vault file's password to it, and what
//!    [`crate::SyncVaultKeys`] gives.
//! 4. [`SyncService::take_part`], and let the one aside go. Refused as the
//!    account was read in part, [`SyncService::current_password`] says the
//!    two agree instead, here and after a re-key is taken up.
//!
//! **Following a change.** Call [`SyncService::current_password`] for each
//! vault as it is opened, after each change to the account's status while it
//! is open, and where [`SyncService::take_part`] lists it in
//! [`SyncTakenPart::password_differs`]. If the vault opens with another
//! password here than the account's, it gives the account's, and the devices
//! that have it:
//!
//! - **This device isn't among them:** another changed it. Do all four steps
//!   with the password given, and tell the user, naming the other device only
//!   where it alone has it.
//! - **This device is among them, and it is the one kept aside:** a change
//!   was cut short here. Go on from step 3.
//! - **This device is among them, and it isn't:** another app changed the
//!   file's password. Ask the user which to keep: that one, by step 2 with it
//!   as the new password, then step 4, or the account's, by all four steps.
//!
//! If it gives none, the two agree. One still aside then never reached the
//! account, unless a re-key asked with it is under way: let it go.
//!
//! **Nothing is published until the two are known to agree**, found each time
//! the vault is opened, by [`SyncService::take_part`] or
//! [`SyncService::current_password`]: ask after
//! [`SyncService::attach_engine`], which lets go of what was found before it
//! ([`crate::SyncPublishStatus::PasswordDiffers`] where they don't,
//! [`crate::SyncPublishStatus::WaitingForUnlock`] where nothing has said yet).
//!
//! **A shut vault is told nothing.** Both need [`crate::SyncVaultKeys`] to give
//! the password the vault opened with here until now. On unlocking with a
//! password that fails, a client that has the earlier one may ask
//! [`SyncService::current_password`] whether the one typed is the account's,
//! and never shows or fills in what it gives.
//!
//! **It is no way to take the vault from a device.** Every device that has the
//! vault gets the new password. To leave one out, re-key the vault
//! ([`SyncService::rekey_vault`]) or remove the device
//! ([`SyncService::remove_device`]), either of which can change the password
//! too: do step 1 first, and let the one aside go once the re-key is taken up.
//! Taking a re-key up ([`SyncService::rekeyed_factors`]), compare the password
//! it brings with one kept aside. The same: this device chose it. Another: the
//! re-key overtook this device's change, so tell the user which device's
//! password the vault now has ([`SyncService::rekey_offer`]).

// uniffi exports take owned arguments.
#![allow(clippy::needless_pass_by_value)]

use std::sync::Arc;

use keys_account::fleet::{PasswordRefused, SealSecretsError};
use keys_sync as ks;
use zeroize::Zeroizing;

use crate::account::DeviceVaultKey;
use crate::sync_service::{SyncService, SyncVerbError, vault_id};

/// Why a vault's password can't be changed, or its current one given; nothing
/// was written.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum SyncPasswordRefused {
    /// This device isn't a current device of the account.
    NotCurrent,
    /// The account doesn't index the vault, by the id the list names it by,
    /// on the document this device syncs it on: index it, or take its re-key
    /// up, first.
    NotIndexedHere,
    /// The keyfile the vault opens with here isn't the one its epoch was made
    /// with.
    KeyfileDiffers,
    /// No member has switched the vault on for this device
    /// ([`crate::SyncTakenPart::not_switched_on`]).
    NotSwitchedOn,
    /// The vault's password hasn't reached this device yet: ask again after
    /// the account is next read.
    PasswordUnread,
    /// The vault opens here with a password that is neither the account's
    /// current one nor the new one: follow the change first
    /// ([`SyncService::current_password`]).
    PasswordDiffers,
    /// The new password is longer than [`crate::max_vault_password_bytes`].
    PasswordTooLong,
    /// The password can't be changed again without a re-key
    /// ([`SyncService::rekey_vault`]).
    VersionsExhausted,
}

/// A vault's password in the account ([`SyncService::current_password`]). No
/// `Debug`: it is secret.
#[derive(uniffi::Record)]
pub struct SyncCurrentPassword {
    /// The password, if the vault opens with another here.
    pub password: Option<Vec<u8>>,
    /// The ids of the devices that have it, in ascending order.
    pub had_by: Vec<Vec<u8>>,
}

impl From<ks::PasswordError> for SyncVerbError {
    fn from(error: ks::PasswordError) -> Self {
        use PasswordRefused as P;
        use SyncPasswordRefused as R;
        let refused = match error {
            ks::PasswordError::Verb(error) => return error.into(),
            ks::PasswordError::Refused(refused) => refused,
        };
        let reason = match refused {
            P::NotCurrent => R::NotCurrent,
            P::NotIndexedHere => R::NotIndexedHere,
            P::KeyfileDiffers => R::KeyfileDiffers,
            P::NotSwitchedOn => R::NotSwitchedOn,
            P::PasswordUnread => R::PasswordUnread,
            P::PasswordDiffers => R::PasswordDiffers,
            P::VersionsExhausted => R::VersionsExhausted,
            P::Seal(SealSecretsError::PasswordTooLong) => R::PasswordTooLong,
            P::Seal(_) => return Self::Unsealable,
        };
        Self::PasswordRefused { reason }
    }
}

#[uniffi::export(async_runtime = "tokio")]
impl SyncService {
    /// Changes the master password of the vault `vault_id` to `new_password`
    /// for every device of the account that has it (step 2 above). Only the
    /// account hears of it: the vault file is the client's to change after.
    /// `my_key` is this device's vault key (a user-present act).
    ///
    /// Asked again after an answer was lost, it writes nothing if the change
    /// landed. Two devices changing it at once both succeed; one password
    /// wins, and [`Self::current_password`] tells the other device.
    ///
    /// # Errors
    /// [`SyncVerbError::PasswordRefused`] with the reason (nothing written);
    /// else as for [`Self::switch_on`] ([`SyncVerbError::KeyUnavailable`] for
    /// a vault that is shut).
    pub async fn change_password(
        &self,
        vault_id: String,
        new_password: Vec<u8>,
        my_key: Arc<DeviceVaultKey>,
    ) -> Result<(), SyncVerbError> {
        let new_password = Zeroizing::new(new_password);
        let request = ks::ChangePassword {
            vault: self::vault_id(vault_id)?,
            vault_key: my_key.shared(),
            new_password,
        };
        Ok(self.inner.change_password(request).await?)
    }

    /// The account's current password of the vault `vault_id`, where it isn't
    /// the one the vault opens with here, and which devices have it. It
    /// writes nothing, and unlike [`Self::take_part`] it answers from a read
    /// of the account that missed entries, so a device that is away can't
    /// keep this one from publishing.
    ///
    /// # Errors
    /// As for [`Self::change_password`].
    pub async fn current_password(
        &self,
        vault_id: String,
        my_key: Arc<DeviceVaultKey>,
    ) -> Result<SyncCurrentPassword, SyncVerbError> {
        let vault = self::vault_id(vault_id)?;
        let current = self.inner.current_password(vault, my_key.shared()).await?;
        Ok(SyncCurrentPassword {
            password: current.password.map(|password| password.to_vec()),
            had_by: (current.had_by.iter())
                .map(|device| device.as_bytes().to_vec())
                .collect(),
        })
    }
}
