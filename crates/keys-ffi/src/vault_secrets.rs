//! A vault's secrets for a member device: sealing them for a member, and a
//! member opening its own from a fleet read.
//!
//! A device that holds a vault writes each device the user chose its
//! secrets at the vault's current epoch, as a fleet read has it
//! ([`FleetVaultSecrets::seal_for`], then
//! [`FleetRecordInput::VaultSecrets`]). Creating a vault with its first
//! members (write the epoch and this device's own secrets
//! ([`crate::PairingAccountKeys::sign_vault_epoch`]), read, seal) and
//! switching a vault onto a device are both that. A member opens them from what it reads
//! ([`FleetVaultSecrets`]): the ticket with
//! its relay key, so it can join the vault document while locked, and the
//! keyfile key and the vault's master password with its vault key, behind
//! the app's unlock.
//!
//! The keyfile travels as its key: the 32 bytes the keyfile reduces to
//! ([`keepass_core::keyfile_hash`]). A member stores what it opens as the
//! vault's keyfile, verbatim: a raw 32-byte keyfile is its own key, so the
//! vault opens with the same composite key whatever the original keyfile's
//! format. The password travels in a record of its own, sealed under a key
//! the member's secrets carry, which never leaves the core.
//!
//! [`FleetRecordInput::VaultSecrets`]: crate::fleet::FleetRecordInput::VaultSecrets

// uniffi exports take owned arguments.
#![allow(clippy::needless_pass_by_value)]

use std::sync::Arc;

use keys_account::fleet::{
    FleetDevice, FleetRecord, FleetVault, HeldSecrets, KeyfileKeyRefused, MAX_VAULT_PASSWORD_BYTES,
    OpenedSecrets, SealSecretsError, VaultSecrets,
};
use keys_pairing::vault_seal::{KEYFILE_KEY_BYTES, PasswordKey, VaultFactors, VaultSealError};
use zeroize::Zeroizing;

use crate::account::{AccountFfiError, DeviceSyncKeys, DeviceVaultKey, id32};
use crate::fleet::vault_id;
use crate::removal::{keyfile_key, write_access};

/// The longest master password an account can send its devices, in bytes of
/// UTF-8. A vault with a longer one can't be indexed or re-keyed: say so
/// where the user chooses it.
#[uniffi::export]
#[must_use]
pub fn max_vault_password_bytes() -> u64 {
    MAX_VAULT_PASSWORD_BYTES as u64
}

/// The factors of a new epoch under `keyfile` (its file contents), with a
/// password key made here.
pub(crate) fn new_factors(keyfile: &[u8]) -> Result<VaultFactors, AccountFfiError> {
    Ok(VaultFactors {
        keyfile_key: keyfile_key(keyfile)?,
        password_key: PasswordKey::mint().map_err(|_| AccountFfiError::Random)?,
    })
}

impl From<SealSecretsError> for AccountFfiError {
    fn from(error: SealSecretsError) -> Self {
        match error {
            SealSecretsError::Ticket => Self::VaultTicketInvalid,
            SealSecretsError::NotCommitted => Self::KeyfileNotCommitted,
            SealSecretsError::PasswordTooLong => Self::VaultPasswordTooLong,
            SealSecretsError::Seal(VaultSealError::Random) => Self::Random,
            SealSecretsError::Seal(VaultSealError::Seal) => Self::SealFailed,
        }
    }
}

/// What a fleet read holds of the account's vault secrets, for this device
/// to open its own.
#[derive(uniffi::Object)]
pub struct FleetVaultSecrets {
    devices: Vec<FleetDevice>,
    vaults: Vec<FleetVault>,
}

impl FleetVaultSecrets {
    pub(crate) fn new(devices: Vec<FleetDevice>, vaults: Vec<FleetVault>) -> Arc<Self> {
        Arc::new(Self { devices, vaults })
    }

    fn vault(&self, vault: &[u8]) -> Result<&FleetVault, AccountFfiError> {
        let id = vault_id(vault)?;
        self.vaults
            .iter()
            .find(|candidate| candidate.vault_id == id)
            .ok_or(AccountFfiError::VaultUnknown)
    }

    /// What this device (`me`, with vault key `my_key`) opens of the vault
    /// `vault_id`'s secrets.
    fn opened(
        &self,
        vault_id: &[u8],
        me: &DeviceSyncKeys,
        my_key: &DeviceVaultKey,
    ) -> Result<(&FleetVault, OpenedSecrets), AccountFfiError> {
        let vault = self.vault(vault_id)?;
        let opened = vault
            .open_secrets(&self.devices, &me.inner, my_key.inner(), write_access)
            .map_err(|KeyfileKeyRefused::NothingOpens| AccountFfiError::VaultSecretsNotOpened)?;
        Ok((vault, opened))
    }

    /// The current device with id `device`.
    fn device(&self, device: &[u8]) -> Result<&FleetDevice, AccountFfiError> {
        let id = id32(device)?;
        self.devices
            .iter()
            .find(|candidate| candidate.enrolment.device_id() == id)
            .ok_or(AccountFfiError::DeviceUnknown)
    }
}

#[uniffi::export]
impl FleetVaultSecrets {
    /// Vault `vault_id`'s secrets at its current epoch, as this read has it,
    /// sealed by this device (`me`, with vault key `my_key`) for `member` (a
    /// current device's id): the vault document's write `ticket`, and the
    /// keys sealed to this device there, which it opens again: only a member
    /// can seal another. Write the
    /// result as [`crate::fleet::FleetRecordInput::VaultSecrets`], from this
    /// device. It replaces this
    /// device's record for `member` at an earlier epoch, so seal from a
    /// fresh read.
    ///
    /// **Sealing gives `member` the vault.** Seal only to a device the user
    /// chose, by its device id as the client knows it from outside the fleet,
    /// never from anything the fleet says (members, states, holdings, records
    /// that seem to be this device's own, names, device details): the rule,
    /// "Whom to seal to", is in KNOWN-SECURITY-LIMITATIONS.md §5.
    ///
    /// The move keys of the documents the vault left aren't sealed with
    /// them ([`crate::SyncService::switch_on`] does), so a re-key made from
    /// this record alone proves its move from the vault's present document
    /// only.
    ///
    /// # Errors
    /// [`AccountFfiError::InvalidVaultIdLength`],
    /// [`AccountFfiError::InvalidKeyLength`];
    /// [`AccountFfiError::VaultUnknown`], [`AccountFfiError::DeviceUnknown`]
    /// if the vault, this device or the member isn't in this read;
    /// [`AccountFfiError::VaultTicketInvalid`] for a ticket that isn't a
    /// write ticket for the epoch's document, or is too long to seal;
    /// [`AccountFfiError::VaultSecretsNotOpened`] if this device isn't a
    /// member itself; [`AccountFfiError::Random`].
    pub fn seal_for(
        &self,
        vault_id: Vec<u8>,
        member: Vec<u8>,
        me: Arc<DeviceSyncKeys>,
        my_key: Arc<DeviceVaultKey>,
        ticket: Vec<u8>,
    ) -> Result<Vec<u8>, AccountFfiError> {
        let ticket = Zeroizing::new(ticket);
        let member = self.device(&member)?;
        let sealer = self.device(&me.device_id())?;
        let doc_id = self.vault(&vault_id)?.doc_id;
        let access = write_access(&ticket)
            .filter(|access| access.doc_id == doc_id)
            .ok_or(AccountFfiError::VaultTicketInvalid)?;
        let (vault, opened) = self.opened(&vault_id, &me, &my_key)?;
        let secrets = VaultSecrets::seal(
            &sealer.enrolment.device_id(),
            &vault.binding(),
            &vault.checks,
            &member.enrolment,
            &HeldSecrets {
                ticket: &ticket,
                doc_secret: &access.secret,
                factors: &opened.factors,
                move_keys: &[],
            },
        )?;
        Ok(FleetRecord::VaultSecrets(secrets).encode()?)
    }

    /// The write ticket for vault `vault_id`'s current document, sealed to
    /// this device `me`. Only a ticket that gives write access to the
    /// document the account signed for the vault's current epoch is taken.
    /// A secret: don't log it.
    ///
    /// # Errors
    /// [`AccountFfiError::InvalidVaultIdLength`], [`AccountFfiError::VaultUnknown`];
    /// [`AccountFfiError::VaultSecretsNotOpened`] if no current device's
    /// record of the vault's secrets at its current epoch opens for this
    /// device as a write ticket for that document: it isn't a member.
    pub fn open_ticket(
        &self,
        vault_id: Vec<u8>,
        me: Arc<DeviceSyncKeys>,
    ) -> Result<Vec<u8>, AccountFfiError> {
        self.vault(&vault_id)?
            .open_ticket(&self.devices, &me.inner, write_access)
            .map(|ticket| ticket.to_vec())
            .ok_or(AccountFfiError::VaultSecretsNotOpened)
    }

    /// The key of vault `vault_id`'s keyfile at its current epoch, sealed to
    /// this device (`me`, with vault key `my_key`): 32 bytes to store as the
    /// vault's keyfile. A secret: don't log it. Before storing it, check that
    /// it opens the vault, and never write it over a keyfile that does: a
    /// current device can seal a key of its own that opens here. A re-key's
    /// new keyfile doesn't open this device's copy until the copy is changed
    /// to it, so it isn't taken this way: see
    /// [`crate::SyncService::rekeyed_factors`].
    ///
    /// # Errors
    /// [`AccountFfiError::InvalidVaultIdLength`], [`AccountFfiError::VaultUnknown`];
    /// [`AccountFfiError::VaultSecretsNotOpened`] if no current device's
    /// record of the vault's secrets at its current epoch opens for this
    /// device: it isn't a member.
    pub fn open_keyfile_key(
        &self,
        vault_id: Vec<u8>,
        me: Arc<DeviceSyncKeys>,
        my_key: Arc<DeviceVaultKey>,
    ) -> Result<Vec<u8>, AccountFfiError> {
        let key: Zeroizing<[u8; KEYFILE_KEY_BYTES]> = self
            .vault(&vault_id)?
            .open_keyfile_key(&self.devices, &me.inner.device_id(), my_key.inner())
            .map_err(|KeyfileKeyRefused::NothingOpens| AccountFfiError::VaultSecretsNotOpened)?;
        Ok(key.to_vec())
    }

    /// Vault `vault_id`'s current master password, as UTF-8 bytes, for this
    /// device (`me`, with vault key `my_key`), or `None` while no record of
    /// it that opens is in this read. A secret: don't log it.
    ///
    /// For a removal's re-key, and only of a vault that is open here. Nothing
    /// here asks the user anything, so never open a vault with it, fill in a
    /// password with it or store it: a vault shut on this device takes its
    /// password from the user. A password is taken up only through
    /// [`crate::SyncService::switched_on_factors`],
    /// [`crate::SyncService::rekeyed_factors`] and
    /// [`crate::SyncService::vouched_rekey_factors`].
    ///
    /// # Errors
    /// [`AccountFfiError::InvalidVaultIdLength`], [`AccountFfiError::VaultUnknown`];
    /// [`AccountFfiError::VaultSecretsNotOpened`] if this device isn't a
    /// member at the vault's current epoch.
    pub fn open_password(
        &self,
        vault_id: Vec<u8>,
        me: Arc<DeviceSyncKeys>,
        my_key: Arc<DeviceVaultKey>,
    ) -> Result<Option<Vec<u8>>, AccountFfiError> {
        let (vault, opened) = self.opened(&vault_id, &me, &my_key)?;
        Ok(vault
            .open_password(&opened.factors.password_key)
            .map(|opened| opened.password.to_vec()))
    }
}
