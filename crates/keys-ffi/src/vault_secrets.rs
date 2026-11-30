//! A vault's secrets for a member device: sealing them for a member, and a
//! member opening its own from a fleet read.
//!
//! A device that holds a vault writes each member its secrets at the
//! vault's current epoch ([`DeviceVaultKey::seal_vault_secrets`], then
//! [`FleetRecordInput::VaultSecrets`]). Creating a vault with its first
//! members, and switching a vault onto a device, are both that. A member
//! opens them from what it reads ([`FleetVaultSecrets`]): the ticket with
//! its relay key, so it can join the vault document while locked, and the
//! keyfile key with its vault key, behind the app's unlock.
//!
//! The keyfile travels as its key: the 32 bytes the keyfile reduces to
//! ([`keepass_core::keyfile_hash`]). A member stores what it opens as the
//! vault's keyfile, verbatim: a raw 32-byte keyfile is its own key, so the
//! vault opens with the same composite key whatever the original keyfile's
//! format.
//!
//! [`FleetRecordInput::VaultSecrets`]: crate::fleet::FleetRecordInput::VaultSecrets

// uniffi exports take owned arguments.
#![allow(clippy::needless_pass_by_value)]

use std::sync::Arc;

use keys_account::DeviceEnrolment;
use keys_account::fleet::{
    FleetDevice, FleetRecord, FleetVault, KeyfileKeyRefused, SealSecretsError, VaultEpoch,
    VaultSecrets,
};
use keys_pairing::vault_seal::{KEYFILE_KEY_BYTES, VaultSealError};
use zeroize::Zeroizing;

use crate::account::{AccountFfiError, DeviceSyncKeys, DeviceVaultKey, key32};
use crate::fleet::vault_id;

impl From<SealSecretsError> for AccountFfiError {
    fn from(error: SealSecretsError) -> Self {
        match error {
            SealSecretsError::Ticket => Self::VaultTicketInvalid,
            SealSecretsError::Seal(VaultSealError::UnusableKey) => Self::EnrolmentUnusableKey,
            SealSecretsError::Seal(VaultSealError::Random) => Self::Random,
        }
    }
}

#[uniffi::export]
impl DeviceVaultKey {
    /// A vault's secrets at an epoch, sealed by this device for a member:
    /// the vault document's write `ticket` and the key of the vault's
    /// `keyfile` (its file contents, in any format a vault's keyfile may
    /// take). `vault_epoch` is the epoch, from
    /// [`crate::PairingAccountKeys::sign_vault_epoch`] or a fleet read, and
    /// `member` the member's enrolment, both of the account whose identity
    /// key is `account_identity`. Write the result as
    /// [`crate::fleet::FleetRecordInput::VaultSecrets`].
    ///
    /// # Errors
    /// [`AccountFfiError::InvalidKeyLength`]; the enrolment's or the epoch's
    /// own refusal; [`AccountFfiError::VaultTicketInvalid`] for a ticket
    /// that isn't a document ticket or is too long to seal;
    /// [`AccountFfiError::KeyfileUnreadable`]; [`AccountFfiError::Random`].
    pub fn seal_vault_secrets(
        &self,
        account_identity: Vec<u8>,
        vault_epoch: Vec<u8>,
        member: Vec<u8>,
        ticket: Vec<u8>,
        keyfile: Vec<u8>,
    ) -> Result<Vec<u8>, AccountFfiError> {
        let ticket = Zeroizing::new(ticket);
        let keyfile = Zeroizing::new(keyfile);
        let identity = key32(&account_identity)?;
        let epoch = VaultEpoch::open(&vault_epoch, &identity)?;
        let member = DeviceEnrolment::open(&member, &identity)?;
        let keyfile_key = Zeroizing::new(
            keepass_core::keyfile_hash(&keyfile).map_err(|_| AccountFfiError::KeyfileUnreadable)?,
        );
        let secrets = VaultSecrets::seal(self.inner(), &epoch, &member, &ticket, &keyfile_key)?;
        Ok(FleetRecord::VaultSecrets(secrets).encode()?)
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
            .ok_or(AccountFfiError::VaultSecretsNotOpened)
    }
}

#[uniffi::export]
impl FleetVaultSecrets {
    /// The write ticket for vault `vault_id`'s current document, sealed to
    /// this device `me`. Only a ticket that gives write access to the
    /// document the account signed for the vault's current epoch is taken.
    /// A secret: don't log it.
    ///
    /// # Errors
    /// [`AccountFfiError::InvalidVaultIdLength`];
    /// [`AccountFfiError::VaultSecretsNotOpened`] if no current device's
    /// record of the vault's secrets at its current epoch opens for this
    /// device as a write ticket for that document: it isn't a member.
    pub fn open_ticket(
        &self,
        vault_id: Vec<u8>,
        me: Arc<DeviceSyncKeys>,
    ) -> Result<Vec<u8>, AccountFfiError> {
        self.vault(&vault_id)?
            .open_ticket(
                &self.devices,
                &me.inner,
                keys_iroh_sync::write_ticket_document,
            )
            .map(|ticket| ticket.to_vec())
            .ok_or(AccountFfiError::VaultSecretsNotOpened)
    }

    /// The key of vault `vault_id`'s keyfile at its current epoch, sealed to
    /// this device (`me`, with vault key `my_key`): 32 bytes to store as the
    /// vault's keyfile. A secret: don't log it. Before storing it, check that
    /// it opens the vault, and never write it over a keyfile that does: a
    /// current device can seal a key of its own that opens here.
    ///
    /// # Errors
    /// [`AccountFfiError::InvalidVaultIdLength`];
    /// [`AccountFfiError::VaultSecretsNotOpened`] if no current device's
    /// record of the vault's secrets at its current epoch opens for this
    /// device: it isn't a member; [`AccountFfiError::VaultSealersDisagree`]
    /// if two open and differ.
    pub fn open_keyfile_key(
        &self,
        vault_id: Vec<u8>,
        me: Arc<DeviceSyncKeys>,
        my_key: Arc<DeviceVaultKey>,
    ) -> Result<Vec<u8>, AccountFfiError> {
        let key: Zeroizing<[u8; KEYFILE_KEY_BYTES]> = self
            .vault(&vault_id)?
            .open_keyfile_key(
                &self.devices,
                &me.inner.signing_public_key(),
                my_key.inner(),
            )
            .map_err(|refused| match refused {
                KeyfileKeyRefused::NothingOpens => AccountFfiError::VaultSecretsNotOpened,
                KeyfileKeyRefused::SealersDisagree => AccountFfiError::VaultSealersDisagree,
            })?;
        Ok(key.to_vec())
    }
}
