//! A vault's secrets for a member device: sealing them for a member, and a
//! member opening its own from a fleet read.
//!
//! A device that holds a vault writes each member its secrets at the
//! vault's current epoch, as a fleet read has it
//! ([`FleetVaultSecrets::seal_for`], then
//! [`FleetRecordInput::VaultSecrets`]). Creating a vault with its first
//! members (write the epoch, read, seal) and switching a vault onto a
//! device are both that. A member opens them from what it reads
//! ([`FleetVaultSecrets`]): the ticket with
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

use keys_account::fleet::{
    FleetDevice, FleetRecord, FleetVault, KeyfileKeyRefused, SealSecretsError, VaultSecrets,
};
use keys_pairing::vault_seal::{KEYFILE_KEY_BYTES, VaultSealError};
use zeroize::Zeroizing;

use crate::account::{AccountFfiError, DeviceSyncKeys, DeviceVaultKey, key32};
use crate::fleet::vault_id;

impl From<SealSecretsError> for AccountFfiError {
    fn from(error: SealSecretsError) -> Self {
        match error {
            SealSecretsError::Ticket => Self::VaultTicketInvalid,
            SealSecretsError::SealerKey => Self::SealerVaultKeyMismatch,
            SealSecretsError::Seal(VaultSealError::UnusableKey) => Self::EnrolmentUnusableKey,
            SealSecretsError::Seal(VaultSealError::Random) => Self::Random,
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

    /// The current device with id `device`.
    fn device(&self, device: &[u8]) -> Result<&FleetDevice, AccountFfiError> {
        let id = key32(device)?;
        self.devices
            .iter()
            .find(|candidate| candidate.enrolment.device_id() == id)
            .ok_or(AccountFfiError::DeviceUnknown)
    }
}

#[uniffi::export]
impl FleetVaultSecrets {
    /// Vault `vault_id`'s secrets at its current epoch, as this read has it,
    /// sealed by this device (`sealer`, its device id, with vault key
    /// `sealer_key`) for `member` (a current device's id): the vault
    /// document's write `ticket` and the key of the vault's `keyfile` (its
    /// file contents, in any format a vault's keyfile may take). Write the
    /// result as [`crate::fleet::FleetRecordInput::VaultSecrets`], from this
    /// device: it opens only as written by `sealer`, so a `sealer` other
    /// than the writing device gives a record that never opens. It replaces this
    /// device's record for `member` at an earlier epoch, so seal from a
    /// fresh read.
    ///
    /// **Sealing gives `member` the vault**, so call this only when the
    /// user has chosen to put the vault on that named device. Never seal
    /// because a device is listed as a member or shows as waiting: a
    /// member's state, and its holdings, are what that device itself wrote,
    /// so an enrolled device's signing key (a stolen device's, say) is
    /// enough to list it and claim them. Records this device seems to have
    /// written are no better a source, since a thief of its signing key can
    /// write as it. So the devices a vault is on, at a re-key as at first,
    /// are the client's own record of what the user chose, kept on this
    /// device by device id. A device's name in the fleet is any current
    /// device's word (the latest wins), so a stolen device can take
    /// another's name: show a name as a claim, and never pick the devices to
    /// seal to by name alone.
    ///
    /// # Errors
    /// [`AccountFfiError::InvalidVaultIdLength`],
    /// [`AccountFfiError::InvalidKeyLength`];
    /// [`AccountFfiError::VaultUnknown`], [`AccountFfiError::DeviceUnknown`]
    /// if the vault, the sealer or the member isn't in this read;
    /// [`AccountFfiError::SealerVaultKeyMismatch`] if `sealer_key` isn't
    /// `sealer`'s enrolled vault key;
    /// [`AccountFfiError::VaultTicketInvalid`] for a ticket that isn't a
    /// write ticket for the epoch's document, or is too long to seal;
    /// [`AccountFfiError::KeyfileEmpty`], [`AccountFfiError::KeyfileUnreadable`];
    /// [`AccountFfiError::Random`].
    pub fn seal_for(
        &self,
        vault_id: Vec<u8>,
        member: Vec<u8>,
        sealer: Vec<u8>,
        sealer_key: Arc<DeviceVaultKey>,
        ticket: Vec<u8>,
        keyfile: Vec<u8>,
    ) -> Result<Vec<u8>, AccountFfiError> {
        let ticket = Zeroizing::new(ticket);
        let keyfile = Zeroizing::new(keyfile);
        let vault = self.vault(&vault_id)?;
        let member = self.device(&member)?;
        let sealer = self.device(&sealer)?;
        if keys_iroh_sync::write_ticket_document(&ticket) != Some(vault.doc_id) {
            return Err(AccountFfiError::VaultTicketInvalid);
        }
        if keyfile.is_empty() {
            return Err(AccountFfiError::KeyfileEmpty);
        }
        let keyfile_key = Zeroizing::new(
            keepass_core::keyfile_hash(&keyfile).map_err(|_| AccountFfiError::KeyfileUnreadable)?,
        );
        let secrets = VaultSecrets::seal(
            &sealer.enrolment,
            sealer_key.inner(),
            &vault.binding(),
            &member.enrolment,
            &ticket,
            &keyfile_key,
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
    /// [`AccountFfiError::InvalidVaultIdLength`], [`AccountFfiError::VaultUnknown`];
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
