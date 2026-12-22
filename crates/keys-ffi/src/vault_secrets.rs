//! A vault's secrets for a member device: sealing them for a member, and a
//! member opening its own from a fleet read.
//!
//! A device that holds a vault writes each device the user chose its
//! secrets at the vault's current epoch, as a fleet read has it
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
            SealSecretsError::NotCommitted => Self::KeyfileNotCommitted,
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
    /// sealed by this device (`sealer`, its device id) for `member` (a
    /// current device's id): the vault document's write `ticket` and the key
    /// of the vault's `keyfile` (its file contents, in any format a vault's
    /// keyfile may take), which must be the key the account committed to for
    /// the epoch. Write the
    /// result as [`crate::fleet::FleetRecordInput::VaultSecrets`], from this
    /// device: it opens only as written by `sealer`, so a `sealer` other
    /// than the writing device gives a record that never opens. It replaces this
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
    /// if the vault, the sealer or the member isn't in this read;
    /// [`AccountFfiError::KeyfileNotCommitted`] if `keyfile` isn't the
    /// epoch's committed keyfile;
    /// [`AccountFfiError::VaultTicketInvalid`] for a ticket that isn't a
    /// write ticket for the epoch's document, or is too long to seal;
    /// [`AccountFfiError::KeyfileEmpty`], [`AccountFfiError::KeyfileUnreadable`];
    /// [`AccountFfiError::Random`].
    pub fn seal_for(
        &self,
        vault_id: Vec<u8>,
        member: Vec<u8>,
        sealer: Vec<u8>,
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
            &sealer.enrolment.device_id(),
            &vault.binding(),
            &vault.keyfile_commitment,
            &member.enrolment,
            &ticket,
            &keyfile_key,
            &[],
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
    /// current device can seal a key of its own that opens here. A re-key's
    /// new keyfile doesn't open this device's copy until the copy is changed
    /// to it, so it isn't taken this way: see
    /// [`crate::SyncService::rekeyed_keyfile`].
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
            .open_keyfile_key(
                &self.devices,
                &me.inner.signing_public_key(),
                my_key.inner(),
            )
            .map_err(|KeyfileKeyRefused::NothingOpens| AccountFfiError::VaultSecretsNotOpened)?;
        Ok(key.to_vec())
    }
}
