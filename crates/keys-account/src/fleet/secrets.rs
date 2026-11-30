//! A vault's secrets for one of the account's devices, and from them who
//! the vault's members are.
//!
//! **A vault's secrets** ([`VaultSecrets`]) are what a device needs to sync
//! and open one epoch of a vault: the vault document's write ticket, sealed
//! to the member's relay key, and the vault's keyfile key, sealed to its
//! vault key ([`keys_pairing::vault_seal`]). A device that holds the vault
//! writes them for a member, in its own word, one record per (vault,
//! member): switching a vault onto a device is exactly that. A locked
//! member can open the ticket and keep relaying the encrypted copy; it can
//! open the keyfile key, and so the vault, once the app is next unlocked on
//! it.
//!
//! **Membership is not a list; it follows from the secrets.** A device is a
//! member of a vault when a current device has written it that vault's
//! secrets at the vault's current epoch ([`super::read`]). So no record can
//! say a device is a member while it holds nothing to open the vault with,
//! and a device that holds nothing at the current epoch (a non-member, or a
//! member a re-key left out) is given nothing to open it with.
//!
//! **The keyfile travels as its key**: the 32 bytes a KDBX keyfile reduces
//! to, which a raw 32-byte keyfile is verbatim. A member stores it as a raw
//! keyfile, which gives the vault the same composite key as the keyfile it
//! came from, whatever that keyfile's format.
//!
//! **What an envelope is for is bound in** as HPKE's associated data: the
//! vault, the epoch's document, the epoch, the sealer and the member, so an
//! envelope opens only in the record it was sealed for, as written by the
//! device that sealed it. The sealer is bound three ways: by HPKE's auth
//! mode (its vault key), by its device id in the associated data, and by
//! its signature over the record. The device id means an envelope copied
//! into another device's record doesn't open there, even if that device's
//! enrolment names the same vault key.
//!
//! **The record names the epoch's document too**, so a reader counts it
//! only for the epoch it was sealed for, even where two epochs of one
//! vault share a number.
//!
//! The byte form ([`layout`]): `vault id ‖ document ‖ member ‖ epoch ‖
//! sealed keyfile key ‖ length ‖ sealed ticket`, the member a usable Ed25519
//! key (its device id), each sealed field an envelope of its plaintext's
//! length.

use keys_pairing::keys::{PUBLIC_KEY_BYTES, ed25519_public_key_is_usable};
use keys_pairing::vault_seal::{
    KEYFILE_KEY_BYTES, SEALED_KEYFILE_KEY_BYTES, SEALED_OVERHEAD_BYTES, VaultSealError,
};
use keys_pairing::{DeviceSyncKeys, DeviceVaultKey};
use zeroize::Zeroizing;

use super::record::{
    DeviceId, EPOCH_BYTES, LENGTH_BYTES, Reader, RecordError, VAULT_ID_BYTES, VaultEpoch, VaultId,
    push_field,
};
use crate::DeviceEnrolment;
use crate::statement::{DOC_ID_BYTES, MAX_PAYLOAD_BYTES};
use crate::ticket::is_document_ticket;

/// Where a vault secrets record's fields start in its byte form, for tools
/// that take one apart.
pub mod layout {
    use super::{
        DOC_ID_BYTES, EPOCH_BYTES, LENGTH_BYTES, PUBLIC_KEY_BYTES, SEALED_KEYFILE_KEY_BYTES,
        VAULT_ID_BYTES,
    };

    pub const DOC_ID_AT: usize = VAULT_ID_BYTES;
    pub const MEMBER_AT: usize = DOC_ID_AT + DOC_ID_BYTES;
    pub const EPOCH_AT: usize = MEMBER_AT + PUBLIC_KEY_BYTES;
    pub const SEALED_KEYFILE_KEY_AT: usize = EPOCH_AT + EPOCH_BYTES;
    /// The sealed ticket's length, then the sealed ticket to the end.
    pub const SEALED_TICKET_LENGTH_AT: usize = SEALED_KEYFILE_KEY_AT + SEALED_KEYFILE_KEY_BYTES;
    pub const SEALED_TICKET_AT: usize = SEALED_TICKET_LENGTH_AT + LENGTH_BYTES;
}

/// A vault secrets record's length before its sealed ticket.
const SECRETS_FIXED_BYTES: usize = layout::SEALED_TICKET_AT;
/// The longest vault document ticket a member can be sealed: what fits in
/// a statement beside the rest of the record (806 bytes). A ticket is the
/// document's write secret and the relay and direct addresses of the
/// device that shared it, so a device with many network interfaces can
/// share one too long to seal, and sealing it is refused.
pub const MAX_VAULT_TICKET_BYTES: usize =
    MAX_PAYLOAD_BYTES - SECRETS_FIXED_BYTES - SEALED_OVERHEAD_BYTES;

/// Labels the associated data, so it reads as nothing else.
const BINDING_LABEL: &[u8] = b"keys vault secrets binding";
/// Length of the associated data.
const BINDING_BYTES: usize =
    BINDING_LABEL.len() + VAULT_ID_BYTES + DOC_ID_BYTES + EPOCH_BYTES + 2 * PUBLIC_KEY_BYTES;

/// A vault's epoch as its secrets bind it: the vault, the document the
/// epoch syncs through, and the epoch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EpochBinding {
    pub vault_id: VaultId,
    pub doc_id: [u8; DOC_ID_BYTES],
    pub epoch: u64,
}

impl From<&VaultEpoch> for EpochBinding {
    fn from(epoch: &VaultEpoch) -> Self {
        Self {
            vault_id: epoch.vault_id(),
            doc_id: epoch.doc_id(),
            epoch: epoch.epoch(),
        }
    }
}

/// The associated data an envelope of `epoch`'s secrets, sealed by
/// `sealer` for `member`, binds: the label, then the vault id, the epoch's
/// document, the epoch, the sealer and the member, every field fixed in
/// length.
fn binding(epoch: &EpochBinding, sealer: &DeviceId, member: &DeviceId) -> [u8; BINDING_BYTES] {
    let mut out = [0; BINDING_BYTES];
    let fields: [&[u8]; 6] = [
        BINDING_LABEL,
        &epoch.vault_id,
        &epoch.doc_id,
        &epoch.epoch.to_be_bytes(),
        sealer,
        member,
    ];
    let mut at = 0;
    for field in fields {
        out[at..at + field.len()].copy_from_slice(field);
        at += field.len();
    }
    out
}

/// Why a vault's secrets couldn't be sealed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SealSecretsError {
    /// The ticket isn't a document ticket of one to
    /// [`MAX_VAULT_TICKET_BYTES`] bytes.
    #[error("not a vault document ticket a member can be sealed")]
    Ticket,
    /// The vault key isn't the one the sealer's enrolment names.
    #[error("the vault key isn't the sealing device's enrolled one")]
    SealerKey,
    #[error(transparent)]
    Seal(#[from] VaultSealError),
}

/// A vault's secrets at one epoch, sealed by the device that wrote them for
/// one member.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultSecrets {
    vault_id: VaultId,
    doc_id: [u8; DOC_ID_BYTES],
    member: DeviceId,
    epoch: u64,
    sealed_keyfile_key: [u8; SEALED_KEYFILE_KEY_BYTES],
    sealed_ticket: Vec<u8>,
}

impl VaultSecrets {
    /// `epoch`'s secrets, the vault document's write ticket and the vault's
    /// keyfile key, sealed by this device (enrolment `sealer`, vault key
    /// `sealer_key`) for `member`. `epoch` is one the account signed, as a
    /// fleet read gives it. The record opens only as written by `sealer`.
    ///
    /// Sealing to a device gives it the vault, so it is for the user to
    /// authorise, for that named device: never seal because a device is
    /// listed as a member or says it is waiting, since both are what that
    /// device itself wrote. Nor because this device's own records seem to
    /// name it, since a thief of this device's signing key can write as it,
    /// nor by a device's name, which any current device can set: the user's
    /// choice of devices is kept on the device, by device id.
    ///
    /// # Errors
    /// [`SealSecretsError::Ticket`] if `ticket` isn't a document ticket that
    /// fits, [`SealSecretsError::SealerKey`] if `sealer_key` isn't
    /// `sealer`'s enrolled vault key, [`SealSecretsError::Seal`] if sealing
    /// fails.
    pub fn seal(
        sealer: &DeviceEnrolment,
        sealer_key: &DeviceVaultKey,
        epoch: &EpochBinding,
        member: &DeviceEnrolment,
        ticket: &[u8],
        keyfile_key: &[u8; KEYFILE_KEY_BYTES],
    ) -> Result<Self, SealSecretsError> {
        if !is_document_ticket(ticket, MAX_VAULT_TICKET_BYTES) {
            return Err(SealSecretsError::Ticket);
        }
        if sealer_key.public_key() != sealer.device_keys().vault {
            return Err(SealSecretsError::SealerKey);
        }
        let member_id = member.device_id();
        let keys = member.device_keys();
        let aad = binding(epoch, &sealer.device_id(), &member_id);
        let sealed_keyfile_key = sealer_key.seal_keyfile_key(&keys, &aad, keyfile_key)?;
        let sealed_ticket = sealer_key.seal_ticket(&keys, &aad, ticket)?;
        Ok(Self {
            vault_id: epoch.vault_id,
            doc_id: epoch.doc_id,
            member: member_id,
            epoch: epoch.epoch,
            sealed_keyfile_key,
            sealed_ticket,
        })
    }

    /// The vault document's write ticket, for this device, `me`, at
    /// `epoch`, as sealed by `sealer`. `None` unless the record is for `me`
    /// at exactly `epoch` and the ticket opens as sealed by `sealer`'s vault
    /// key for exactly this.
    #[must_use]
    pub fn open_ticket(
        &self,
        me: &DeviceSyncKeys,
        sealer: &DeviceEnrolment,
        epoch: &EpochBinding,
    ) -> Option<Zeroizing<Vec<u8>>> {
        let aad = self.binding_for(sealer, &me.signing_public_key(), epoch)?;
        let ticket = me.open_ticket(&sealer.device_keys().vault, &aad, &self.sealed_ticket)?;
        is_document_ticket(&ticket, MAX_VAULT_TICKET_BYTES).then_some(ticket)
    }

    /// The vault's keyfile key, for this device, `me` (its device id) with
    /// vault key `my_key`, at `epoch`, as sealed by `sealer`. `None` unless
    /// the record is for `me` at exactly `epoch` and the key opens as sealed
    /// by `sealer`'s vault key for exactly this.
    #[must_use]
    pub fn open_keyfile_key(
        &self,
        me: &DeviceId,
        my_key: &DeviceVaultKey,
        sealer: &DeviceEnrolment,
        epoch: &EpochBinding,
    ) -> Option<Zeroizing<[u8; KEYFILE_KEY_BYTES]>> {
        let aad = self.binding_for(sealer, me, epoch)?;
        my_key.open_keyfile_key(&sealer.device_keys().vault, &aad, &self.sealed_keyfile_key)
    }

    /// The associated data to open with, as sealed by `sealer`, if this
    /// record is for `me` at exactly `epoch`.
    fn binding_for(
        &self,
        sealer: &DeviceEnrolment,
        me: &DeviceId,
        epoch: &EpochBinding,
    ) -> Option<[u8; BINDING_BYTES]> {
        (self.member == *me && self.is_at(epoch)).then(|| binding(epoch, &sealer.device_id(), me))
    }

    /// Whether this record is for exactly `epoch`: its vault, document and
    /// number.
    #[must_use]
    pub fn is_at(&self, epoch: &EpochBinding) -> bool {
        self.vault_id == epoch.vault_id && self.doc_id == epoch.doc_id && self.epoch == epoch.epoch
    }

    #[must_use]
    pub fn vault_id(&self) -> VaultId {
        self.vault_id
    }

    /// The document of the epoch they are sealed for.
    #[must_use]
    pub fn doc_id(&self) -> [u8; DOC_ID_BYTES] {
        self.doc_id
    }

    /// The device they are sealed to.
    #[must_use]
    pub fn member(&self) -> DeviceId {
        self.member
    }

    #[must_use]
    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    /// The record's subject within its kind: the vault, then the member.
    pub(super) fn subject(&self) -> [&[u8]; 2] {
        [&self.vault_id, &self.member]
    }

    pub(super) fn encode(&self, out: &mut Vec<u8>) -> Result<(), RecordError> {
        if !sealed_ticket_fits(&self.sealed_ticket) {
            return Err(RecordError::Invalid);
        }
        out.extend_from_slice(&self.vault_id);
        out.extend_from_slice(&self.doc_id);
        out.extend_from_slice(&self.member);
        out.extend_from_slice(&self.epoch.to_be_bytes());
        out.extend_from_slice(&self.sealed_keyfile_key);
        push_field(out, &self.sealed_ticket);
        Ok(())
    }

    pub(super) fn decode(reader: &mut Reader<'_>) -> Result<Self, RecordError> {
        let secrets = Self {
            vault_id: reader.array()?,
            doc_id: reader.array()?,
            member: reader.array()?,
            epoch: reader.u64()?,
            sealed_keyfile_key: reader.array()?,
            sealed_ticket: reader.field()?.to_vec(),
        };
        reader.finish()?;
        // The member is a device id, so one device has one spelling here.
        if !sealed_ticket_fits(&secrets.sealed_ticket)
            || !ed25519_public_key_is_usable(&secrets.member)
        {
            return Err(RecordError::Malformed);
        }
        Ok(secrets)
    }

    /// A record of these parts, as decoding would read them, for tests
    /// that don't seal.
    #[cfg(test)]
    pub(crate) fn from_parts(
        vault_id: VaultId,
        doc_id: [u8; DOC_ID_BYTES],
        member: DeviceId,
        epoch: u64,
        sealed_keyfile_key: [u8; SEALED_KEYFILE_KEY_BYTES],
        sealed_ticket: Vec<u8>,
    ) -> Self {
        Self {
            vault_id,
            doc_id,
            member,
            epoch,
            sealed_keyfile_key,
            sealed_ticket,
        }
    }
}

/// Whether a sealed ticket is an envelope of a ticket a member can be
/// sealed: one to [`MAX_VAULT_TICKET_BYTES`] bytes.
fn sealed_ticket_fits(sealed: &[u8]) -> bool {
    (SEALED_OVERHEAD_BYTES + 1..=SEALED_OVERHEAD_BYTES + MAX_VAULT_TICKET_BYTES)
        .contains(&sealed.len())
}

// The longest record fits in a statement, by construction of the bound.
const _: () = assert!(
    SECRETS_FIXED_BYTES + SEALED_OVERHEAD_BYTES + MAX_VAULT_TICKET_BYTES == MAX_PAYLOAD_BYTES
);
