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
//! The byte form: `vault id ‖ member ‖ epoch ‖ sealed keyfile key ‖ length ‖
//! sealed ticket`, the member a usable Ed25519 key (its device id), each
//! sealed field an envelope of its plaintext's length.

use keys_pairing::keys::{PUBLIC_KEY_BYTES, ed25519_public_key_is_usable};
use keys_pairing::vault_seal::{SEALED_KEYFILE_KEY_BYTES, SEALED_OVERHEAD_BYTES};

use super::record::{
    DeviceId, EPOCH_BYTES, LENGTH_BYTES, Reader, RecordError, VAULT_ID_BYTES, VaultId, push_field,
};
use crate::statement::MAX_PAYLOAD_BYTES;

/// A vault secrets record's length before its sealed ticket.
const SECRETS_FIXED_BYTES: usize =
    VAULT_ID_BYTES + PUBLIC_KEY_BYTES + EPOCH_BYTES + SEALED_KEYFILE_KEY_BYTES + LENGTH_BYTES;
/// The longest vault document ticket a member can be sealed: what fits in
/// a statement beside the rest of the record. A ticket is the document's
/// write secret and the relay addresses of the devices it names, so this
/// is several devices' worth.
pub const MAX_VAULT_TICKET_BYTES: usize =
    MAX_PAYLOAD_BYTES - SECRETS_FIXED_BYTES - SEALED_OVERHEAD_BYTES;

/// A vault's secrets at one epoch, sealed by the device that wrote them for
/// one member.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultSecrets {
    vault_id: VaultId,
    member: DeviceId,
    epoch: u64,
    sealed_keyfile_key: [u8; SEALED_KEYFILE_KEY_BYTES],
    sealed_ticket: Vec<u8>,
}

impl VaultSecrets {
    #[must_use]
    pub fn vault_id(&self) -> VaultId {
        self.vault_id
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
        out.extend_from_slice(&self.member);
        out.extend_from_slice(&self.epoch.to_be_bytes());
        out.extend_from_slice(&self.sealed_keyfile_key);
        push_field(out, &self.sealed_ticket);
        Ok(())
    }

    pub(super) fn decode(reader: &mut Reader<'_>) -> Result<Self, RecordError> {
        let secrets = Self {
            vault_id: reader.array()?,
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
        member: DeviceId,
        epoch: u64,
        sealed_keyfile_key: [u8; SEALED_KEYFILE_KEY_BYTES],
        sealed_ticket: Vec<u8>,
    ) -> Self {
        Self {
            vault_id,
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
