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
//! envelope opens only in the record it was sealed for. The envelope is
//! HPKE base mode, which names no sender: anyone holding a member's public
//! keys can seal to it, and the sealer is only the record's signature. So
//! **a keyfile key counts only if the account committed to it**: the
//! epoch's account-signed commitment ([`VaultEpoch::commits_to`]). Opening
//! drops a key that doesn't match it, and sealing refuses one, so a device
//! whose sync keys leaked can't plant a keyfile key of its own on another
//! member, and nobody can make honest members disagree.
//!
//! **The record names the epoch's document too**, so a reader counts it
//! only for the epoch it was sealed for, even where two epochs of one
//! vault share a number.
//!
//! **The move keys of the documents the vault left** ([`MoveKey`]) come
//! after them once it has been re-keyed, sealed to the member's vault key:
//! one for each proof the epoch carries, in the same order. With them the
//! member that re-keys the vault next proves that move to a device still on
//! any of those documents. They count only where each made its proof
//! ([`super::FleetVault::left_documents`]), so a planted one is dropped.
//!
//! The byte form ([`layout`]): `vault id ‖ document ‖ member ‖ epoch ‖
//! sealed keyfile key ‖ length ‖ sealed ticket`, then, if it holds any,
//! `length ‖ sealed move keys`; the member a usable Ed25519
//! key (its device id), each sealed field an envelope of its plaintext's
//! length.

use keys_pairing::keys::{PUBLIC_KEY_BYTES, ed25519_public_key_is_usable};
use keys_pairing::vault_seal::{
    EpochPlace, KEYFILE_COMMITMENT_BYTES, KEYFILE_KEY_BYTES, MOVE_KEY_BYTES, MoveKey,
    SEALED_KEYFILE_KEY_BYTES, SEALED_OVERHEAD_BYTES, VaultSealError, keyfile_commitment_matches,
    seal_keyfile_key, seal_move_keys, seal_ticket,
};
use keys_pairing::{DeviceSyncKeys, DeviceVaultKey};
use zeroize::Zeroizing;

use super::record::{
    DeviceId, EPOCH_BYTES, LENGTH_BYTES, MAX_MOVE_PROOFS, Reader, RecordError, VAULT_ID_BYTES,
    VaultEpoch, VaultId, push_field,
};
use crate::DeviceEnrolment;
use crate::statement::DOC_ID_BYTES;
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
/// The longest vault document ticket a member can be sealed. A ticket is
/// the document's write secret and the relay and direct addresses of the
/// device that shared it, so a device with many network interfaces can
/// share one too long to seal, and sealing it is refused.
pub const MAX_VAULT_TICKET_BYTES: usize = 806;
/// The longest vault secrets record.
pub(crate) const MAX_SECRETS_BYTES: usize = SECRETS_FIXED_BYTES
    + SEALED_OVERHEAD_BYTES
    + MAX_VAULT_TICKET_BYTES
    + LENGTH_BYTES
    + SEALED_OVERHEAD_BYTES
    + MAX_MOVE_PROOFS * MOVE_KEY_BYTES;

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

impl EpochBinding {
    /// Whether `keyfile_key` is the one `commitment` commits to here.
    #[must_use]
    pub fn commits_to(
        &self,
        keyfile_key: &[u8; KEYFILE_KEY_BYTES],
        commitment: &[u8; KEYFILE_COMMITMENT_BYTES],
    ) -> bool {
        keyfile_commitment_matches(
            keyfile_key,
            &EpochPlace {
                vault_id: &self.vault_id,
                epoch: self.epoch,
                doc_id: &self.doc_id,
            },
            commitment,
        )
    }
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
    /// The keyfile key isn't the one the account committed to for the
    /// epoch.
    #[error("the keyfile key isn't the one the account committed to")]
    NotCommitted,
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
    /// The move keys of the documents the vault left, if it was sealed any.
    sealed_move_keys: Option<Vec<u8>>,
}

impl VaultSecrets {
    /// `epoch`'s secrets, the vault document's write ticket and the vault's
    /// keyfile key, sealed by this device (`sealer`) for `member`. `epoch`
    /// is one the account signed, as a fleet read gives it, with the
    /// keyfile commitment it carries: a key it doesn't commit to is never
    /// sealed. `move_keys` are those of the documents the epoch proves its
    /// move from, in its order, or none where this device doesn't have them.
    ///
    /// Sealing to a device gives it the vault. Seal only to a device the user
    /// chose, by its device id as the client knows it from outside the fleet,
    /// never from anything the fleet says (members, states, holdings, records
    /// that seem to be this device's own, names, device details): the rule,
    /// "Whom to seal to", is in KNOWN-SECURITY-LIMITATIONS.md §5.
    ///
    /// # Errors
    /// [`SealSecretsError::Ticket`] if `ticket` isn't a document ticket that
    /// fits, [`SealSecretsError::NotCommitted`] if `epoch` doesn't commit to
    /// `keyfile_key` (nothing is sealed), [`SealSecretsError::Seal`] if
    /// sealing fails.
    pub fn seal(
        sealer: &DeviceId,
        epoch: &EpochBinding,
        commitment: &[u8; KEYFILE_COMMITMENT_BYTES],
        member: &DeviceEnrolment,
        ticket: &[u8],
        keyfile_key: &[u8; KEYFILE_KEY_BYTES],
        move_keys: &[MoveKey],
    ) -> Result<Self, SealSecretsError> {
        if !is_document_ticket(ticket, MAX_VAULT_TICKET_BYTES) {
            return Err(SealSecretsError::Ticket);
        }
        if !epoch.commits_to(keyfile_key, commitment) {
            return Err(SealSecretsError::NotCommitted);
        }
        let member_id = member.device_id();
        let keys = member.device_keys();
        let aad = binding(epoch, sealer, &member_id);
        let sealed_keyfile_key = seal_keyfile_key(keys, &aad, keyfile_key)?;
        let sealed_ticket = seal_ticket(keys, &aad, ticket)?;
        let sealed_move_keys = if move_keys.is_empty() {
            None
        } else {
            Some(seal_move_keys(keys, &aad, move_keys)?)
        };
        Ok(Self {
            vault_id: epoch.vault_id,
            doc_id: epoch.doc_id,
            member: member_id,
            epoch: epoch.epoch,
            sealed_keyfile_key,
            sealed_ticket,
            sealed_move_keys,
        })
    }

    /// The vault document's write ticket, for this device, `me`, at
    /// `epoch`, from the record `sealer` signed. `None` unless the record is
    /// for `me` at exactly `epoch` and the ticket opens for exactly this.
    /// Anyone could have sealed it (base mode names no sender): the caller
    /// takes only a ticket that writes the document the account signed.
    #[must_use]
    pub fn open_ticket(
        &self,
        me: &DeviceSyncKeys,
        sealer: &DeviceId,
        epoch: &EpochBinding,
    ) -> Option<Zeroizing<Vec<u8>>> {
        let aad = self.binding_for(sealer, &me.signing_public_key(), epoch)?;
        let ticket = me.open_ticket(&aad, &self.sealed_ticket)?;
        is_document_ticket(&ticket, MAX_VAULT_TICKET_BYTES).then_some(ticket)
    }

    /// The vault's keyfile key, for this device, `me` (its device id) with
    /// vault key `my_key`, at `epoch`, from the record `sealer` signed.
    /// `None` unless the record is for `me` at exactly `epoch`, the key
    /// opens for exactly this, and it is the key `commitment` (the epoch's,
    /// as the account signed it) commits to.
    #[must_use]
    pub fn open_keyfile_key(
        &self,
        me: &DeviceId,
        my_key: &DeviceVaultKey,
        sealer: &DeviceId,
        epoch: &EpochBinding,
        commitment: &[u8; KEYFILE_COMMITMENT_BYTES],
    ) -> Option<Zeroizing<[u8; KEYFILE_KEY_BYTES]>> {
        let aad = self.binding_for(sealer, me, epoch)?;
        my_key
            .open_keyfile_key(&aad, &self.sealed_keyfile_key)
            .filter(|key| epoch.commits_to(key, commitment))
    }

    /// The move keys of the documents the vault left, for this device, `me`
    /// with vault key `my_key`, at `epoch`, from the record `sealer` signed,
    /// in the order they were sealed. `None` if it holds none, or they don't
    /// open for exactly this. Anyone could have sealed them: the caller takes
    /// only the ones that made the epoch's proofs.
    pub(super) fn open_move_keys(
        &self,
        me: &DeviceId,
        my_key: &DeviceVaultKey,
        sealer: &DeviceId,
        epoch: &EpochBinding,
    ) -> Option<Vec<MoveKey>> {
        let aad = self.binding_for(sealer, me, epoch)?;
        my_key.open_move_keys(&aad, self.sealed_move_keys.as_ref()?)
    }

    /// Whether any move keys are sealed with these secrets.
    pub(super) fn holds_move_keys(&self) -> bool {
        self.sealed_move_keys.is_some()
    }

    /// These secrets with the move keys `earlier` holds, still sealed: for a
    /// device that seals again what it sealed before without its vault key,
    /// which opens them. `earlier` is one by the same sealer for the same
    /// member at the same epoch, or its move keys won't open here.
    #[must_use]
    pub(super) fn with_move_keys_of(self, earlier: &Self) -> Self {
        Self {
            sealed_move_keys: earlier.sealed_move_keys.clone(),
            ..self
        }
    }

    /// The associated data to open with, as sealed by `sealer`, if this
    /// record is for `me` at exactly `epoch`.
    fn binding_for(
        &self,
        sealer: &DeviceId,
        me: &DeviceId,
        epoch: &EpochBinding,
    ) -> Option<[u8; BINDING_BYTES]> {
        (self.member == *me && self.is_at(epoch)).then(|| binding(epoch, sealer, me))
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
        if !sealed_ticket_fits(&self.sealed_ticket)
            || !self
                .sealed_move_keys
                .as_deref()
                .is_none_or(sealed_move_keys_fit)
        {
            return Err(RecordError::Invalid);
        }
        out.extend_from_slice(&self.vault_id);
        out.extend_from_slice(&self.doc_id);
        out.extend_from_slice(&self.member);
        out.extend_from_slice(&self.epoch.to_be_bytes());
        out.extend_from_slice(&self.sealed_keyfile_key);
        push_field(out, &self.sealed_ticket);
        if let Some(sealed) = &self.sealed_move_keys {
            push_field(out, sealed);
        }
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
            sealed_move_keys: if reader.0.is_empty() {
                None
            } else {
                Some(reader.field()?.to_vec())
            },
        };
        reader.finish()?;
        // The member is a device id, so one device has one spelling here.
        if !sealed_ticket_fits(&secrets.sealed_ticket)
            || !secrets
                .sealed_move_keys
                .as_deref()
                .is_none_or(sealed_move_keys_fit)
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
        sealed_keyfile_key: &[u8; SEALED_KEYFILE_KEY_BYTES],
        sealed_ticket: Vec<u8>,
    ) -> Self {
        Self {
            vault_id,
            doc_id,
            member,
            epoch,
            sealed_keyfile_key: *sealed_keyfile_key,
            sealed_ticket,
            sealed_move_keys: None,
        }
    }
}

/// Whether a sealed ticket is an envelope of a ticket a member can be
/// sealed: one to [`MAX_VAULT_TICKET_BYTES`] bytes.
fn sealed_ticket_fits(sealed: &[u8]) -> bool {
    (SEALED_OVERHEAD_BYTES + 1..=SEALED_OVERHEAD_BYTES + MAX_VAULT_TICKET_BYTES)
        .contains(&sealed.len())
}

/// Whether sealed move keys are an envelope of one to [`MAX_MOVE_PROOFS`] of
/// them.
fn sealed_move_keys_fit(sealed: &[u8]) -> bool {
    sealed
        .len()
        .checked_sub(SEALED_OVERHEAD_BYTES)
        .is_some_and(|keys| {
            keys.is_multiple_of(MOVE_KEY_BYTES)
                && (1..=MAX_MOVE_PROOFS).contains(&(keys / MOVE_KEY_BYTES))
        })
}
