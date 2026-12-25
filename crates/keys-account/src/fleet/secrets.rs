//! A vault's secrets for one of the account's devices, and from them who
//! the vault's members are.
//!
//! **A vault's secrets** ([`VaultSecrets`]) are what a device needs to sync
//! and open one epoch of a vault: the vault document's write ticket, sealed
//! to the member's relay key, and the vault's factors, sealed to its vault
//! key ([`keys_pairing::vault_seal`]): the keyfile's key, and the password
//! key, which the vault's master password is sealed under in the account's
//! fleet document ([`super::password`]). A device that holds the vault
//! writes them for a member, in its own word, one record per (vault,
//! member): switching a vault onto a device is exactly that. A locked
//! member can open the ticket and keep relaying the encrypted copy; it can
//! open the factors, and so the vault, once the app is next unlocked on it.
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
//! **factors count only if the epoch's checks match them**
//! ([`EpochChecks`], which the account signs in the epoch): its commitment
//! to the keyfile key, and its holder proof, which covers the password key
//! and takes the document's secret as well as the keyfile key to make.
//! Opening drops factors that don't match, both keys together, and sealing
//! refuses them. So a device whose sync keys leaked can't plant a key of its
//! own on another member, nobody can make honest members disagree, and an
//! epoch signed by somebody who holds the account identity key but never had
//! the vault gives no member a password key.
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
//! sealed factors ‖ length ‖ sealed ticket`, then, if it holds any,
//! `length ‖ sealed move keys`; the member a device id, each sealed field an
//! envelope of its plaintext's length.

use keys_pairing::hybrid::KEY_ID_BYTES;
use keys_pairing::vault_seal::{
    DOC_SECRET_BYTES, EpochPlace, HOLDER_PROOF_BYTES, KEYFILE_COMMITMENT_BYTES, KEYFILE_KEY_BYTES,
    MOVE_KEY_BYTES, MoveKey, SEALED_FACTORS_BYTES, SEALED_OVERHEAD_BYTES, VaultFactors,
    VaultSealError, holder_proof, holder_proof_matches, keyfile_commitment,
    keyfile_commitment_matches, seal_factors, seal_move_keys, seal_ticket,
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
        DOC_ID_BYTES, EPOCH_BYTES, KEY_ID_BYTES, LENGTH_BYTES, SEALED_FACTORS_BYTES, VAULT_ID_BYTES,
    };

    pub const DOC_ID_AT: usize = VAULT_ID_BYTES;
    pub const MEMBER_AT: usize = DOC_ID_AT + DOC_ID_BYTES;
    pub const EPOCH_AT: usize = MEMBER_AT + KEY_ID_BYTES;
    pub const SEALED_FACTORS_AT: usize = EPOCH_AT + EPOCH_BYTES;
    /// The sealed ticket's length, then the sealed ticket to the end.
    pub const SEALED_TICKET_LENGTH_AT: usize = SEALED_FACTORS_AT + SEALED_FACTORS_BYTES;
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
    BINDING_LABEL.len() + VAULT_ID_BYTES + DOC_ID_BYTES + EPOCH_BYTES + 2 * KEY_ID_BYTES;

/// A vault's epoch as its secrets bind it: the vault, the document the
/// epoch syncs through, and the epoch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EpochBinding {
    pub vault_id: VaultId,
    pub doc_id: [u8; DOC_ID_BYTES],
    pub epoch: u64,
}

impl EpochBinding {
    /// What the account signs of this epoch's `factors`, by a device that
    /// has them and the epoch document's secret.
    #[must_use]
    pub fn checks(
        &self,
        factors: &VaultFactors,
        doc_secret: &[u8; DOC_SECRET_BYTES],
    ) -> EpochChecks {
        EpochChecks {
            keyfile_commitment: keyfile_commitment(&factors.keyfile_key, &self.place()),
            holder_proof: holder_proof(factors, &self.place(), doc_secret),
        }
    }

    /// Whether `keyfile_key` is the one `checks` commit to here. Says
    /// nothing of who made the epoch, or of its password key:
    /// [`Self::made_with`] does.
    #[must_use]
    pub fn commits_to(&self, keyfile_key: &[u8; KEYFILE_KEY_BYTES], checks: &EpochChecks) -> bool {
        keyfile_commitment_matches(keyfile_key, &self.place(), &checks.keyfile_commitment)
    }

    /// Whether `factors` are the ones a holder of the vault made this epoch
    /// with: both keys match `checks`, by the epoch document's secret.
    #[must_use]
    pub fn made_with(
        &self,
        factors: &VaultFactors,
        doc_secret: &[u8; DOC_SECRET_BYTES],
        checks: &EpochChecks,
    ) -> bool {
        self.commits_to(&factors.keyfile_key, checks)
            && holder_proof_matches(factors, &self.place(), doc_secret, &checks.holder_proof)
    }

    fn place(&self) -> EpochPlace<'_> {
        EpochPlace {
            vault_id: &self.vault_id,
            epoch: self.epoch,
            doc_id: &self.doc_id,
        }
    }

    /// Its byte form: the vault, the document, the number.
    pub(super) fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.vault_id);
        out.extend_from_slice(&self.doc_id);
        out.extend_from_slice(&self.epoch.to_be_bytes());
    }

    pub(super) fn decode(reader: &mut Reader<'_>) -> Result<Self, RecordError> {
        Ok(Self {
            vault_id: reader.array()?,
            doc_id: reader.array()?,
            epoch: reader.u64()?,
        })
    }
}

/// What an epoch's factors must match, as the account signs it in the epoch
/// ([`EpochBinding::made_with`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EpochChecks {
    /// The commitment to the keyfile key
    /// ([`keys_pairing::vault_seal::keyfile_commitment`]).
    pub keyfile_commitment: [u8; KEYFILE_COMMITMENT_BYTES],
    /// The proof that a holder of the vault made the epoch, with its
    /// password key ([`keys_pairing::vault_seal::holder_proof`]).
    pub holder_proof: [u8; HOLDER_PROOF_BYTES],
}

impl From<&VaultEpoch> for EpochBinding {
    fn from(epoch: &VaultEpoch) -> Self {
        epoch.binding()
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
        sealer.as_bytes(),
        member.as_bytes(),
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
    /// The factors aren't the ones a holder of the vault made the epoch with
    /// ([`EpochBinding::made_with`]).
    #[error("the vault's keys aren't the ones its epoch was made with")]
    NotCommitted,
    /// The vault's master password is longer than
    /// [`super::MAX_VAULT_PASSWORD_BYTES`].
    #[error("the vault's password is too long to send to the account's devices")]
    PasswordTooLong,
    #[error(transparent)]
    Seal(#[from] VaultSealError),
}

/// A vault's secrets at one epoch, as the device that seals them holds them.
/// No `Debug`: they are secret.
pub struct HeldSecrets<'a> {
    /// The write ticket of the epoch's document.
    pub ticket: &'a [u8],
    /// That document's secret, as the ticket gives it.
    pub doc_secret: &'a [u8; DOC_SECRET_BYTES],
    pub factors: &'a VaultFactors,
    /// The move keys of the documents the epoch proves its move from, in its
    /// order, or none where this device doesn't have them.
    pub move_keys: &'a [MoveKey],
}

/// A vault's secrets at one epoch, sealed by the device that wrote them for
/// one member.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultSecrets {
    vault_id: VaultId,
    doc_id: [u8; DOC_ID_BYTES],
    member: DeviceId,
    epoch: u64,
    sealed_factors: [u8; SEALED_FACTORS_BYTES],
    sealed_ticket: Vec<u8>,
    /// The move keys of the documents the vault left, if it was sealed any.
    sealed_move_keys: Option<Vec<u8>>,
}

impl VaultSecrets {
    /// `epoch`'s secrets, sealed by this device (`sealer`) for `member`.
    /// `epoch` is one the account signed, as a fleet read gives it, with the
    /// `checks` it carries: factors that don't match them are never sealed.
    ///
    /// Sealing to a device gives it the vault. Seal only to a device the user
    /// chose, by its device id as the client knows it from outside the fleet,
    /// never from anything the fleet says (members, states, holdings, records
    /// that seem to be this device's own, names, device details): the rule,
    /// "Whom to seal to", is in KNOWN-SECURITY-LIMITATIONS.md §5.
    ///
    /// # Errors
    /// [`SealSecretsError::Ticket`] if the ticket isn't a document ticket
    /// that fits, [`SealSecretsError::NotCommitted`] if `epoch` wasn't made
    /// with these factors (nothing is sealed), [`SealSecretsError::Seal`] if
    /// sealing fails.
    pub fn seal(
        sealer: &DeviceId,
        epoch: &EpochBinding,
        checks: &EpochChecks,
        member: &DeviceEnrolment,
        held: &HeldSecrets<'_>,
    ) -> Result<Self, SealSecretsError> {
        if !is_document_ticket(held.ticket, MAX_VAULT_TICKET_BYTES) {
            return Err(SealSecretsError::Ticket);
        }
        if !epoch.made_with(held.factors, held.doc_secret, checks) {
            return Err(SealSecretsError::NotCommitted);
        }
        let member_id = member.device_id();
        let keys = member.device_keys();
        let aad = binding(epoch, sealer, &member_id);
        let sealed_factors = seal_factors(keys, &aad, held.factors)?;
        let sealed_ticket = seal_ticket(keys, &aad, held.ticket)?;
        let sealed_move_keys = if held.move_keys.is_empty() {
            None
        } else {
            Some(seal_move_keys(keys, &aad, held.move_keys)?)
        };
        Ok(Self {
            vault_id: epoch.vault_id,
            doc_id: epoch.doc_id,
            member: member_id,
            epoch: epoch.epoch,
            sealed_factors,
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
        let aad = self.binding_for(sealer, &me.device_id(), epoch)?;
        let ticket = me.open_ticket(&aad, &self.sealed_ticket)?;
        is_document_ticket(&ticket, MAX_VAULT_TICKET_BYTES).then_some(ticket)
    }

    /// The vault's factors, for this device, `me` (its device id) with vault
    /// key `my_key`, at `epoch`, from the record `sealer` signed. `None`
    /// unless the record is for `me` at exactly `epoch`, they open for exactly
    /// this, and both are the ones a holder of the vault made the epoch with:
    /// `checks` is the epoch's, as the account signed it, and `doc_secret` its
    /// document's.
    #[must_use]
    pub fn open_factors(
        &self,
        me: &DeviceId,
        my_key: &DeviceVaultKey,
        sealer: &DeviceId,
        epoch: &EpochBinding,
        checks: &EpochChecks,
        doc_secret: &[u8; DOC_SECRET_BYTES],
    ) -> Option<VaultFactors> {
        let aad = self.binding_for(sealer, me, epoch)?;
        my_key
            .open_factors(&aad, &self.sealed_factors)
            .filter(|factors| epoch.made_with(factors, doc_secret, checks))
    }

    /// The vault's keyfile key alone, as [`Self::open_factors`] opens it but
    /// checked only against the epoch's commitment, by a device that hasn't
    /// the document's secret at hand.
    #[must_use]
    pub fn open_keyfile_key(
        &self,
        me: &DeviceId,
        my_key: &DeviceVaultKey,
        sealer: &DeviceId,
        epoch: &EpochBinding,
        checks: &EpochChecks,
    ) -> Option<Zeroizing<[u8; KEYFILE_KEY_BYTES]>> {
        let aad = self.binding_for(sealer, me, epoch)?;
        my_key
            .open_factors(&aad, &self.sealed_factors)
            .map(|factors| factors.keyfile_key)
            .filter(|key| epoch.commits_to(key, checks))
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
        [&self.vault_id, self.member.as_bytes()]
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
        out.extend_from_slice(self.member.as_bytes());
        out.extend_from_slice(&self.epoch.to_be_bytes());
        out.extend_from_slice(&self.sealed_factors);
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
            member: reader.device_id()?,
            epoch: reader.u64()?,
            sealed_factors: reader.array()?,
            sealed_ticket: reader.field()?.to_vec(),
            sealed_move_keys: if reader.0.is_empty() {
                None
            } else {
                Some(reader.field()?.to_vec())
            },
        };
        reader.finish()?;
        if !sealed_ticket_fits(&secrets.sealed_ticket)
            || !secrets
                .sealed_move_keys
                .as_deref()
                .is_none_or(sealed_move_keys_fit)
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
        sealed_factors: &[u8; SEALED_FACTORS_BYTES],
        sealed_ticket: Vec<u8>,
    ) -> Self {
        Self {
            vault_id,
            doc_id,
            member,
            epoch,
            sealed_factors: *sealed_factors,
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
