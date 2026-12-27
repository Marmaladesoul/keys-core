//! The account's fleet document replaced by a new one, when a device is
//! removed.
//!
//! A removed device holds the fleet key and the document's write ticket,
//! and neither can be taken back, so removing it means moving the account
//! to a new document under a new fleet key, which the removed device is
//! never given ([`super::removal`]). Two records in the old document say
//! where the account went:
//!
//! - **The successor** ([`FleetSuccessor`]), made by the account identity
//!   key: the document it **leaves** (the old document's id, which every
//!   holder of the old document knows), the new document's **epoch**, one
//!   above the old document's, and a **check** naming the new document and
//!   its fleet key together ([`FleetKey::successor_check`]). Naming the
//!   document it leaves keeps a successor to that document: copied into any
//!   other, it is no successor there. The check names them only to whoever
//!   holds the new key, so a removed device reading the old document learns
//!   that the account moved, and when, but not where. The same record is
//!   copied into the new document, where it gives that document its own
//!   epoch: a reader takes a document's epoch from the successor record
//!   that names it, and the account's first document, which none names, is
//!   epoch 0.
//! - **The successor's secrets** ([`SuccessorSecrets`]), one per remaining
//!   device, written by the device that made the move: the new fleet key
//!   and the new document's write ticket, sealed to that device's relay key
//!   ([`keys_pairing::vault_seal`]), so a locked device can follow. They
//!   open only for that device, for that successor in that old document.
//!   The envelope (HPKE base mode) names no sender, so anyone could seal
//!   one; what a device takes from one is only ever what the account's
//!   check names.
//!
//! A device follows a successor only if its epoch is above every fleet
//! epoch the device has accepted (or it belongs to a replacement of the
//! account's keys, which starts the epochs again:
//! [`super::replacement::REPLACEMENT_EPOCH`]), and only to a key and document the
//! account's check names ([`super::read::FleetView::open_successor`]), so
//! nobody can lead it back to an older document, or on to a document the
//! account didn't sign for, whatever envelopes they write.
//!
//! Byte forms: the successor is `previous ‖ epoch ‖ check ‖ signature`,
//! signed over `version ‖ previous ‖ epoch ‖ check`; the secrets are `epoch ‖ check ‖ member ‖
//! length ‖ sealed`, the member a device id.

use crate::signature::Signature;
use keys_pairing::fleet_key::{FLEET_KEY_BYTES, SUCCESSOR_CHECK_BYTES};
use keys_pairing::hybrid::KEY_ID_BYTES;
use keys_pairing::keys::{SIGNATURE_BYTES, SIGNING_PUBLIC_KEY_BYTES};
use keys_pairing::vault_seal::{SEALED_FLEET_SUCCESSOR_OVERHEAD_BYTES, seal_fleet_successor};
use keys_pairing::{AccountKeys, DeviceSyncKeys, FleetKey, SignedStatement};
use zeroize::Zeroizing;

use super::record::{DeviceId, EPOCH_BYTES, LENGTH_BYTES, Reader, RecordError, push_field};
use super::secrets::SealSecretsError;
use crate::DeviceEnrolment;
use crate::statement::DOC_ID_BYTES;
use crate::ticket::is_document_ticket;

/// The version of the fields the account identity key signs in a successor.
const SUCCESSOR_FIELDS_VERSION: u8 = 1;
/// A successor's byte form: the document it leaves, the epoch, the check and
/// the signature.
pub(super) const SUCCESSOR_BYTES: usize =
    DOC_ID_BYTES + EPOCH_BYTES + SUCCESSOR_CHECK_BYTES + SIGNATURE_BYTES;
/// A successor secrets record's length before its sealed field.
const SECRETS_FIXED_BYTES: usize =
    EPOCH_BYTES + SUCCESSOR_CHECK_BYTES + KEY_ID_BYTES + LENGTH_BYTES;
/// The longest fleet document ticket a device can be sealed. A ticket is
/// the document's write secret and the relay and direct addresses of the
/// device that shared it, so a device with many network interfaces can
/// share one too long to seal, and sealing it is refused.
pub const MAX_FLEET_TICKET_BYTES: usize = 870;
/// The longest successor secrets record.
pub(crate) const MAX_SUCCESSOR_SECRETS_BYTES: usize =
    SECRETS_FIXED_BYTES + SEALED_FLEET_SUCCESSOR_OVERHEAD_BYTES + MAX_FLEET_TICKET_BYTES;

/// Labels the associated data, so it reads as nothing else.
const BINDING_LABEL: &[u8] = b"keys fleet successor binding";
/// Length of the associated data.
const BINDING_BYTES: usize =
    BINDING_LABEL.len() + DOC_ID_BYTES + EPOCH_BYTES + SUCCESSOR_CHECK_BYTES + 2 * KEY_ID_BYTES;

/// The account's statement that its fleet document `previous` moves on: to
/// the document and fleet key `check` names, at `epoch`. Made by the account
/// identity key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FleetSuccessor {
    previous: [u8; DOC_ID_BYTES],
    epoch: u64,
    check: [u8; SUCCESSOR_CHECK_BYTES],
    signature: Signature,
}

impl FleetSuccessor {
    /// Test-only: a twin of this successor, as a holder of the new identity
    /// key could make one: the same successor under other signature bytes,
    /// which stand for a second valid signature.
    #[cfg(test)]
    pub(crate) fn twin(&self) -> Self {
        let mut twin = self.clone();
        let mut signature = *twin.signature;
        signature[0] ^= 1;
        twin.signature = signature.into();
        twin
    }

    /// The account's successor to document `previous`, naming document
    /// `doc_id` under fleet key `key`, at fleet epoch `epoch`.
    ///
    /// # Errors
    /// [`RecordError::Invalid`] if `epoch` is 0 (that is the account's first
    /// document's, which nothing succeeds to), or `doc_id` is `previous`.
    pub fn sign(
        account: &AccountKeys,
        previous: &[u8; DOC_ID_BYTES],
        epoch: u64,
        key: &FleetKey,
        doc_id: &[u8; DOC_ID_BYTES],
    ) -> Result<Self, RecordError> {
        if epoch == 0 || doc_id == previous {
            return Err(RecordError::Invalid);
        }
        let check = key.successor_check(doc_id);
        let signature = account.sign_statement(
            SignedStatement::FleetSuccessor,
            &successor_fields(previous, &epoch.to_be_bytes(), &check),
        );
        Ok(Self {
            previous: *previous,
            epoch,
            check,
            signature: signature.into(),
        })
    }

    /// Whether this is a successor to document `doc_id`: the document it
    /// leaves.
    #[must_use]
    pub fn leaves(&self, doc_id: &[u8; DOC_ID_BYTES]) -> bool {
        self.previous == *doc_id
    }

    /// The document it leaves.
    #[must_use]
    pub fn previous(&self) -> [u8; DOC_ID_BYTES] {
        self.previous
    }

    /// The fleet epoch of the document it names.
    #[must_use]
    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    /// What names the document and its fleet key.
    #[must_use]
    pub fn check(&self) -> [u8; SUCCESSOR_CHECK_BYTES] {
        self.check
    }

    /// Whether this successor names document `doc_id` under fleet key
    /// `key`.
    #[must_use]
    pub fn names(&self, key: &FleetKey, doc_id: &[u8; DOC_ID_BYTES]) -> bool {
        key.successor_check(doc_id) == self.check
    }

    /// The record's subject within its kind: the document it leaves, then
    /// the check, so one document holds one record per successor, its own
    /// beside the next.
    pub(super) fn subject(&self) -> [&[u8]; 2] {
        [&self.previous, &self.check]
    }

    pub(super) fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.previous);
        out.extend_from_slice(&self.epoch.to_be_bytes());
        out.extend_from_slice(&self.check);
        out.extend_from_slice(self.signature.as_slice());
    }

    pub(super) fn decode(
        reader: &mut Reader<'_>,
        identity: &[u8; SIGNING_PUBLIC_KEY_BYTES],
    ) -> Result<Self, RecordError> {
        let successor = Self {
            previous: reader.array()?,
            epoch: reader.u64()?,
            check: reader.array()?,
            signature: reader.array()?.into(),
        };
        reader.finish()?;
        if successor.epoch == 0 {
            return Err(RecordError::Malformed);
        }
        if !SignedStatement::FleetSuccessor.verify(
            identity,
            &successor_fields(
                &successor.previous,
                &successor.epoch.to_be_bytes(),
                &successor.check,
            ),
            &successor.signature,
        ) {
            return Err(RecordError::NotAccountSigned);
        }
        Ok(successor)
    }
}

fn successor_fields<'a>(
    previous: &'a [u8; DOC_ID_BYTES],
    epoch: &'a [u8; EPOCH_BYTES],
    check: &'a [u8; SUCCESSOR_CHECK_BYTES],
) -> [&'a [u8]; 4] {
    [&[SUCCESSOR_FIELDS_VERSION], previous, epoch, check]
}

/// A new fleet document's key and write ticket, sealed for one device by the
/// device that replaced the document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SuccessorSecrets {
    epoch: u64,
    check: [u8; SUCCESSOR_CHECK_BYTES],
    member: DeviceId,
    sealed: Vec<u8>,
}

impl SuccessorSecrets {
    /// `successor`'s new fleet key `key` and the new document's write
    /// `ticket`, sealed by this device (`sealer`) for `member`, to be
    /// written into the old document `old_doc_id`. The caller has checked
    /// that `successor` names `key` and the ticket's document.
    ///
    /// # Errors
    /// [`SealSecretsError::Ticket`] if `ticket` isn't a document ticket of
    /// one to [`MAX_FLEET_TICKET_BYTES`] bytes, [`SealSecretsError::Seal`]
    /// if sealing fails.
    pub fn seal(
        old_doc_id: &[u8; DOC_ID_BYTES],
        successor: &FleetSuccessor,
        sealer: &DeviceId,
        member: &DeviceEnrolment,
        key: &FleetKey,
        ticket: &[u8],
    ) -> Result<Self, SealSecretsError> {
        if !is_document_ticket(ticket, MAX_FLEET_TICKET_BYTES) {
            return Err(SealSecretsError::Ticket);
        }
        let member_id = member.device_id();
        let aad = binding(old_doc_id, successor, sealer, &member_id);
        let envelope = seal_fleet_successor(member.device_keys(), &aad, key, ticket)?;
        Ok(Self {
            epoch: successor.epoch,
            check: successor.check,
            member: member_id,
            sealed: envelope,
        })
    }

    /// The new fleet key and the new document's ticket, for this device,
    /// `me`, as the record signed by `sealer` in the old document
    /// `old_doc_id` holds them for `successor`. `None` unless the record is
    /// for `me` and for exactly that successor, and opens for exactly this.
    /// The envelope names no sender (HPKE base mode): what makes what opened
    /// the account's is the caller's check that the account-signed
    /// successor names it.
    #[must_use]
    pub fn open(
        &self,
        old_doc_id: &[u8; DOC_ID_BYTES],
        successor: &FleetSuccessor,
        me: &DeviceSyncKeys,
        sealer: &DeviceId,
    ) -> Option<(FleetKey, Zeroizing<Vec<u8>>)> {
        let me_id = me.device_id();
        if self.member != me_id || !self.is_for(successor) {
            return None;
        }
        let aad = binding(old_doc_id, successor, sealer, &me_id);
        let (key, ticket) = me.open_fleet_successor(&aad, &self.sealed)?;
        is_document_ticket(&ticket, MAX_FLEET_TICKET_BYTES).then_some((key, ticket))
    }

    /// Whether this record is for exactly `successor`: its epoch and check.
    #[must_use]
    pub fn is_for(&self, successor: &FleetSuccessor) -> bool {
        self.epoch == successor.epoch && self.check == successor.check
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

    /// The record's subject within its kind: the successor's check, then the
    /// member.
    pub(super) fn subject(&self) -> [&[u8]; 2] {
        [&self.check, self.member.as_bytes()]
    }

    pub(super) fn encode(&self, out: &mut Vec<u8>) -> Result<(), RecordError> {
        if !sealed_fits(&self.sealed) {
            return Err(RecordError::Invalid);
        }
        out.extend_from_slice(&self.epoch.to_be_bytes());
        out.extend_from_slice(&self.check);
        out.extend_from_slice(self.member.as_bytes());
        push_field(out, &self.sealed);
        Ok(())
    }

    pub(super) fn decode(reader: &mut Reader<'_>) -> Result<Self, RecordError> {
        let secrets = Self {
            epoch: reader.u64()?,
            check: reader.array()?,
            member: reader.device_id()?,
            sealed: reader.field()?.to_vec(),
        };
        reader.finish()?;
        if secrets.epoch == 0 || !sealed_fits(&secrets.sealed) {
            return Err(RecordError::Malformed);
        }
        Ok(secrets)
    }

    /// A record of these parts, as decoding would read them, for tests that
    /// don't seal.
    #[cfg(test)]
    pub(crate) fn from_parts(
        epoch: u64,
        check: [u8; SUCCESSOR_CHECK_BYTES],
        member: DeviceId,
        sealed: Vec<u8>,
    ) -> Self {
        Self {
            epoch,
            check,
            member,
            sealed,
        }
    }
}

/// The associated data an envelope of `successor`'s secrets, sealed by
/// `sealer` for `member` in the old document `old_doc_id`, binds: the
/// label, the old document, the successor's epoch and check, the sealer and
/// the member, every field fixed in length.
fn binding(
    old_doc_id: &[u8; DOC_ID_BYTES],
    successor: &FleetSuccessor,
    sealer: &DeviceId,
    member: &DeviceId,
) -> [u8; BINDING_BYTES] {
    let mut out = [0; BINDING_BYTES];
    let epoch = successor.epoch.to_be_bytes();
    let fields: [&[u8]; 6] = [
        BINDING_LABEL,
        old_doc_id,
        &epoch,
        &successor.check,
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

/// Whether a sealed field is an envelope of a fleet key and a ticket that
/// fits: one to [`MAX_FLEET_TICKET_BYTES`] bytes of ticket.
fn sealed_fits(sealed: &[u8]) -> bool {
    (SEALED_FLEET_SUCCESSOR_OVERHEAD_BYTES + 1
        ..=SEALED_FLEET_SUCCESSOR_OVERHEAD_BYTES + MAX_FLEET_TICKET_BYTES)
        .contains(&sealed.len())
}

// The envelope carries the key before the ticket.
const _: () = assert!(FLEET_KEY_BYTES < SEALED_FLEET_SUCCESSOR_OVERHEAD_BYTES);
