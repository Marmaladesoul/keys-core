//! A device-signed statement: what a device writes into an account's
//! documents, signed by its own signing key.
//!
//! The document layer underneath stamps every entry with an author, but an
//! author's secret lives in the document store, readable by anyone with a
//! copy of it, so an author says only "someone with this store wrote this".
//! What says which device wrote a value is this statement: the value,
//! signed by the device signing key that the device's enrolment certifies.
//!
//! The signature covers the statement's kind, its signer, a sequence number,
//! the payload, and where the statement belongs: the document id and the
//! entry key it is written under. The place isn't on the wire (the reader
//! knows where it found the statement), so a statement moved to another
//! document or key no longer verifies. The sequence lets a reader refuse to
//! go back: a reader keeps the highest sequence it has accepted for a place
//! and signer, and an older statement put back in front of it is refused.
//!
//! The byte form is `version ‖ kind ‖ signer ‖ sequence ‖ payload ‖
//! signature`, the sequence big-endian and the payload whatever lies between.
//! The signer is named by its device id (its signing key's [`KeyId`]), not
//! by its key, so a statement says nothing about who signed it until the
//! reader has that key from the signer's enrolment. Reading is two steps:
//! [`Statement::read`] parses, and gives an [`UncheckedStatement`] that
//! shows only its kind and signer; [`UncheckedStatement::check`] takes the
//! signer's key, refuses one whose id isn't the signer's, and verifies.
//! Only then is there a [`Statement`] with a payload to act on. A reader
//! without the signer's key yet has no answer either way: the statement is
//! undecided ([`StatementError::UnknownSigner`]), never valid.

use crate::signature::Signature;
use keys_pairing::hybrid::{KEY_ID_BYTES, KeyId, KeyRole};
use keys_pairing::keys::{SIGNATURE_BYTES, SIGNING_PUBLIC_KEY_BYTES};
use keys_pairing::{DeviceStatement, DeviceSyncKeys};
use zeroize::Zeroizing;

use crate::fleet::DeviceId;

/// The version of the statement format. Version 1 named its signer by its
/// key, in the same 32 bytes; version 2 was signed with Ed25519 alone.
/// Neither is read.
const STATEMENT_VERSION: u8 = 3;
/// Length of a document id.
pub const DOC_ID_BYTES: usize = 32;
/// Length of a sequence number on the wire.
const SEQUENCE_BYTES: usize = 8;
/// Everything in a statement but its payload: version, kind, signer,
/// sequence, signature.
pub(crate) const STATEMENT_OVERHEAD_BYTES: usize =
    2 + KEY_ID_BYTES + SEQUENCE_BYTES + SIGNATURE_BYTES;
/// The longest payload any statement carries: the longest of each kind's
/// ([`StatementKind::max_payload_bytes`]), computed, never chosen.
/// Statements are records; anything bigger is content, which a statement
/// names by hash.
pub const MAX_PAYLOAD_BYTES: usize = {
    let mut longest = StatementKind::VaultHead.max_payload_bytes();
    let mut i = 0;
    while i < FleetKind::ALL.len() {
        let bytes = StatementKind::Fleet(FleetKind::ALL[i]).max_payload_bytes();
        if bytes > longest {
            longest = bytes;
        }
        i += 1;
    }
    longest
};
/// The longest statement: what a reader may fetch before checking it.
pub const MAX_STATEMENT_BYTES: usize = STATEMENT_OVERHEAD_BYTES + MAX_PAYLOAD_BYTES;
/// The longest entry key a statement may be placed under.
pub const MAX_ENTRY_KEY_BYTES: usize = 64;

/// What a statement says, which fixes the label its signature is made under
/// and the shape of its payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum StatementKind {
    /// The head of a device's copy of a vault ([`crate::vault_head`]).
    VaultHead,
    /// A record in the account's fleet document ([`crate::fleet`]).
    Fleet(FleetKind),
}

/// The records of the fleet document ([`crate::fleet`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FleetKind {
    /// A device's enrolment, signed by the account identity key.
    Enrolment,
    /// A device's removal, signed by the account identity key.
    Tombstone,
    /// A vault's epoch and sync document, signed by the account identity key.
    VaultEpoch,
    /// What a device says about itself: its platform and when it was last seen.
    DeviceInfo,
    /// A device's name, which any device of the account may set.
    DeviceName,
    /// How a vault looks: its name, icon and colour.
    VaultLook,
    /// Which epoch of a vault a device holds, and the copies it has.
    Holding,
    /// One of the account's settings.
    Setting,
    /// The account public keys a verification pinned for a Person, signed
    /// by the account identity key.
    PersonPin,
    /// The end of a Person never verified, signed by the account identity
    /// key.
    PersonRetired,
    /// The account's name for a Person, which any device may set.
    PersonName,
    /// An invite a device issued to a Person, and who opened it: that
    /// device's own word.
    IssuedInvite,
    /// An invite from a Person that a device opened, and what its knock was
    /// told: that device's own word.
    ReceivedInvite,
    /// A vault's secrets at one epoch, sealed for one member device by a
    /// device that holds the vault: that device's own word.
    VaultSecrets,
    /// The account's fleet document moving on to a new one at a higher
    /// epoch, signed by the account identity key.
    FleetSuccessor,
    /// A new fleet document's key and write ticket, sealed for one device
    /// by the device that replaced the document: that device's own word.
    SuccessorSecrets,
    /// The devices that may hold a vault at one epoch, carried into a new
    /// fleet document by a removal, signed by the account identity key.
    CarriedMembers,
    /// The account's replacement keys, sealed for one device by the device
    /// that replaced them: that device's own word.
    SealedAccountKeys,
    /// The account's fleet document moving on to a new one under new
    /// account keys, authorised by the recovery key.
    AccountReplacement,
    /// Whether a device should sync a vault, which any device of the
    /// account may set.
    SwitchIntent,
    /// The end of a verified Person, signed by the account identity key.
    PersonRemoved,
    /// The document the account shares with a Person, and the key to it,
    /// signed by the account identity key.
    FriendshipLink,
    /// A vault's master password at one epoch, sealed under the epoch's
    /// password key: the word of the device that wrote it.
    VaultPassword,
    /// The account's backup public key under a new recovery code, signed by
    /// the recovery key.
    BackupKey,
}

impl FleetKind {
    /// Every fleet record kind, in wire order.
    pub const ALL: [Self; 24] = [
        Self::Enrolment,
        Self::Tombstone,
        Self::VaultEpoch,
        Self::DeviceInfo,
        Self::DeviceName,
        Self::VaultLook,
        Self::Holding,
        Self::Setting,
        Self::PersonPin,
        Self::PersonRetired,
        Self::PersonName,
        Self::IssuedInvite,
        Self::ReceivedInvite,
        Self::VaultSecrets,
        Self::FleetSuccessor,
        Self::SuccessorSecrets,
        Self::CarriedMembers,
        Self::SealedAccountKeys,
        Self::AccountReplacement,
        Self::SwitchIntent,
        Self::PersonRemoved,
        Self::FriendshipLink,
        Self::VaultPassword,
        Self::BackupKey,
    ];
}

impl StatementKind {
    /// The wire byte: 1 for a vault head, 2 to 25 for the fleet records in
    /// [`FleetKind::ALL`]'s order.
    pub(crate) const fn wire(self) -> u8 {
        match self {
            Self::VaultHead => 1,
            Self::Fleet(kind) => match kind {
                FleetKind::Enrolment => 2,
                FleetKind::Tombstone => 3,
                FleetKind::VaultEpoch => 4,
                FleetKind::DeviceInfo => 5,
                FleetKind::DeviceName => 6,
                FleetKind::VaultLook => 7,
                FleetKind::Holding => 8,
                FleetKind::Setting => 9,
                FleetKind::PersonPin => 10,
                FleetKind::PersonRetired => 11,
                FleetKind::PersonName => 12,
                FleetKind::IssuedInvite => 13,
                FleetKind::ReceivedInvite => 14,
                FleetKind::VaultSecrets => 15,
                FleetKind::FleetSuccessor => 16,
                FleetKind::SuccessorSecrets => 17,
                FleetKind::CarriedMembers => 18,
                FleetKind::SealedAccountKeys => 19,
                FleetKind::AccountReplacement => 20,
                FleetKind::SwitchIntent => 21,
                FleetKind::PersonRemoved => 22,
                FleetKind::FriendshipLink => 23,
                FleetKind::VaultPassword => 24,
                FleetKind::BackupKey => 25,
            },
        }
    }

    /// The kind whose [`wire`](Self::wire) byte is `byte`: the inverse of
    /// that one table, so the two can't drift apart.
    const fn from_wire(byte: u8) -> Option<Self> {
        if byte == Self::VaultHead.wire() {
            return Some(Self::VaultHead);
        }
        let mut i = 0;
        while i < FleetKind::ALL.len() {
            let kind = Self::Fleet(FleetKind::ALL[i]);
            if kind.wire() == byte {
                return Some(kind);
            }
            i += 1;
        }
        None
    }

    /// The longest payload a statement of this kind carries, from its
    /// record's layout: one longer is neither signed nor read.
    #[must_use]
    pub const fn max_payload_bytes(self) -> usize {
        match self {
            Self::VaultHead => crate::vault_head::VAULT_HEAD_PAYLOAD_BYTES,
            Self::Fleet(kind) => crate::fleet::record::max_record_bytes(kind),
        }
    }

    const fn signed_as(self) -> DeviceStatement {
        match self {
            Self::VaultHead => DeviceStatement::VaultHead,
            // One label for the fleet records: the kind byte, which the
            // signature also covers, tells them apart.
            Self::Fleet(_) => DeviceStatement::FleetRecord,
        }
    }
}

/// Where a statement belongs: the document and the entry key it is written
/// under. Part of what the signature covers.
#[derive(Debug, Clone, Copy)]
pub struct Placement<'a> {
    pub doc_id: &'a [u8; DOC_ID_BYTES],
    pub entry_key: &'a [u8],
}

/// Why a statement was refused or couldn't be made.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum StatementError {
    /// Not a statement's byte form: too short or too long, another version,
    /// or a kind this build doesn't know.
    #[error("not a device statement")]
    Malformed,
    /// The signature isn't its signer's over this statement in this place:
    /// forged, damaged, or moved from another document or entry key; or the
    /// key it was checked against isn't its signer's.
    #[error("the statement isn't signed by its device for this place")]
    NotSigned,
    /// The reader doesn't have its signer's key yet: undecided, neither
    /// valid nor refused for good. A reader takes enrolments first, so this
    /// is a statement by a device whose enrolment it hasn't seen.
    #[error("the statement's signer is unknown")]
    UnknownSigner,
    /// The payload is longer than its kind allows, or the entry key than any
    /// statement allows; nothing is signed.
    #[error("the statement is too large")]
    TooLarge,
}

/// A statement's payload, which may carry a key: cleared when dropped, and
/// printed as its length only.
#[derive(Clone, PartialEq, Eq)]
struct Payload(Zeroizing<Vec<u8>>);

impl std::fmt::Debug for Payload {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} bytes", self.0.len())
    }
}

/// A statement that has been checked: signed by `signer` for the place it
/// was opened against.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Statement {
    kind: StatementKind,
    signer: DeviceId,
    sequence: u64,
    payload: Payload,
}

/// A statement's byte form, parsed but not checked: its kind and the id of
/// the device it says signed it, and nothing to act on until
/// [`check`](Self::check) has the signer's key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UncheckedStatement {
    kind: StatementKind,
    signer: DeviceId,
    sequence: u64,
    payload: Payload,
    signature: Signature,
    doc_id: [u8; DOC_ID_BYTES],
    entry_key: Vec<u8>,
}

impl UncheckedStatement {
    #[must_use]
    pub fn kind(&self) -> StatementKind {
        self.kind
    }

    /// The device it says signed it.
    #[must_use]
    pub fn signer(&self) -> DeviceId {
        self.signer
    }

    /// The payload as it claims to be, before anything is checked. Only for
    /// finding keys a reader can check itself: an enrolment, which the
    /// account signs and which counts whoever copied it, gives its
    /// device's signing key, and a key is the right one for an id whatever
    /// carried it, since the id is the key's hash.
    pub(crate) fn claimed_payload(&self) -> &[u8] {
        &self.payload.0
    }

    /// Checks the statement against `signing_key`, the signer's device
    /// signing key from its enrolment. The key is taken as usable: it must
    /// come from an enrolment, whose check refuses one that isn't, never
    /// from the statement or anywhere else unvetted.
    ///
    /// # Errors
    /// [`StatementError::NotSigned`] if `signing_key`'s id isn't the
    /// signer's, or the signature isn't its over this statement in the
    /// place it was read at.
    pub fn check(
        self,
        signing_key: &[u8; SIGNING_PUBLIC_KEY_BYTES],
    ) -> Result<Statement, StatementError> {
        if KeyId::of_signing_key(KeyRole::Device, signing_key) != self.signer {
            return Err(StatementError::NotSigned);
        }
        let place = Placement {
            doc_id: &self.doc_id,
            entry_key: &self.entry_key,
        };
        let verified = with_signed_fields(
            self.kind,
            &self.signer,
            self.sequence,
            place,
            &self.payload.0,
            |fields| {
                self.kind
                    .signed_as()
                    .verify(signing_key, fields, &self.signature)
            },
        );
        if !verified {
            return Err(StatementError::NotSigned);
        }
        Ok(Statement {
            kind: self.kind,
            signer: self.signer,
            sequence: self.sequence,
            payload: self.payload,
        })
    }
}

impl Statement {
    /// Signs `payload` as a statement of `kind` with sequence `sequence`, for
    /// `place`, with the device's signing key, and returns the byte form.
    ///
    /// # Errors
    /// [`StatementError::TooLarge`] if the payload or the entry key is over
    /// its limit.
    pub fn sign(
        keys: &DeviceSyncKeys,
        kind: StatementKind,
        sequence: u64,
        place: Placement<'_>,
        payload: &[u8],
    ) -> Result<Vec<u8>, StatementError> {
        if payload.len() > kind.max_payload_bytes() || place.entry_key.len() > MAX_ENTRY_KEY_BYTES {
            return Err(StatementError::TooLarge);
        }
        Ok(Self::sign_within_limits(
            keys, kind, sequence, place, payload,
        ))
    }

    /// [`Self::sign`] for a payload and entry key the caller knows are
    /// within their limits.
    pub(crate) fn sign_within_limits(
        keys: &DeviceSyncKeys,
        kind: StatementKind,
        sequence: u64,
        place: Placement<'_>,
        payload: &[u8],
    ) -> Vec<u8> {
        debug_assert!(payload.len() <= kind.max_payload_bytes());
        debug_assert!(place.entry_key.len() <= MAX_ENTRY_KEY_BYTES);
        let signer = keys.device_id();
        let signature = with_signed_fields(kind, &signer, sequence, place, payload, |fields| {
            keys.sign_statement(kind.signed_as(), fields)
        });
        let mut out = Vec::with_capacity(STATEMENT_OVERHEAD_BYTES + payload.len());
        out.push(STATEMENT_VERSION);
        out.push(kind.wire());
        out.extend_from_slice(signer.as_bytes());
        out.extend_from_slice(&sequence.to_be_bytes());
        out.extend_from_slice(payload);
        out.extend_from_slice(&signature);
        out
    }

    /// Reads a statement's byte form found at `place`, checking nothing a
    /// key is needed for.
    ///
    /// # Errors
    /// [`StatementError::Malformed`] if it isn't a statement's byte form.
    pub fn read(bytes: &[u8], place: Placement<'_>) -> Result<UncheckedStatement, StatementError> {
        if bytes.len() > MAX_STATEMENT_BYTES || place.entry_key.len() > MAX_ENTRY_KEY_BYTES {
            return Err(StatementError::Malformed);
        }
        let (&[version, kind], rest) = bytes
            .split_first_chunk::<2>()
            .ok_or(StatementError::Malformed)?;
        if version != STATEMENT_VERSION {
            return Err(StatementError::Malformed);
        }
        let kind = StatementKind::from_wire(kind).ok_or(StatementError::Malformed)?;
        let (&signer, rest) = rest
            .split_first_chunk::<KEY_ID_BYTES>()
            .ok_or(StatementError::Malformed)?;
        let (&sequence, rest) = rest
            .split_first_chunk::<SEQUENCE_BYTES>()
            .ok_or(StatementError::Malformed)?;
        let (payload, &signature) = rest
            .split_last_chunk::<SIGNATURE_BYTES>()
            .ok_or(StatementError::Malformed)?;
        // Before the signature is checked, which hashes the payload.
        if payload.len() > kind.max_payload_bytes() {
            return Err(StatementError::Malformed);
        }
        Ok(UncheckedStatement {
            kind,
            signer: KeyId::from_bytes(signer),
            sequence: u64::from_be_bytes(sequence),
            payload: Payload(Zeroizing::new(payload.to_vec())),
            signature: signature.into(),
            doc_id: *place.doc_id,
            entry_key: place.entry_key.to_vec(),
        })
    }

    /// Reads a statement's byte form found at `place` and checks it against
    /// the key `signing_key_of` gives for its signer: the signer's device
    /// signing key from its enrolment, or `None` if the reader has no
    /// enrolment of it.
    ///
    /// # Errors
    /// [`StatementError::Malformed`] if it isn't a statement's byte form,
    /// [`StatementError::UnknownSigner`] if there is no key for its signer,
    /// [`StatementError::NotSigned`] if its signature doesn't verify for
    /// this place under that key.
    pub fn open(
        bytes: &[u8],
        place: Placement<'_>,
        signing_key_of: impl FnOnce(&DeviceId) -> Option<[u8; SIGNING_PUBLIC_KEY_BYTES]>,
    ) -> Result<Self, StatementError> {
        let unchecked = Self::read(bytes, place)?;
        let key = signing_key_of(&unchecked.signer).ok_or(StatementError::UnknownSigner)?;
        unchecked.check(&key)
    }

    #[must_use]
    pub fn kind(&self) -> StatementKind {
        self.kind
    }

    /// The device that signed it.
    #[must_use]
    pub fn signer(&self) -> DeviceId {
        self.signer
    }

    #[must_use]
    pub fn sequence(&self) -> u64 {
        self.sequence
    }

    #[must_use]
    pub fn payload(&self) -> &[u8] {
        &self.payload.0
    }
}

/// The sequence for a device's next statement in a place: above the last one
/// it made there, and no lower than its clock's reading, in microseconds
/// since the Unix epoch. The clock floor means a device that has lost track
/// of its last statement still moves forward; the step above `previous`
/// means one whose clock went back does too. `None` once `previous` is the
/// last sequence there is: no statement in that place could be accepted
/// after it.
#[must_use]
pub fn next_sequence(previous: Option<u64>, now_micros: u64) -> Option<u64> {
    match previous {
        None => Some(now_micros),
        Some(previous) => previous.checked_add(1).map(|above| above.max(now_micros)),
    }
}

/// Calls `f` with what the signature covers: the format version, the kind,
/// the signer, the sequence, the place and the payload, each a field of its
/// own.
fn with_signed_fields<R>(
    kind: StatementKind,
    signer: &DeviceId,
    sequence: u64,
    place: Placement<'_>,
    payload: &[u8],
    f: impl FnOnce(&[&[u8]]) -> R,
) -> R {
    let version = [STATEMENT_VERSION];
    let kind = [kind.wire()];
    let sequence = sequence.to_be_bytes();
    f(&[
        &version,
        &kind,
        signer.as_bytes(),
        &sequence,
        place.doc_id,
        place.entry_key,
        payload,
    ])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{kat_device_sync, unhex};
    use keys_pairing::DeviceKeys;

    const DOC: [u8; DOC_ID_BYTES] = [0xd0; DOC_ID_BYTES];
    const KEY: &[u8] = b"keys/v1/test";

    #[test]
    fn every_kind_has_a_wire_byte_of_its_own() {
        let kinds: Vec<StatementKind> = std::iter::once(StatementKind::VaultHead)
            .chain(FleetKind::ALL.map(StatementKind::Fleet))
            .collect();
        for (index, kind) in kinds.iter().enumerate() {
            assert_eq!(StatementKind::from_wire(kind.wire()), Some(*kind));
            assert!(
                kinds[index + 1..]
                    .iter()
                    .all(|other| other.wire() != kind.wire())
            );
        }
        assert_eq!(StatementKind::from_wire(0), None);
        assert_eq!(StatementKind::from_wire(26), None);
    }

    fn place() -> Placement<'static> {
        Placement {
            doc_id: &DOC,
            entry_key: KEY,
        }
    }

    /// Opens `bytes` at `place` with `key` as its signer's key.
    fn open_with(
        bytes: &[u8],
        place: Placement<'_>,
        key: &[u8; SIGNING_PUBLIC_KEY_BYTES],
    ) -> Result<Statement, StatementError> {
        Statement::open(bytes, place, |_| Some(*key))
    }

    /// Opens `bytes` at [`place`] with `device`'s key as its signer's.
    fn open_as(bytes: &[u8], device: &DeviceKeys) -> Result<Statement, StatementError> {
        open_with(bytes, place(), &device.public_keys().signing)
    }

    fn signed(sequence: u64, payload: &[u8]) -> (DeviceKeys, Vec<u8>) {
        let device = DeviceKeys::generate().expect("rng");
        let bytes = Statement::sign(
            device.sync_keys(),
            StatementKind::VaultHead,
            sequence,
            place(),
            payload,
        )
        .expect("signs");
        (device, bytes)
    }

    #[test]
    fn a_statement_opens_where_it_was_signed() {
        let (device, bytes) = signed(7, b"payload");
        let statement = open_as(&bytes, &device).expect("opens");
        assert_eq!(statement.kind(), StatementKind::VaultHead);
        assert_eq!(statement.signer(), device.public_keys().device_id());
        assert_eq!(statement.sequence(), 7);
        assert_eq!(statement.payload(), b"payload");
    }

    #[test]
    fn an_empty_payload_is_a_statement_too() {
        let (device, bytes) = signed(0, b"");
        assert_eq!(bytes.len(), STATEMENT_OVERHEAD_BYTES);
        assert!(open_as(&bytes, &device).is_ok());
    }

    #[test]
    fn a_statement_moved_to_another_document_or_key_is_refused() {
        let (device, bytes) = signed(7, b"payload");
        let other_doc = [0xd1; DOC_ID_BYTES];
        for moved in [
            Placement {
                doc_id: &other_doc,
                entry_key: KEY,
            },
            Placement {
                doc_id: &DOC,
                entry_key: b"keys/v1/tesu",
            },
            Placement {
                doc_id: &DOC,
                entry_key: b"",
            },
        ] {
            assert_eq!(
                open_with(&bytes, moved, &device.public_keys().signing),
                Err(StatementError::NotSigned)
            );
        }
    }

    /// Every bit of the byte form is covered: flipping any one is refused,
    /// as malformed (version, kind) or as not signed (everything else, the
    /// signer's id included: the key no longer has that id).
    #[test]
    fn every_altered_bit_is_refused() {
        let (device, bytes) = signed(7, b"payload");
        for index in 0..bytes.len() {
            for bit in 0..8 {
                let mut altered = bytes.clone();
                altered[index] ^= 1 << bit;
                assert!(
                    open_as(&altered, &device).is_err(),
                    "bit {bit} of byte {index} went unnoticed"
                );
            }
        }
    }

    #[test]
    fn truncated_extended_and_foreign_forms_are_refused() {
        let (device, bytes) = signed(7, b"payload");
        for len in 0..STATEMENT_OVERHEAD_BYTES {
            assert_eq!(
                open_as(&bytes[..len], &device),
                Err(StatementError::Malformed),
                "{len} bytes"
            );
        }
        // Cut short past the overhead, the payload shrinks and the
        // signature is read from the wrong bytes.
        assert_eq!(
            open_as(&bytes[..bytes.len() - 1], &device),
            Err(StatementError::NotSigned)
        );
        let mut longer = bytes.clone();
        longer.push(0);
        assert_eq!(open_as(&longer, &device), Err(StatementError::NotSigned));

        // Version 1 named its signer by key; it isn't read.
        let mut version = bytes.clone();
        version[0] = 1;
        assert_eq!(open_as(&version, &device), Err(StatementError::Malformed));
        let mut kind = bytes;
        kind[1] = 0;
        assert_eq!(open_as(&kind, &device), Err(StatementError::Malformed));
    }

    #[test]
    fn nothing_over_the_limits_is_signed_or_read() {
        let device = DeviceKeys::generate().expect("rng");
        let sign = |payload: &[u8], entry_key: &[u8]| {
            Statement::sign(
                device.sync_keys(),
                StatementKind::VaultHead,
                1,
                Placement {
                    doc_id: &DOC,
                    entry_key,
                },
                payload,
            )
        };
        let most = StatementKind::VaultHead.max_payload_bytes();
        let longest = sign(&vec![0; most], &[0; MAX_ENTRY_KEY_BYTES]).expect("fits");
        assert_eq!(longest.len(), STATEMENT_OVERHEAD_BYTES + most);
        assert_eq!(sign(&vec![0; most + 1], KEY), Err(StatementError::TooLarge));
        assert_eq!(
            sign(b"", &[0; MAX_ENTRY_KEY_BYTES + 1]),
            Err(StatementError::TooLarge)
        );

        let mut over = longest;
        over.push(0);
        assert_eq!(open_as(&over, &device), Err(StatementError::Malformed));
        let (device, bytes) = signed(1, b"");
        assert_eq!(
            open_with(
                &bytes,
                Placement {
                    doc_id: &DOC,
                    entry_key: &[0; MAX_ENTRY_KEY_BYTES + 1],
                },
                &device.public_keys().signing,
            ),
            Err(StatementError::Malformed)
        );
    }

    /// A statement names its signer by id, and is read before any key is
    /// looked up: with no key for that id it is undecided, never valid.
    #[test]
    fn a_statement_whose_signer_has_no_key_is_undecided() {
        let (device, bytes) = signed(7, b"payload");
        let unchecked = Statement::read(&bytes, place()).expect("reads");
        assert_eq!(unchecked.kind(), StatementKind::VaultHead);
        assert_eq!(unchecked.signer(), device.public_keys().device_id());
        assert_eq!(
            Statement::open(&bytes, place(), |_| None),
            Err(StatementError::UnknownSigner)
        );
    }

    /// Only the key whose id the statement names checks it: another
    /// device's key is refused before its signature is tried.
    #[test]
    fn a_key_that_isnt_the_signers_is_refused() {
        let (_, bytes) = signed(7, b"payload");
        let other = DeviceKeys::generate().expect("rng");
        assert_eq!(open_as(&bytes, &other), Err(StatementError::NotSigned));
        let asked = std::cell::Cell::new(None);
        let _ = Statement::open(&bytes, place(), |id| {
            asked.set(Some(*id));
            Some(other.public_keys().signing)
        });
        assert_eq!(
            asked.get(),
            Some(Statement::read(&bytes, place()).expect("reads").signer())
        );
    }

    #[test]
    fn the_next_sequence_moves_forward_whatever_the_clock_does() {
        assert_eq!(next_sequence(None, 1_000), Some(1_000));
        assert_eq!(next_sequence(Some(500), 1_000), Some(1_000));
        // The clock went back, or two statements in one microsecond.
        assert_eq!(next_sequence(Some(1_000), 1_000), Some(1_001));
        assert_eq!(next_sequence(Some(5_000), 1_000), Some(5_001));
        // Nothing comes after the last sequence there is.
        assert_eq!(next_sequence(Some(u64::MAX - 1), 1_000), Some(u64::MAX));
        assert_eq!(next_sequence(Some(u64::MAX), 1_000), None);
    }

    /// The device signing key from seed `[0x44; 32]` (named by its id, the
    /// SHA-256 of its role label and the key, length-prefixed), document id
    /// `0xd0`s, entry key `keys/v1/test`, sequence 7, payload `payload`.
    /// Computed independently of this crate.
    #[test]
    fn statement_known_answer() {
        let bytes = Statement::sign(
            &kat_device_sync(),
            StatementKind::VaultHead,
            7,
            place(),
            b"payload",
        )
        .expect("signs");
        assert_eq!(bytes, unhex(KAT_STATEMENT));
        let key = kat_device_sync().signing_public_key();
        assert!(open_with(&unhex(KAT_STATEMENT), place(), &key).is_ok());
    }

    const KAT_STATEMENT: &str = concat!(
        "030182f7f6214aa413677f776695cfcca292404d4a5de82895fad9d78f94969d",
        "7c5300000000000000077061796c6f61643334e19a1d7affd0a9922f35289937",
        "558dfb2a8ba8520b7fac56bdc35906dd93470bdb9baccee9ca7e0b50361a9dfb",
        "76454adf885ff89c50b463f72307d599a2713d36bac988fed626cf53a686e60d",
        "be0ddce911d1827a3d7335c42fa6274b6ed1205f9f902b8993823f0fa055790b",
        "48ec1b003506d13dc6307f4dd412b540d8bb04844945b780c8777d0adc7249b6",
        "a6b5ffaa36c6761a3daed8411418bee82033a67aa6e20fa46e46608dd69fa760",
        "1e7992248a70092cf015ae2a262b0f7feca91c2ce499de17f1de73dd8a813011",
        "b5fceec5425420d63d55d219f94769501886d54297a41a8070c86df6a135b54a",
        "a82724380e93a0418249d44fa123a132fb19465567f996d4fcfc2ccc107494eb",
        "e41cafb2f5e24ffa7ffd081a5e06d3815b1aa8e3f8d9de409dc869104d2b05d3",
        "3307b23846a6cc50c0c34ceb17622a9ad9b32f25bb7d5f93a6f57d1927ebf32a",
        "cde9267057e58211b288f5a03654fda2cd5e254fbc5707817139dae0a177ce33",
        "1efb61513b8a2f8cb4e64b0f4da533492da753b5af3e0fd96d70e3aa2973fa83",
        "99e319fc066fa5d8c0b48c1d19377180f1c41b85c387ea00e12642ba5bbd0af0",
        "2a3bfd18feafddc8aae66396a8470a7f0c44a35b81406f976e1788ba3beb60a0",
        "f66c8cacb2c32ed0b6f0c013bd9faf02182d2730cbe82fd79ac0dabd2d6eb40a",
        "65fa896151c8ca68f0a0b6554b64b2bcdf041cebf350b39a5a60c77982bb0edb",
        "aa811ebe209e359e4eda9fc8e2df7c5110a1fe86784d82af721a7859a5cd8c9f",
        "ac261a972afea4484227e7ddc2ee0b7423d09716a293a6779c8ef0a26c0043a3",
        "7c369a120ce0bfdcedcc6cae2dca27880df7b1e8c62bbfd2d5b5ad2223d3eee3",
        "36f6d0be3fbcb2b9dff4b1190506fbd7cff3c1225582086fe3bd195ff1a91c2f",
        "add99b7a0731ba8413b8daba871a0e5c2f60a8f163256f56cad2a481f5166e8e",
        "881882831217a8d881e49c3b8ad79bd516f8d7474b0a8f4f264b00039de96bdd",
        "c264fd4aa806907c88162ff68150e8b2fac3af2fc956f68b80bcaa2fa0bc9ab0",
        "15d176096a2ea1a94b27fd6a258e325f5aa74f3b10348f3e5515b3b8caa31877",
        "0ca66a5793c6afc073b40205b7af9da4e6aafe3543621c93be607145eb7d34b8",
        "bf69454cca5c412e44b5d5db57b32eeec10f6a9b0028d9be12c21023db950726",
        "677678e934d1295efcf76d0b12e25b89b3f2b1a422ade3d49c89c6c62714f052",
        "199cb646921ae373048a8b56eb58891b1f941bfc6776bea46191c3881e0faa00",
        "1b695f0dd08c13a5cc07e9308cae8ad42559e2b2328cf439028741c0fcce124a",
        "41d0dc64cfdc4f2fb6e62fb191aa58df7ac51e89b70a7e65de678c7eae9096c8",
        "4bd63fcaf653c0824e7deb8d7248b191864f1105e03f678d9444f533eb912d19",
        "5471be8c70923b5546b4947a8f4bce7224a4e4e4d39e1b29fc5e8249a95eb2e4",
        "5e38047004e876926ecdfec76a5d8281e1d1ac540adf222d485ad37d2e023fc6",
        "0cf0d42e4aec06859a25399c05b706e019ef4bad36640da46dc79cff11071ea6",
        "5c0d59ce542699e2b5ca934301b85e8e2821384c76e4bd39909d33f040f35788",
        "0c41531d5f2896db24d80a710d0632fbf078067a40104103ec0d31111aeb7fde",
        "4440b02c87ba62ad71c4f50db0fd59c9d4e190f96f46487fb80a352b9d52fa73",
        "8e50a0806c72a1d6d1a8d69a18727dae9af4281f5ce2ceb10c36444495430d80",
        "0305c54ee59f08c8576dfab8674be1ea466970c2358b9df01887e03dd88d9bab",
        "3a14acbb1984ac469227bb54c8ffe293ef0e7b80db464de8b04570b759bf8f64",
        "3877c5ac6bf5a62c57f01717dff93f8aa7fc80b429824b3d3afee06254fe5d54",
        "de67a724171b941dfae1c821192d7658cf9146ed13f4968bbca32b3d779a79f5",
        "3a8b669ee168ba5ef65196e5ba5e989c636cd6b4373c72fe8f8cfa6b4d3b68a1",
        "73c0e99e4dd3837ad70bc5af8ade60b7fa853b484f5423814460e3f5b4400ad1",
        "5775e1380fc5fc85dc95e145632be955100f817162b81fca3a4e78ec9c2769aa",
        "d4730ee9291fcd215324c5f2064a3c3f9afd77a0d18b1111b692927763050df9",
        "f5a8bc78a0739bcc8c5993050e9f32ae29fab7a66d4c40cf9fa775a487185d7c",
        "dd67fd4db746adfad5a2249cbf0b5413fb3ff6d72d8b7ea0f0dd577f70e39f0e",
        "857496762df3f81351056ee6150cce77cee23e5cbecca5b3aee5eff324e22534",
        "90187a0e09105537de68f5bc3f0ebb9b548cc2373aa09a10f157f2f2fab2cc42",
        "06842f57756be5501059f819f6355a5e34bc196ca888d74cb5d13d789395c7aa",
        "5596ca7035c0b82bdcaa16cd3f991ea1ee2e7ae5d01aae63d5dd2f8b720e998f",
        "dc0b1248ec3d8fbbb8cf854120d2062727c7585a8273cf06481460b9e75c9f61",
        "1c299267e2fc2ce336cc8b1d94798343684f73c031bd4d8804731a7bc47faf3c",
        "73a703760cc78348800f7dd46a8e1b63cabeaca7a4a9a6ddebc2fd59303649cb",
        "3c89406c484431f50d4b04a49a7cf0b1d6c9af8bc920e18a43d5ba3fce67281f",
        "1f8b184e854710ac068bbc9b6553878f49684238a654f1708599a6783434125f",
        "87b96d525d66524fe19b7e1b8d867f0136595068906e9dec09dd32bf42707ebc",
        "1cf89efda294c3e459ed01cd6f29dae58b30574fc01e47e576bb5d05fd5f7873",
        "7c3ce127f21ef824b273df6961fb90be215af58c904dfd055d05ee0d7126b522",
        "9f5519e48b7fcddbdd04cfc269fd834b84a59a99f5dca7fa379a654a3427e2e6",
        "c4fa9c22e9fd78571a4adb9a2d20dd7c6e20d6198ccdb451f9df7497022c6a51",
        "543e00a5f90e83698f1a98818b28de4536175e4f74279d072761ba18d9e6cc74",
        "763179ca908a69817dd68629da03079a778e67a3077c1445043ec151108557b6",
        "d3f4baaa4a440800f4fddb3b77444f6df4978144a4f751b1f317dfa991a429c8",
        "9664278b91a24c1970da19a17f4b5383f7d00f92cdf4f18d0b3a03e61c92b273",
        "9bb9990b28e436a3c0128916f07175d39d4666f05fd93b90823efe5ef6694e9b",
        "a8a40ecc8c9aa846c5890b4537e1f18e35fe2331dd95d59cb7478c25191a9481",
        "c92c2c051210bcd4616217893dc1d8cb33c0f7da4a66681a43ee9bff3c114d0b",
        "de53defbe9424cfddd6a7c48274823e376e8f5a37541ac7670b6b9989ab70926",
        "6b8f90e9e575e87d32cbb8e897ec30b7679d07a475f8c79a98072658974ba21b",
        "acf3925ce97ae5d9798c082effa6a837c55f5e7768dd5f219527b1fc79cc2ae6",
        "30a312264ae3f6daebf0f214be66bbe2b317270c66c75032d76d0ea1d81bccc3",
        "cc7b1c1631d7e9493cedd2c5f60c81f8c59073d17265993c4bed52ff588ede48",
        "63d3fe816da48b31dbd62a21724ef981ae1cf3da0d41a1e94acfa8fbe181777e",
        "b1a49bd5de9ebd43602bbb581be9e265e92da2e7169974a714e0f7b359fc1bc4",
        "78e5b36937c436aac51981016998e1e3dc95189558c136193219156dfca39129",
        "2b2046a0a464739b13809b4b881eed3a11b0e37c61eb111a687346dbfc15c146",
        "f0211d52fd852732efb89a4d6dd1fd6b8029528ea67ae642329c4b5f93acecbc",
        "28c07974a4358db15a4c6d505c26d827c8fc999cc33058b623f47914ad688228",
        "e5439a7afcbaa9490e43c483ba3f060c54883428e0413d58701f63c3ca0a24cb",
        "dbcb37d512c1e2940d6faaf3a0ef2d76ba8804480b5668027292b83f005efb2f",
        "75ea8919e83d19bb035c149a2213a83fb32f7bc3ce436e6b911b522c9167c298",
        "6d05155be93d84819cf4568e75046c490301c456cae34c95cd72fc74303f0871",
        "4b0246a224ece158387a624c28d41843771d2cd0f03e1b46624cad72dbace7d9",
        "c84508bdb674e10302f0ae3eea2d0f5da799d0e2dda421f6dda48a2a346307a9",
        "2ef09d2f9be72f31207da626bde7315f0d9b865bf18d905306281a7577e6f6a1",
        "5ed6c25f2b66bb39d8fc2975d671c8df38842f06c0da922b4154723c400fc1d7",
        "0a29759bd4281ee32c1bbbb0f0187f3268610a7408b0e2b72deaeaa4802fd46f",
        "c4e2c400c85b80ed74df80e842ab1a5f8bc064a72138c0ad1d29eed20829c27e",
        "e859669bfd45685f0780b8805020ee3ba07f7ce67f3a6037c1d408ba7e59871c",
        "fa9833190b76729dc420ecc4067a4cc3cfdfcf588e8cd4fa4528c6723245c598",
        "42fab3f6d55e9fd3ac79f476abbd57c9a3aeac015c144b518df0b812a26fa16a",
        "ee13664e298ffe18df5ffdd1ee2c642f748fa01bb1f5360c13b40e3c4e599be3",
        "60fc3f901c2be440cbfd95f6ecfaf7b0bfa99dbca5279415d00f2bdf778da31d",
        "94810d57bb41078d6f2b61a73f4041bbe0b43cdcc61f33ff45fc9e2126e99ea9",
        "b5c67a58911680e5b077340b11da4faf51b3bae3ed97e9a3fccbc922e2727d5f",
        "4d327d32e4ce39d5e40145edba97c8fe40e25d7bb26668db895d6186e6a06421",
        "5a24f7b06d061821f386b7e8b99196aea2f5c9394808727a7ebd2767d9e10bde",
        "faabdc7ff9bf921ee532256a0427051aa0fe895325bc278729d516beb5bfddd6",
        "ec1d6d27fea1db04049758b23a8affee4eb11d8f6a28a1f9453905f7e81f554e",
        "850d15195a95b3b5c9e15a5d84a2ca1d215c6a9098afb1fd477a8b90949fbeed",
        "eef2f951baf306415469798aac0000000000000000000000090e1722252c4ab1",
        "452a8c1250180a7ae043460566ea4165396fd5bad3f58760a7a69aeca8e01420",
        "58cca7fbf095b7daeece2ad80b21251e5750bcf4d3f52ba70b7d6e5a3500",
    );
}
