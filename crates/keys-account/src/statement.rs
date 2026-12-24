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
/// key, in the same 32 bytes, and isn't read.
const STATEMENT_VERSION: u8 = 2;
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
}

impl FleetKind {
    /// Every fleet record kind, in wire order.
    pub const ALL: [Self; 22] = [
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
    ];
}

impl StatementKind {
    /// The wire byte: 1 for a vault head, 2 to 23 for the fleet records in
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
        assert_eq!(StatementKind::from_wire(24), None);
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
        "020182f7f6214aa413677f776695cfcca292404d4a5de82895fad9d78f94969d",
        "7c5300000000000000077061796c6f6164bde41d3aab815cb0358e78627e7ecd",
        "318334de5ffc336b00ac97cbfd966400a26769abe22e56bb6e1e50268aac402c",
        "b9ef603acd924a9efbf329931b048680299db0a37bd0bf4fe68a76d800e81de5",
        "779b45f37d0bf83756bac17d7ae31ece8ee408e2849ab804983e85f41209c77a",
        "d4d602a2c1a74d54572fbad1092f8b4fbca74bddff455fa1fc9660c1b2ff2761",
        "5bd3671d355d2f4a873e514e9d8d343d5a7347343d789da7c98eb06da92dec0a",
        "70e6530c381b0cad6aa2640aebd405317294e41616a95869c9cd6a02126013b5",
        "6dfa2351bed710f6720435dbf6e76773f7d9b3181e364e60bc4e4578cdac6131",
        "32f7ce16702c82724b1223593abe350cacf156ef95ccb926d3286245b4b71461",
        "cee8d2a1c531194f6ade40cbb536d451e0e24737f06ca765cdb0579e290408b7",
        "5ae80b416c14a8665ea22d5b216d24d621d55b0c9d69f3945c9c60bf49691738",
        "f2e5511172f6ad9ab62c387e035742569f53fef216a1ceadfe6529d86318b165",
        "0cdee69e94f8a33fea402577099b22287d6990b5144f2990214f78b5623a3df3",
        "a237c8c027576789c2fe55ede5eae6dd891b6c2f60f7f3a60b82efebcc59c169",
        "6dce24cdb8dfd3b292a09fed46a24741a6811dee5bd6845e892678281e9d4294",
        "b392d7519950ddd4db538a399d783b11f60483540e3b0b1a23ece388ff89e014",
        "e3222fe0e44532e5404148da6e84f30d675b3a4903d76ce99ec8ce01ce0a3bc1",
        "1affaba6f7e2d6c63efe53a122c112c9c11b3e2f0d24538723caa91eed5fe85c",
        "c53802e00c2727fc1af953e701407ab8fbd7f3e5842ef6241e57f405033b0526",
        "9d890b9a0a5e91c21cc64ef58afd622fbbe213261b6837bcd7a5ce22b0f0d6e1",
        "284d3e5061cb7aed3e9010990b3732052a0ceb17ec8687495a95e3406dcbb980",
        "9ba1217f14deda77750eacb72872c2b3f80232ca02b0eb8e171c4ab7d109ffbc",
        "6d3597829f4e525bd2f932be50c80bb474391e43dad1a31d1ec2513a2a093af5",
        "dad09f1d0d6023a6b7e6242bc99481fa2f8c1ec244d4f0eb775ca3ace0c24cb9",
        "043a24cb2972eae6c9480ca6619c7adfb9f8e31d831a61208684018c934b0d4c",
        "53c86bb3f41a0c8dc67b832038cde4781b2ab0097ba97df7e0bf97be428bcadb",
        "91c504138ed50eb0fe254fac06c3631a5d11b0cf0f6d4bce59d803f211958cc4",
        "177bd08e6f06ad8a1e1142f83326ec75bec6acea786e49c0107eb2b10cfbd8da",
        "00228f6f876e8b8cabe44aabd2375bc31d8c436fa602ee8338d42762b99a88ad",
        "8a83e9ed37123ae13095926c33766ece869fce0aceda0cd6202d8d9ebfda9c0b",
        "0d6ffcbae75a78e7d8a2717e14494db1ba5f9a81e0823a8c4ee3d1c8ced09dda",
        "e335241ea0aa48eae8153370261ae3994ba04c581aa62594e3596f7a01e743d6",
        "da1c62092dc9ee77c09a39126e07944b43d00957aac24a797ed041e242bad4ba",
        "b6a2fbea857dc927c3598e3c58a0cd7fa454d596df5323753ed8cfe9adbb1983",
        "427b7efdf126b28ebe2134a09f6d7b3e7bda00d2b48492f376fc26126574c10b",
        "f78028a5f02aa3494953f3443051f01c9a4154d4e09b58dc3b265933aa029aa4",
        "b983ebf90fba671893ee625403a233c04fbd45bcd2d6e83a718f9446e23bb168",
        "181388a6d8f9b05aba4ee50903794ded8da0277a686a51376d6aa5826e2b7cc8",
        "a5f15483abcbc0f5b0c5acfb1656524e170242b14d594ecd4526f691a34d6faa",
        "9c758bb50f87e0909972d5409716451f5b2cc5c9712aa9aa8c398434fed42ac5",
        "bf59b4807469c23b3066ccf8cd301fb2ff4c36fba4d9fda16efa680b6d5d2ac9",
        "a502808b545d9f66762b70889ef5d2563bb6640e6345e5c0ee206c7495ca68b5",
        "caf248046ce88a3f6b4e6d5391ff43aff2fb53b5efcba81c4c2d93cb5c1ee50c",
        "230fa565bc835e98de3dde177d8b79c3bc9775b9fe332918c8cd22223fe2ff89",
        "8d2749b599311b307ba23c8ed502f1db9584d1e51cd3ff36cc0f9203d200ba35",
        "8c4ed88633238f74e50819d6b03cb042c10cd4726f601d67a1c027be2622eb3f",
        "4c28e6f8d7d552879d08ba4673f3a9d0c8d2ea23cb9d3617c185e59c03e203ff",
        "272b540a4423524b0f0b4cf9184a30f9b5cff30d63585d858f12aa3f711eeb1e",
        "e72b939857c48a1a96dcb457c111d42b66d5725efec4a96849ffc5f8715a1b47",
        "40f3d4539499867f9d503a253f155f3e15a9a04531f20fb7714b3acf509fb4b5",
        "d9aee6c193566e161365df4153756f2dd675b2236a5f4d874743b81d1efa48cf",
        "20bc55a2e54d5f33e1c7724167b817623e662fa2201fa52215de5d74bc967fed",
        "b81e501b9ab720107dcbc5db59f9cd9c42b7bb80fa0a960d5c98d6a8d53459b1",
        "813a1e7fa226703a2c18d69862753fa289198488af4fa17d33a87034a4069bcb",
        "478579c68b18100b87cfc630e12324f8bb6f18063b01bd801966bce150791938",
        "e841ac1068de0760682d84f9d6c5e7c02fc41e412ed59e672fbff7fb18348819",
        "2fd5685c0ba41a763c5593820fb9ea9af6c1b4e354d80e97e75874271c82752d",
        "857a1f8369f5944b1cb01a468d2c0c1cb97367d74889fe122107938abad0d2a4",
        "37466696141ecfe692df70e7e02a5dad515948abda94c50fd24cc1cd13b448f7",
        "2b9dd2ec1ae71012040b6479f9a2b2e6d98f192c19bf191bd0ea4ce7d6cd66c2",
        "362e060ed06647dc706c2c6f13858ae8fdbe56aaef0023bbdd002f556deb64b1",
        "5b380ed010921024c8777b6dd1d6d5978b4b56cb4903c333ab49951fb83b4cf4",
        "0cab35c728ed94fed672215748472a87bc1ada2cb1f0382783dce2a83d67c118",
        "139216a08e16fee457d38a9446df546ec2891c6963457ae7a079bfab13ee2c78",
        "04ce470b225cb3848e1e2f15df67fddeb3fcc25e387df70f8490c53bcce9a372",
        "c990dd93188afeed1fcf955e545a6db4027e92395b9e3fb0d9f4b6ced10b0efb",
        "b9ef929fa24000deb043ff9d04a7526bb80d3d27a036d62cbeaeb598a52c1347",
        "9b58899daf92cd541d4d07944652c81a7dee93d483a1cbfbb4dcd9df6ac6735a",
        "78becf4e5791f1a5e11ad7f6f4c8e11f6ab31126ff3f0c611f2df83a07905f1b",
        "e5978b036ad8d817a438465216ee78d61b83ffea25e056fe84b72286f9b99ce4",
        "731a49627637451ea42108463ce205064682704eb12e31e4e574175643cb7f55",
        "7f313943607805b2fe0bb529170d2e2801e7f748949eec29d00ff282740d3654",
        "5605dd3a5ba0677f5b72479b2a09e4f0ae23b1a5a96951f1366779f04cd4ae18",
        "735c9eba2f482599c1e2de66d9260e2f49fa2289120daa99127a24926c51ff39",
        "6d86f8c871f6472c42d61624070e97fed5ea6e6f53f2934c00991fded8500976",
        "d9cea45a62f65747cad4db7d4086f97644867310c0bf333aca2e887532f4b2e1",
        "9c2a25270a97f83f27125872ad5196e672cd57006ba22937ab1ac1149bb4ee8b",
        "2b0dfae471da1f323ad607919a03c0a2adf4e79ce20fe82b601b63deab9c8027",
        "14401b86e053369ab95cc7a3605217ebc5f567fb3f30d5b630ea4201a4d8fe8a",
        "960485df5065933798c5ed8ae63f9b91aa7482b68babfcd8a40cd8312e1d11a1",
        "0c8ceac0b5c31c6e6adc0dc7ac0c00af772333d6c325e4fecb47299790044c0c",
        "ca2919b4774a07297999c8c4e6bf7c3e7ce25fd9542f202ddc09dcc044d0815b",
        "a55b176909f3e18ea5198800b0c532357d7473915a15ad8d683c957291893836",
        "8354507b6a3de47cd17e2fabdd1e8b1f76268a68485e70f9ba13c09ca45d77ed",
        "49a3a4bdd506931c2731da5b296dde8638029ae2343e64daf0819f71aabb4752",
        "6786e633310830cb756e8ffde4a4bcb89bba25e1f4735e926ec57238591cc981",
        "1a4dc25ccae3b46628cfdf6b5abc607c27a44bf33dba7d6beede30a380f39f11",
        "bbbd06cdabc0855b8ec4b8dd78958cb031a5e927c772886e435d856c341981a7",
        "7f3864d9a8c095eb2335a587dc0dbaeea51ea43b9f0bd0693caf2810bf31ca84",
        "9a70b8c494b9f029d2d769a7737f4bdb4b5b2656d43f10430a36b66786911769",
        "be31593204045e3a81fe49e04f5d6eed2598882afdb728a3b487222f34bd6034",
        "26348c691374d9c55bf561607de34437b82468fcd4eeb8c9c311f947a3fc3e26",
        "901407e0e9e3b7affe3808f7117b3d6ddaba1eb8c576b7e688f0dc532c6bc8c2",
        "b1b9e91608fda58166d8ac930dc8565b1a571e190221409343be321332a0272d",
        "19dadf8b44a11a7285ee65768595fc065a0a1cf62557a57b8fc44a17983f29a1",
        "e10b78d8cd4451ba1fa0b58ac7240c2cbd4bdda89fa0ce51d596bb0e55cf3e30",
        "34b882d91e6227a6d10024c62f70fad5f5675f7cc918eb6fc33ce5b0840076a4",
        "eaa2dcb5b55c219c84b50b9866315e1fb5f71c615cb7b401ee9f62a3c59b0e93",
        "359f886c2d2ee902be7071a966a684b96bf05af750f728fa931e47770461f130",
        "d35d562064ebb5d18ee7735b0a7013c1444f933b17550e639eef7ddbd6c34dbc",
        "57bcc06c9541118dc2659facad17aa0ecf7749a4f9585aafad61b0d197545d58",
        "61f7100944205c1f5d1e9a44ebe650c35aef07ff0187b304008448e4cbb47a4e",
        "d6738d091d1e325a9ab9c9d1f40c4f5ca3c6d6e0295667c00e1e213d3f5d889f",
        "b9ec365df500000000000000000000000000000000000000020c131721248874",
        "5bd3419626853815b1661bcdfb8b6dd5bd885ef1d70191735b0931f8f60b3c3d",
        "6950b45b395ff5e73477cd0a96c4a9a3c84e20485d024ff7118eb3b5280e",
    );
}
