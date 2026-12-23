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
    signature: [u8; SIGNATURE_BYTES],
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
            signature,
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
        key: [u8; SIGNING_PUBLIC_KEY_BYTES],
    ) -> Result<Statement, StatementError> {
        Statement::open(bytes, place, |_| Some(key))
    }

    /// Opens `bytes` at [`place`] with `device`'s key as its signer's.
    fn open_as(bytes: &[u8], device: &DeviceKeys) -> Result<Statement, StatementError> {
        open_with(bytes, place(), device.public_keys().signing)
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
                open_with(&bytes, moved, device.public_keys().signing),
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
                device.public_keys().signing,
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
        assert!(open_with(&unhex(KAT_STATEMENT), place(), key).is_ok());
    }

    const KAT_STATEMENT: &str = concat!(
        "0201",
        "111bfd3a60882a68b35d9c58db91bfb30528639ae2fb6e757d703a470c1cb8f3",
        "0000000000000007",
        "7061796c6f6164",
        "7649aca2d44fbb4d4681530524b649a325fb91bf879b6cce01de79a9c17aec78",
        "11db9d8d657dc9871f2428972c05dd196e8e322c0f6ba6422c8e781af0623601",
    );
}
