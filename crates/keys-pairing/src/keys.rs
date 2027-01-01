//! The key sets a pairing binds: one account's keys, and one device's.
//!
//! Account keys (one set per account, the same on all of its devices):
//! - the **identity key** (composite ML-DSA-65 + Ed25519, [`crate::hybrid`]):
//!   signs as the account towards People,
//!   certifies its devices and its encryption key;
//! - the **encryption key** (X-Wing, [`crate::hybrid`]): what People seal
//!   envelopes to. Signing keys are never used for encryption;
//! - the **recovery key** (SLH-DSA-SHA2-128s, FIPS 205, [`crate::hybrid`]):
//!   the offline root. Its secret half exists only as the recovery secret
//!   handed back once at generation, for the person to record; an
//!   [`AccountKeys`] holds only its public half.
//!
//! Device keys (one set per device and account, generated on the device; the
//! private halves never leave it): a **signing key** (composite ML-DSA-65 +
//! Ed25519) and two
//! **encryption keys** (X-Wing) for the two protection classes: the **relay
//! key**, usable while the device is locked, and the **vault key**, behind
//! the app's unlock. The transport's endpoint identity and the document
//! author keys belong to the sync transport and are not generated here.
//!
//! **What the account identity key signs.** Every signature it makes is over
//! `lv_cat(label, fields...)` for one [`SignedStatement`], each with a label
//! of its own, so a signature made for one purpose can't be presented for
//! another. The enum is the whole list: a new purpose is a new variant with a
//! fresh label, and there is no way to sign under any other label.
//!
//! **What the recovery key signs.** Only [`RecoveryStatement`]s, over
//! `lv_cat(label, fields...)` with labels of their own, none shared with
//! [`SignedStatement`] or [`DeviceStatement`]. It signs two things: the
//! account's keys replaced after a theft, and the account's backup public
//! key. Its signatures are hedged (FIPS 205's default), so the same
//! statement signed twice gives two different signatures: whether two
//! recovery-signed records are the same is a question about what they sign,
//! never about their bytes.
//!
//! **Stored forms.** Each key set has a byte form for the platform's secure
//! storage, one per protection class, so nothing readable on a locked device
//! can decrypt a vault or act as the account:
//! - [`AccountKeys::to_stored`]: behind the app's unlock;
//! - [`DeviceSyncKeys::to_stored`] (signing and relay keys): readable after
//!   the device's first unlock, so an unattended device can keep syncing;
//! - [`DeviceVaultKey::to_stored`]: behind the app's unlock.
//!
//! A stored form is `[version, kind]` followed by the 32-byte secrets (and,
//! for an account, the recovery public key): a composite signing key as its
//! ML-DSA seed then its Ed25519 seed, and X-Wing seeds, each expanded on
//! load. It is a secret: it is handed back wiped-on-drop, and the caller must
//! not log it. Version 4 is the one whose signing keys are composite; a
//! version-3 form (an Ed25519 seed where the composite's two now sit), or
//! anything older, is refused, never read as the other. Every kind carries
//! the one version, so a store from before is refused whole rather than half
//! read.
//!
//! This module only generates, holds and serialises keys. Where the stored
//! forms are kept, and how the recovery secret is rendered for a person to
//! write down, is the caller's business.

use curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint};
use curve25519_dalek::montgomery::MontgomeryPoint;
use zeroize::Zeroizing;

use crate::PairingError;
use crate::cpace::lv_cat;
use crate::hybrid::{
    KemPublic, KemSecret, KeyId, KeyRole, RecoverySig, SIG_BYTES, SIG_PUBLIC_BYTES,
    SIG_SECRET_BYTES, SigPublic, SigSecret,
};
use crate::secret::Secret;

/// Length of an X25519 or Ed25519 public key, and of the 32-byte ids and
/// keys beside these sets (device and account ids, endpoint and author ids).
pub const PUBLIC_KEY_BYTES: usize = 32;
/// Length of a signing public key in these sets (the account identity key,
/// a device's signing key): a composite ML-DSA-65 + Ed25519 key.
pub const SIGNING_PUBLIC_KEY_BYTES: usize = SIG_PUBLIC_BYTES;
/// Length of an encryption public key in these sets: an X-Wing public key.
pub const ENCRYPTION_PUBLIC_KEY_BYTES: usize = crate::hybrid::KEM_PUBLIC_BYTES;
/// Length of a signature by a signing key in these sets: composite ML-DSA-65
/// + Ed25519.
pub const SIGNATURE_BYTES: usize = SIG_BYTES;
/// Length of the recovery secret: 128 bits.
pub const RECOVERY_SECRET_BYTES: usize = 16;
/// Length of the recovery public key: an SLH-DSA-SHA2-128s key, PK.seed
/// then PK.root.
pub const RECOVERY_PUBLIC_KEY_BYTES: usize = crate::hybrid::RECOVERY_PUBLIC_BYTES;
/// Length of a recovery signature: SLH-DSA-SHA2-128s.
pub const RECOVERY_SIGNATURE_BYTES: usize = crate::hybrid::RECOVERY_SIG_BYTES;
/// Length of a private seed or scalar (each half of a composite signing key's
/// seed, an X-Wing seed).
const SECRET_KEY_BYTES: usize = 32;

/// The version of every stored form. There is one, 4 (composite signing
/// keys); a form of any other version is refused as damaged.
const STORED_FORMAT_VERSION: u8 = 4;
/// What a stored form holds, so one kept in the wrong place is refused
/// rather than read as another kind.
const STORED_KIND_ACCOUNT: u8 = b'A';
const STORED_KIND_DEVICE_SYNC: u8 = b'S';
const STORED_KIND_DEVICE_VAULT: u8 = b'V';
pub(crate) const STORED_KIND_FLEET: u8 = b'F';
/// Length of a stored form's header: the version and the kind.
pub(crate) const STORED_HEADER_BYTES: usize = 2;
/// Length of an account's stored form: the header, the identity key's two
/// seeds, the encryption key's X-Wing seed and the recovery public key.
pub const ACCOUNT_STORED_BYTES: usize = STORED_HEADER_BYTES + 4 * SECRET_KEY_BYTES;
// A stored form's fields are all 32 bytes: seeds (a composite signing key's
// two halves), and the account's recovery public key.
const _: () = assert!(SIG_SECRET_BYTES == 2 * SECRET_KEY_BYTES);
const _: () = assert!(RECOVERY_PUBLIC_KEY_BYTES == SECRET_KEY_BYTES);
const _: () = assert!(crate::hybrid::KEM_SECRET_BYTES == SECRET_KEY_BYTES);

/// Why a stored form was refused. Neither means the stored item may be
/// deleted: a client keeps it and reports the problem, since a form from a
/// later build reads as damaged here and is still the only copy of the keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum StoredKeysError {
    /// It is tagged as a stored form of another kind, the account's handed
    /// in as a device's, say. The kind is read before the rest, so a form
    /// of another kind is reported as this whether or not it is intact.
    #[error("the stored keys are of another kind")]
    WrongKind,
    /// It is not a stored form at all, or one that is damaged.
    #[error("the stored keys are damaged")]
    Damaged,
}

/// Everything the account identity key signs. Each statement is signed over
/// `lv_cat(label, fields...)` with a label of its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignedStatement {
    /// A Person pairing's key set, as one role of one exchange (`protocol`).
    PersonKeys,
    /// A device's enrolment in the account: its public keys, its endpoint id
    /// and its document author id.
    DeviceEnrolment,
    /// A device's removal from the account: its id, which no enrolment of
    /// it outranks.
    DeviceTombstone,
    /// A vault's epoch: the vault id, the epoch and the id of the document
    /// that epoch syncs through.
    VaultEpoch,
    /// A Person's pin: the account public keys a verification pinned for
    /// one of the account's People, which device verified them, and when.
    PersonPin,
    /// The end of a Person who was never verified: a cancelled or declined
    /// invite, or a verification that ended on the dead end.
    PersonRetired,
    /// The account's fleet document moving on: the document it leaves, the
    /// new document's epoch, and a check that names the new document and its
    /// fleet key to whoever holds that key.
    FleetSuccessor,
    /// The devices that may hold a vault's secrets at one epoch, carried
    /// into a new fleet document by a removal: the vault id, its document
    /// at that epoch, the epoch and the devices.
    VaultCarriedMembers,
    /// The account's identity and encryption keys replaced without the
    /// recovery code, signed by the identity key being replaced: the same
    /// fields as [`RecoveryStatement::AccountReplaced`], under a label of
    /// its own.
    AccountReplaced,
    /// The account's identity, encryption and recovery keys replaced,
    /// signed by the identity key being replaced: the same fields as
    /// [`RecoveryStatement::RecoveryKeyReplaced`], under a label of its own.
    RecoveryKeyReplaced,
    /// A disaster-recovery backup, by the device that wrote it: the file's
    /// header and a hash of its payload ([`crate::backup`]).
    Backup,
    /// The end of a verified Person, and of the account's friendship with
    /// them, which no pin of theirs outranks.
    PersonRemoved,
    /// The document the account shares with one of its People, and the key
    /// to it.
    FriendshipLink,
    /// A record in a friendship's document, from one of its two accounts to
    /// the other. Which record it is, is part of what the signature covers.
    FriendshipRecord,
}

impl SignedStatement {
    const fn label(self) -> &'static [u8] {
        match self {
            Self::PersonKeys => b"keys-pairing person keys",
            Self::DeviceEnrolment => b"keys account device enrolment",
            Self::DeviceTombstone => b"keys account device tombstone",
            Self::VaultEpoch => b"keys account vault epoch",
            Self::PersonPin => b"keys account person pin",
            Self::PersonRetired => b"keys account person retired",
            Self::FleetSuccessor => b"keys account fleet successor",
            Self::VaultCarriedMembers => b"keys account vault carried members",
            Self::AccountReplaced => b"keys account replaced",
            Self::RecoveryKeyReplaced => b"keys account recovery key replaced",
            Self::Backup => b"keys account backup",
            Self::PersonRemoved => b"keys account person removed",
            Self::FriendshipLink => b"keys account friendship link",
            Self::FriendshipRecord => b"keys account friendship record",
        }
    }

    /// The bytes signed for this statement over `fields`.
    fn message(self, fields: &[&[u8]]) -> Zeroizing<Vec<u8>> {
        labelled_message(self.label(), fields)
    }

    /// Whether `signature` is the account identity key `identity`'s
    /// signature of this statement over `fields`, verified strictly.
    #[must_use]
    pub fn verify(
        self,
        identity: &[u8; SIGNING_PUBLIC_KEY_BYTES],
        fields: &[&[u8]],
        signature: &[u8; SIGNATURE_BYTES],
    ) -> bool {
        verify_signature(identity, &self.message(fields), signature)
    }
}

/// Everything the recovery key signs. Each statement is signed over
/// `lv_cat(label, fields...)` with a label of its own, none shared with
/// [`SignedStatement`] or [`DeviceStatement`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryStatement {
    /// The account's identity and encryption keys replaced, after a device
    /// was lost or stolen: the identity key replaced, the new identity and
    /// encryption keys, and the fleet successor the replacement travels
    /// with.
    AccountReplaced,
    /// The account's identity, encryption and recovery keys replaced, signed
    /// by the recovery key being replaced: what [`Self::AccountReplaced`]
    /// names but for its backup generation, and the new recovery key.
    RecoveryKeyReplaced,
    /// The new recovery key's own signature of the replacement that names
    /// it, over the same fields as [`Self::RecoveryKeyReplaced`]: whoever
    /// made the replacement holds the new recovery code.
    NewRecoveryKey,
    /// The account's backup public key: its suite, its generation, the key,
    /// and the account identity key at the time it was signed
    /// ([`crate::backup`]).
    BackupKey,
}

impl RecoveryStatement {
    const fn label(self) -> &'static [u8] {
        match self {
            Self::AccountReplaced => b"keys recovery account replaced",
            Self::RecoveryKeyReplaced => b"keys recovery recovery key replaced",
            Self::NewRecoveryKey => b"keys recovery new recovery key",
            Self::BackupKey => b"keys recovery backup key",
        }
    }

    /// Whether `signature` is the recovery key `recovery`'s SLH-DSA
    /// signature of this statement over `fields`.
    #[must_use]
    pub fn verify(
        self,
        recovery: &[u8; RECOVERY_PUBLIC_KEY_BYTES],
        fields: &[&[u8]],
        signature: &[u8; RECOVERY_SIGNATURE_BYTES],
    ) -> bool {
        RecoverySig::verify(recovery, &labelled_message(self.label(), fields), signature)
    }
}

/// Everything a device signing key signs. Each statement is signed over
/// `lv_cat(label, fields...)` with a label of its own, none of them shared
/// with [`SignedStatement`], so nothing a device signs can be read as
/// something the account identity key signed, or the other way round.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceStatement {
    /// The head of a device's copy of a vault: which content it published,
    /// in which document.
    VaultHead,
    /// A record in the account's fleet document. Which record it is, is
    /// part of what the signature covers.
    FleetRecord,
    /// A device asking to be enrolled: its own keys, its transport endpoint
    /// id and its document author id. The account's enrolment carries it,
    /// so no enrolment can name a device's id with keys or ids the device
    /// didn't choose, whoever holds the account identity key.
    Enrolment,
    /// The device ran a verification of a Person: the account it did so
    /// for, by its recovery key, and the keys the verification gave.
    PersonVerified,
    /// The device took up a friendship: the account it did so for, by its
    /// recovery key, the Person and the friendship's document and key.
    FriendshipLinked,
}

impl DeviceStatement {
    const fn label(self) -> &'static [u8] {
        match self {
            Self::VaultHead => b"keys device vault head",
            Self::FleetRecord => b"keys device fleet record",
            Self::Enrolment => b"keys device enrolment request",
            Self::PersonVerified => b"keys device person verified",
            Self::FriendshipLinked => b"keys device friendship linked",
        }
    }

    /// Whether `signature` is the device signing key `signer`'s signature
    /// of this statement over `fields`, verified strictly.
    #[must_use]
    pub fn verify(
        self,
        signer: &[u8; SIGNING_PUBLIC_KEY_BYTES],
        fields: &[&[u8]],
        signature: &[u8; SIGNATURE_BYTES],
    ) -> bool {
        verify_signature(signer, &labelled_message(self.label(), fields), signature)
    }
}

/// The bytes `statement` signs over `fields`, for tests that check a
/// signature by hand.
#[cfg(test)]
pub(crate) fn device_statement_message(statement: DeviceStatement, fields: &[&[u8]]) -> Vec<u8> {
    labelled_message(statement.label(), fields).to_vec()
}

/// `lv_cat(label, fields...)`: the bytes a statement's signature covers,
/// wiped after, as a friendship link's hold a key.
fn labelled_message(label: &[u8], fields: &[&[u8]]) -> Zeroizing<Vec<u8>> {
    let mut parts = Vec::with_capacity(fields.len() + 1);
    parts.push(label);
    parts.extend_from_slice(fields);
    Zeroizing::new(lv_cat(&parts))
}

/// Whether `key` is a usable Ed25519 public key: the canonical encoding of a
/// point in the prime-order subgroup, other than the identity. Canonical (it
/// re-encodes to the same bytes) so that one key has one byte string; in the
/// prime-order subgroup, because a key plus a point of small order is a
/// different byte string that its holder can still sign for (a signature
/// verifies for both whenever the challenge hash is a multiple of 8). Every
/// honestly generated key is a multiple of the base point, so is in it.
#[must_use]
pub fn ed25519_public_key_is_usable(key: &[u8; PUBLIC_KEY_BYTES]) -> bool {
    CompressedEdwardsY(*key)
        .decompress()
        .is_some_and(|point| point.compress().to_bytes() == *key && in_prime_order_subgroup(&point))
}

/// Whether `key` is a usable signing public key (the account identity key or
/// a device's signing key): a composite key whose Ed25519 half is usable
/// ([`ed25519_public_key_is_usable`]). Every ML-DSA-65 half decodes, each
/// key with one spelling.
#[must_use]
pub fn signing_public_key_is_usable(key: &[u8; SIGNING_PUBLIC_KEY_BYTES]) -> bool {
    SigPublic::from_bytes(key).is_ok()
}

/// The Ed25519 key within a signing key in these sets, which a device's
/// other keys (its endpoint and author keys, also Ed25519) must differ
/// from: the composite key's Ed25519 half.
#[must_use]
pub fn ed25519_half(key: &[u8; SIGNING_PUBLIC_KEY_BYTES]) -> [u8; PUBLIC_KEY_BYTES] {
    SigPublic::ed25519_half_of(key)
}

/// Whether `point` is in the prime-order subgroup and isn't the identity:
/// it has no small-order component, and isn't of small order itself.
fn in_prime_order_subgroup(point: &EdwardsPoint) -> bool {
    point.is_torsion_free() && !point.is_small_order()
}

/// Whether `key` is a usable X25519 public key: the canonical encoding (top
/// bit clear, below the field prime) of a point on the curve, not its twist,
/// in the prime-order subgroup and not the identity. Canonical, because
/// X25519 ignores the top bit and reduces the rest, so otherwise two byte
/// strings could be one key; in the prime-order subgroup, because X25519's
/// clamped scalar is a multiple of 8, so a key plus a point of small order
/// is a different byte string with exactly the key's agreements, and a
/// small-order key forces a known shared secret. Every honestly generated
/// key is a multiple of the base point, so is in it.
#[must_use]
pub fn x25519_public_key_is_usable(key: &[u8; PUBLIC_KEY_BYTES]) -> bool {
    // Either sign choice gives a point with the same small-order component.
    const EDWARDS_SIGN: u8 = 0;
    is_canonical_field_element(key)
        && MontgomeryPoint(*key)
            .to_edwards(EDWARDS_SIGN)
            .is_some_and(|point| in_prime_order_subgroup(&point))
}

/// The field prime 2²⁵⁵ − 19, little-endian.
const FIELD_PRIME: [u8; PUBLIC_KEY_BYTES] = {
    let mut prime = [0xff; PUBLIC_KEY_BYTES];
    prime[0] = 0xed;
    prime[PUBLIC_KEY_BYTES - 1] = 0x7f;
    prime
};

/// Whether `bytes`, little-endian, is a field element below the prime (which
/// also means its top bit is clear).
fn is_canonical_field_element(bytes: &[u8; PUBLIC_KEY_BYTES]) -> bool {
    // Compare from the most significant byte down.
    bytes.iter().rev().cmp(FIELD_PRIME.iter().rev()) == std::cmp::Ordering::Less
}

/// A stored form of `kind` holding `fields`, in an allocation sized once so
/// it never moves while it is written.
pub(crate) fn stored_form(kind: u8, fields: &[&[u8; SECRET_KEY_BYTES]]) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(Vec::with_capacity(
        STORED_HEADER_BYTES + fields.len() * SECRET_KEY_BYTES,
    ));
    out.extend_from_slice(&[STORED_FORMAT_VERSION, kind]);
    for field in fields {
        out.extend_from_slice(*field);
    }
    out
}

/// The `N` 32-byte fields of a stored form of `kind`, borrowed from it.
pub(crate) fn stored_fields<const N: usize>(
    stored: &[u8],
    kind: u8,
) -> Result<[&[u8; SECRET_KEY_BYTES]; N], StoredKeysError> {
    let (header, body) = stored
        .split_at_checked(STORED_HEADER_BYTES)
        .ok_or(StoredKeysError::Damaged)?;
    if header[0] != STORED_FORMAT_VERSION {
        return Err(StoredKeysError::Damaged);
    }
    if ![
        STORED_KIND_ACCOUNT,
        STORED_KIND_DEVICE_SYNC,
        STORED_KIND_DEVICE_VAULT,
        STORED_KIND_FLEET,
    ]
    .contains(&header[1])
    {
        return Err(StoredKeysError::Damaged);
    }
    if header[1] != kind {
        return Err(StoredKeysError::WrongKind);
    }
    let (fields, rest) = body.as_chunks::<SECRET_KEY_BYTES>();
    if fields.len() != N || !rest.is_empty() {
        return Err(StoredKeysError::Damaged);
    }
    Ok(std::array::from_fn(|index| &fields[index]))
}

pub(crate) fn random_secret() -> Result<Zeroizing<[u8; SECRET_KEY_BYTES]>, PairingError> {
    let mut bytes = Zeroizing::new([0u8; SECRET_KEY_BYTES]);
    crate::random::fill(bytes.as_mut()).map_err(|_| PairingError::Random)?;
    Ok(bytes)
}

/// A composite signing key from its two stored seeds (ML-DSA, then
/// Ed25519). [`SigSecret`] keeps its key in an allocation of its own that
/// wipes itself on drop, so moving the key set that holds it moves a pointer,
/// never the seed.
fn signing_key_from_seeds(
    mldsa: &[u8; SECRET_KEY_BYTES],
    ed25519: &[u8; SECRET_KEY_BYTES],
) -> SigSecret {
    let mut seeds = Zeroizing::new([0; SIG_SECRET_BYTES]);
    seeds[..SECRET_KEY_BYTES].copy_from_slice(mldsa);
    seeds[SECRET_KEY_BYTES..].copy_from_slice(ed25519);
    SigSecret::from_seeds(&seeds)
}

/// A composite signing key's two seeds, as a stored form holds them.
fn signing_key_seeds(key: &SigSecret) -> [&[u8; SECRET_KEY_BYTES]; 2] {
    const _: () = assert!(SIG_SECRET_BYTES == 2 * SECRET_KEY_BYTES);
    let (halves, _) = key.as_seeds().as_chunks::<SECRET_KEY_BYTES>();
    [&halves[0], &halves[1]]
}

fn random_signing_key() -> Result<SigSecret, PairingError> {
    SigSecret::generate().map_err(|_| PairingError::Random)
}

fn random_kem_secret() -> Result<KemSecret, PairingError> {
    KemSecret::generate().map_err(|_| PairingError::Random)
}

/// The recovery secret: 128 random bits from which the recovery signing key is
/// derived ([`RecoverySig::derive`]). Handed back once, at account generation, and never kept by
/// [`AccountKeys`]. It lives in an allocation of its own, is wiped on drop,
/// and is never printed by `Debug`.
pub struct RecoverySecret(Secret<RECOVERY_SECRET_BYTES>);

impl std::fmt::Debug for RecoverySecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RecoverySecret(<redacted>)")
    }
}

impl RecoverySecret {
    /// A fresh recovery secret, from the system random source.
    ///
    /// # Errors
    /// [`PairingError::Random`] if the system random source fails.
    pub fn generate() -> Result<Self, PairingError> {
        let mut secret = Self(Secret::zeroed());
        crate::random::fill(secret.0.as_mut()).map_err(|_| PairingError::Random)?;
        Ok(secret)
    }

    /// The recovery secret with these bytes: a recovery code read back in.
    /// The caller still owns, and must wipe, `bytes`.
    #[must_use]
    pub fn from_bytes(bytes: &[u8; RECOVERY_SECRET_BYTES]) -> Self {
        Self(Secret::copy_of(bytes))
    }

    /// The recovery public key, which every device of the account holds.
    /// Derives the key, so costs an SLH-DSA key generation.
    #[must_use]
    pub fn public_key(&self) -> [u8; RECOVERY_PUBLIC_KEY_BYTES] {
        RecoverySig::derive(self).public_key()
    }

    /// Signs `statement` over `fields` with the recovery signing key,
    /// hedged: the same statement signed twice gives two signatures.
    ///
    /// # Errors
    /// [`PairingError::Random`] if the system random source fails.
    pub fn sign_statement(
        &self,
        statement: RecoveryStatement,
        fields: &[&[u8]],
    ) -> Result<Box<[u8; RECOVERY_SIGNATURE_BYTES]>, PairingError> {
        RecoverySig::derive(self)
            .sign(&labelled_message(statement.label(), fields))
            .map(Box::new)
            .map_err(|_| PairingError::Random)
    }

    /// The recovery secret's raw bytes, for the caller to render as the
    /// recovery code.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; RECOVERY_SECRET_BYTES] {
        self.0.as_bytes()
    }
}

/// An account's public key set: what a Person verifies in a pairing. The
/// encryption key is an X-Wing key that passed its checks when it was read
/// ([`KemPublic::from_bytes`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountPublicKeys {
    pub identity: [u8; SIGNING_PUBLIC_KEY_BYTES],
    pub recovery: [u8; RECOVERY_PUBLIC_KEY_BYTES],
    pub encryption: KemPublic,
}

impl AccountPublicKeys {
    /// Whether all three are usable keys: the identity key a usable
    /// composite key ([`signing_public_key_is_usable`]), so its Ed25519 half
    /// is not a small-order key or another spelling of a key. The recovery
    /// key needs no check: any 32 bytes are an SLH-DSA public key (PK.seed,
    /// PK.root), each key with one spelling. The encryption key is usable by
    /// its type: it was checked as it was read. The identity key's signature
    /// is checked separately, strictly.
    #[must_use]
    pub fn are_well_formed(&self) -> bool {
        signing_public_key_is_usable(&self.identity)
    }

    /// The account's id: its identity key's [`KeyId`].
    #[must_use]
    pub fn identity_id(&self) -> KeyId {
        KeyId::of_signing_key(KeyRole::AccountIdentity, &self.identity)
    }
}

/// An account's keys as a device holds them: identity and encryption private
/// keys, and only the public half of the recovery key. Private halves are
/// wiped on drop.
pub struct AccountKeys {
    identity: SigSecret,
    encryption: KemSecret,
    recovery_public: [u8; RECOVERY_PUBLIC_KEY_BYTES],
}

impl AccountKeys {
    /// Generates a fresh account: identity, encryption and recovery keys. The
    /// recovery secret comes back separately, once; the returned
    /// [`AccountKeys`] doesn't keep it.
    ///
    /// # Errors
    /// [`PairingError::Random`] if the system random source fails.
    pub fn generate() -> Result<(Self, RecoverySecret), PairingError> {
        let recovery = RecoverySecret::generate()?;
        let keys = Self::fresh_under(recovery.public_key())?;
        Ok((keys, recovery))
    }

    /// Fresh identity and encryption keys under the same recovery key: what
    /// replaces the account's keys after a device holding them was lost or
    /// stolen. The recovery key, which no device holds, stays.
    ///
    /// # Errors
    /// [`PairingError::Random`] if the system random source fails.
    pub fn replaced(&self) -> Result<Self, PairingError> {
        Self::fresh_under(self.recovery_public)
    }

    /// Fresh identity and encryption keys under the recovery key of
    /// `new_code`: what replaces the account's keys along with its recovery
    /// code.
    ///
    /// # Errors
    /// [`PairingError::Random`] if the system random source fails.
    pub fn replaced_under(new_code: &RecoverySecret) -> Result<Self, PairingError> {
        Self::fresh_under(new_code.public_key())
    }

    fn fresh_under(recovery_public: [u8; RECOVERY_PUBLIC_KEY_BYTES]) -> Result<Self, PairingError> {
        Ok(Self {
            identity: random_signing_key()?,
            encryption: random_kem_secret()?,
            recovery_public,
        })
    }

    /// The stored form: the identity key's two seeds, encryption key's
    /// X-Wing seed, recovery public key. Behind the app's unlock.
    #[must_use]
    pub fn to_stored(&self) -> Zeroizing<Vec<u8>> {
        let [mldsa, ed25519] = signing_key_seeds(&self.identity);
        stored_form(
            STORED_KIND_ACCOUNT,
            &[
                mldsa,
                ed25519,
                self.encryption.as_seed(),
                &self.recovery_public,
            ],
        )
    }

    /// Reads a stored form back. The caller still owns, and must wipe,
    /// `stored`.
    ///
    /// # Errors
    /// [`StoredKeysError`] if `stored` isn't an account's stored form.
    pub fn from_stored(stored: &[u8]) -> Result<Self, StoredKeysError> {
        let [mldsa, ed25519, encryption, recovery_public] =
            stored_fields(stored, STORED_KIND_ACCOUNT)?;
        Ok(Self {
            identity: signing_key_from_seeds(mldsa, ed25519),
            encryption: KemSecret::from_seed(encryption),
            recovery_public: *recovery_public,
        })
    }

    /// Signs `statement` over `fields` with the identity key.
    #[must_use]
    pub fn sign_statement(
        &self,
        statement: SignedStatement,
        fields: &[&[u8]],
    ) -> [u8; SIGNATURE_BYTES] {
        self.identity.sign(&statement.message(fields))
    }

    /// All three public keys. Computing the encryption public key expands
    /// the X-Wing seed; where only one key is wanted, ask for it alone.
    #[must_use]
    pub fn public_keys(&self) -> AccountPublicKeys {
        AccountPublicKeys {
            identity: self.identity_public_key(),
            recovery: self.recovery_public,
            encryption: self.encryption.public_key(),
        }
    }

    /// The identity public key, which the signing key holds already.
    #[must_use]
    pub fn identity_public_key(&self) -> [u8; SIGNING_PUBLIC_KEY_BYTES] {
        self.identity.public_key().to_bytes()
    }

    /// The account's id: its identity key's [`KeyId`].
    #[must_use]
    pub fn identity_id(&self) -> KeyId {
        KeyId::of_signing_key(KeyRole::AccountIdentity, &self.identity_public_key())
    }

    /// The recovery public key, which is stored as it is.
    #[must_use]
    pub fn recovery_public_key(&self) -> [u8; RECOVERY_PUBLIC_KEY_BYTES] {
        self.recovery_public
    }

    /// Registers both identity seeds and the encryption secret with the
    /// freed-memory watch, by reference, so the test makes no copy of its
    /// own.
    #[cfg(test)]
    pub(crate) fn watch_secrets(&self) {
        crate::heap_watch::register_in_parts(self.identity.as_seeds());
        crate::heap_watch::register(self.encryption.as_seed());
    }
}

/// Verifies a composite signature by `public_key` over `message`: both
/// halves, each strictly (no small-order Ed25519 key, no malleable
/// signatures). Inside a [`crate::verified_once::VerifiedOnce::scope`], one
/// already found good over these exact bytes under this key is taken from
/// its memory.
#[must_use]
pub fn verify_signature(
    public_key: &[u8; SIGNING_PUBLIC_KEY_BYTES],
    message: &[u8],
    signature: &[u8; SIGNATURE_BYTES],
) -> bool {
    crate::verified_once::verify_in_scope(public_key, message, signature).unwrap_or_else(|| {
        SigPublic::from_bytes(public_key).is_ok_and(|key| key.verify(message, signature))
    })
}

/// A device's public key set: what goes into its roster entry. The relay
/// and vault keys are X-Wing keys that passed their checks when they were
/// read ([`KemPublic::from_bytes`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DevicePublicKeys {
    pub signing: [u8; SIGNING_PUBLIC_KEY_BYTES],
    pub relay: KemPublic,
    pub vault: KemPublic,
}

impl DevicePublicKeys {
    /// The device's id in the account: its signing key's [`KeyId`].
    #[must_use]
    pub fn device_id(&self) -> KeyId {
        KeyId::of_signing_key(KeyRole::Device, &self.signing)
    }
}

/// One device's keys, as generated. Private halves are wiped on drop.
///
/// The keys belong to two protection classes, so they are stored, and can be
/// held, apart: [`DeviceSyncKeys`] (readable after the device's first
/// unlock) and [`DeviceVaultKey`] (behind the app's unlock).
pub struct DeviceKeys {
    sync: DeviceSyncKeys,
    vault: DeviceVaultKey,
}

impl DeviceKeys {
    /// Generates a fresh device key set.
    ///
    /// # Errors
    /// [`PairingError::Random`] if the system random source fails.
    pub fn generate() -> Result<Self, PairingError> {
        Ok(Self {
            sync: DeviceSyncKeys {
                signing: random_signing_key()?,
                relay: random_kem_secret()?,
            },
            vault: DeviceVaultKey(random_kem_secret()?),
        })
    }

    /// The key set from its two halves, as they are stored apart.
    #[must_use]
    pub fn from_parts(sync: DeviceSyncKeys, vault: DeviceVaultKey) -> Self {
        Self { sync, vault }
    }

    #[must_use]
    pub fn public_keys(&self) -> DevicePublicKeys {
        DevicePublicKeys {
            signing: self.sync.signing_public_key(),
            relay: self.sync.relay_public_key(),
            vault: self.vault.public_key(),
        }
    }

    #[must_use]
    pub fn sync_keys(&self) -> &DeviceSyncKeys {
        &self.sync
    }

    #[must_use]
    pub fn vault_key(&self) -> &DeviceVaultKey {
        &self.vault
    }
}

/// A device's signing and relay keys: what it needs to keep syncing while
/// the app is locked. Readable after the device's first unlock.
pub struct DeviceSyncKeys {
    signing: SigSecret,
    relay: KemSecret,
}

impl DeviceSyncKeys {
    /// The signing public key, which a device's enrolment carries and its
    /// statements are verified against.
    #[must_use]
    pub fn signing_public_key(&self) -> [u8; SIGNING_PUBLIC_KEY_BYTES] {
        self.signing.public_key().to_bytes()
    }

    /// The device's id in the account: its signing key's [`KeyId`].
    #[must_use]
    pub fn device_id(&self) -> KeyId {
        KeyId::of_signing_key(KeyRole::Device, &self.signing_public_key())
    }

    #[must_use]
    pub fn relay_public_key(&self) -> KemPublic {
        self.relay.public_key()
    }

    /// Signs `statement` over `fields` with the device signing key. The
    /// signing key signs nothing else.
    #[must_use]
    pub fn sign_statement(
        &self,
        statement: DeviceStatement,
        fields: &[&[u8]],
    ) -> [u8; SIGNATURE_BYTES] {
        self.signing
            .sign(&labelled_message(statement.label(), fields))
    }

    /// The stored form: the signing key's two seeds, relay key's X-Wing
    /// seed.
    #[must_use]
    pub fn to_stored(&self) -> Zeroizing<Vec<u8>> {
        let [mldsa, ed25519] = signing_key_seeds(&self.signing);
        stored_form(
            STORED_KIND_DEVICE_SYNC,
            &[mldsa, ed25519, self.relay.as_seed()],
        )
    }

    /// Reads a stored form back. The caller still owns, and must wipe,
    /// `stored`.
    ///
    /// # Errors
    /// [`StoredKeysError`] if `stored` isn't a device's stored sync keys.
    pub fn from_stored(stored: &[u8]) -> Result<Self, StoredKeysError> {
        let [mldsa, ed25519, relay] = stored_fields(stored, STORED_KIND_DEVICE_SYNC)?;
        Ok(Self {
            signing: signing_key_from_seeds(mldsa, ed25519),
            relay: KemSecret::from_seed(relay),
        })
    }

    /// The relay key's secret, which opens what is sealed to the relay key.
    pub(crate) fn relay_secret(&self) -> &KemSecret {
        &self.relay
    }

    #[cfg(test)]
    fn watch_secrets(&self) {
        crate::heap_watch::register_in_parts(self.signing.as_seeds());
        crate::heap_watch::register(self.relay.as_seed());
    }
}

/// A device's vault key: what opens the vault secrets sealed to the device.
/// Behind the app's unlock.
pub struct DeviceVaultKey(KemSecret);

impl DeviceVaultKey {
    pub(crate) fn secret(&self) -> &KemSecret {
        &self.0
    }

    #[must_use]
    pub fn public_key(&self) -> KemPublic {
        self.0.public_key()
    }

    /// The stored form: the vault key's X-Wing seed.
    #[must_use]
    pub fn to_stored(&self) -> Zeroizing<Vec<u8>> {
        stored_form(STORED_KIND_DEVICE_VAULT, &[self.0.as_seed()])
    }

    /// Reads a stored form back. The caller still owns, and must wipe,
    /// `stored`.
    ///
    /// # Errors
    /// [`StoredKeysError`] if `stored` isn't a device's stored vault key.
    pub fn from_stored(stored: &[u8]) -> Result<Self, StoredKeysError> {
        let [vault] = stored_fields(stored, STORED_KIND_DEVICE_VAULT)?;
        Ok(Self(KemSecret::from_seed(vault)))
    }

    #[cfg(test)]
    fn watch_secrets(&self) {
        crate::heap_watch::register(self.0.as_seed());
    }
}

#[cfg(test)]
mod tests {
    use sha2::Digest as _;

    use super::*;

    #[test]
    fn account_keys_are_distinct_and_recovery_derives() {
        let (keys, recovery) = AccountKeys::generate().expect("rng");
        let public = keys.public_keys();
        // The identity and recovery keys differ even in kind (composite and
        // SLH-DSA), so the identity key can't be the recovery key.
        assert_ne!(ed25519_half(&public.identity), public.recovery);
        assert_eq!(RecoverySig::derive(&recovery).public_key(), public.recovery);

        let (other, _) = AccountKeys::generate().expect("rng");
        assert_ne!(other.public_keys(), public);
    }

    #[test]
    fn identity_signatures_verify_and_bind_the_message() {
        let (keys, _) = AccountKeys::generate().expect("rng");
        let identity = keys.public_keys().identity;
        let statement = SignedStatement::DeviceEnrolment;
        let signature = keys.sign_statement(statement, &[b"message"]);
        assert!(statement.verify(&identity, &[b"message"], &signature));
        assert!(!statement.verify(&identity, &[b"messagf"], &signature));
        let (other, _) = AccountKeys::generate().expect("rng");
        assert!(!statement.verify(&other.public_keys().identity, &[b"message"], &signature));
    }

    #[test]
    fn device_statements_verify_bind_the_message_and_stay_apart_from_the_account() {
        let device = DeviceKeys::generate().expect("rng");
        let signer = device.public_keys().signing;
        let statement = DeviceStatement::VaultHead;
        let signature = device.sync_keys().sign_statement(statement, &[b"message"]);
        assert!(statement.verify(&signer, &[b"message"], &signature));
        assert!(!statement.verify(&signer, &[b"messagf"], &signature));
        let other = DeviceKeys::generate().expect("rng").public_keys().signing;
        assert!(!statement.verify(&other, &[b"message"], &signature));

        // Every label is different, across both registries: a device
        // signature can never pass as the account's over the same fields,
        // even if the two keys were one, nor one statement as another.
        let labels = [
            DeviceStatement::VaultHead.label(),
            DeviceStatement::FleetRecord.label(),
            DeviceStatement::Enrolment.label(),
            DeviceStatement::PersonVerified.label(),
            DeviceStatement::FriendshipLinked.label(),
            SignedStatement::PersonKeys.label(),
            SignedStatement::DeviceEnrolment.label(),
            SignedStatement::DeviceTombstone.label(),
            SignedStatement::VaultEpoch.label(),
            SignedStatement::PersonPin.label(),
            SignedStatement::PersonRetired.label(),
            SignedStatement::FleetSuccessor.label(),
            SignedStatement::VaultCarriedMembers.label(),
            SignedStatement::AccountReplaced.label(),
            SignedStatement::RecoveryKeyReplaced.label(),
            SignedStatement::Backup.label(),
            SignedStatement::PersonRemoved.label(),
            SignedStatement::FriendshipLink.label(),
            SignedStatement::FriendshipRecord.label(),
            RecoveryStatement::AccountReplaced.label(),
            RecoveryStatement::RecoveryKeyReplaced.label(),
            RecoveryStatement::NewRecoveryKey.label(),
            RecoveryStatement::BackupKey.label(),
        ];
        for (index, label) in labels.iter().enumerate() {
            assert!(!labels[index + 1..].contains(label), "{label:?} twice");
        }
    }

    #[test]
    fn recovery_signatures_verify_and_stay_apart_from_the_identity_key() {
        let (keys, recovery) = AccountKeys::generate().expect("rng");
        let public = keys.public_keys();
        let statement = RecoveryStatement::AccountReplaced;
        let signature = recovery
            .sign_statement(statement, &[b"message"])
            .expect("rng");
        assert!(statement.verify(&public.recovery, &[b"message"], &signature));
        assert!(!statement.verify(&public.recovery, &[b"messagf"], &signature));
        // Under another label (the other recovery statement), it isn't.
        assert!(!RecoveryStatement::BackupKey.verify(&public.recovery, &[b"message"], &signature));
        // Hedged: signing again gives another signature, which verifies too.
        let again = recovery
            .sign_statement(statement, &[b"message"])
            .expect("rng");
        assert_ne!(again, signature);
        assert!(statement.verify(&public.recovery, &[b"message"], &again));
        // The identity key's signature (composite) is no recovery signature:
        // the two differ even in length, so neither can be presented as the
        // other.
        let by_identity = keys.sign_statement(SignedStatement::FleetSuccessor, &[b"message"]);
        assert_ne!(by_identity.len(), signature.len());
    }

    #[test]
    fn a_failing_source_signs_nothing_for_the_recovery_key() {
        let (_, recovery) = AccountKeys::generate().expect("rng");
        crate::random::scripted::with_seed(b"failing", || {
            crate::random::scripted::set_failing(true);
            assert_eq!(
                recovery
                    .sign_statement(RecoveryStatement::BackupKey, &[b"m"])
                    .err(),
                Some(PairingError::Random)
            );
        });
    }

    #[test]
    fn replaced_account_keys_are_fresh_under_the_same_recovery_key() {
        let (keys, recovery) = AccountKeys::generate().expect("rng");
        let replaced = keys.replaced().expect("rng").public_keys();
        let public = keys.public_keys();
        assert_eq!(replaced.recovery, public.recovery);
        assert_eq!(replaced.recovery, recovery.public_key());
        assert_ne!(replaced.identity, public.identity);
        assert_ne!(replaced.encryption, public.encryption);
        assert!(replaced.are_well_formed());
    }

    #[test]
    fn account_keys_replaced_with_a_new_code_are_under_its_recovery_key() {
        let (keys, old_code) = AccountKeys::generate().expect("rng");
        let new_code = RecoverySecret::generate().expect("rng");
        assert_ne!(new_code.public_key(), old_code.public_key());
        let replaced = AccountKeys::replaced_under(&new_code)
            .expect("rng")
            .public_keys();
        assert_eq!(replaced.recovery, new_code.public_key());
        assert_ne!(replaced.identity, keys.identity_public_key());
        assert!(replaced.are_well_formed());
    }

    #[test]
    fn device_keys_are_distinct() {
        let device = DeviceKeys::generate().expect("rng");
        let public = device.public_keys();
        assert_ne!(public.relay, public.vault);
        assert_ne!(DeviceKeys::generate().expect("rng").public_keys(), public);
    }

    /// RFC 8032 §7.1 TEST 1: the Ed25519 half of a composite key read from
    /// its two stored seeds is the Ed25519 public key for the second, so the
    /// seeds are stored ML-DSA first.
    #[test]
    fn a_signing_keys_ed25519_half_matches_rfc8032() {
        let key = signing_key_from_seeds(
            &[0x5a; SECRET_KEY_BYTES],
            &hex32("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"),
        );
        assert_eq!(
            ed25519_half(&key.public_key().to_bytes()),
            hex32("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
        );
        let [mldsa, ed25519] = signing_key_seeds(&key);
        assert_eq!(mldsa, &[0x5a; SECRET_KEY_BYTES]);
        assert_eq!(
            ed25519,
            &hex32("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
        );
    }

    /// `key` with its Ed25519 half replaced by `half`.
    fn with_ed25519_half(
        key: &[u8; SIGNING_PUBLIC_KEY_BYTES],
        half: [u8; PUBLIC_KEY_BYTES],
    ) -> [u8; SIGNING_PUBLIC_KEY_BYTES] {
        let mut key = *key;
        *key.last_chunk_mut().expect("the Ed25519 half") = half;
        key
    }

    #[test]
    fn account_keys_survive_their_stored_form() {
        let (keys, recovery) = AccountKeys::generate().expect("rng");
        let stored = keys.to_stored();
        let restored = AccountKeys::from_stored(&stored).expect("restores");
        assert_eq!(restored.public_keys(), keys.public_keys());
        assert_eq!(restored.public_keys().recovery, recovery.public_key());
        // The restored identity key signs as the original.
        let signature = restored.sign_statement(SignedStatement::DeviceEnrolment, &[b"x"]);
        assert!(SignedStatement::DeviceEnrolment.verify(
            &keys.public_keys().identity,
            &[b"x"],
            &signature
        ));
    }

    #[test]
    fn device_keys_survive_their_stored_forms_apart() {
        let device = DeviceKeys::generate().expect("rng");
        let public = device.public_keys();
        let sync = DeviceSyncKeys::from_stored(&device.sync_keys().to_stored()).expect("sync");
        let vault = DeviceVaultKey::from_stored(&device.vault_key().to_stored()).expect("vault");
        assert_eq!(sync.signing_public_key(), public.signing);
        assert_eq!(sync.relay_public_key(), public.relay);
        assert_eq!(vault.public_key(), public.vault);
    }

    #[test]
    fn a_stored_form_of_another_kind_is_refused_as_such() {
        let (account, _) = AccountKeys::generate().expect("rng");
        let device = DeviceKeys::generate().expect("rng");
        let account_form = account.to_stored();
        let sync_form = device.sync_keys().to_stored();
        let vault_form = device.vault_key().to_stored();
        assert_eq!(
            DeviceVaultKey::from_stored(&account_form).err(),
            Some(StoredKeysError::WrongKind)
        );
        assert_eq!(
            AccountKeys::from_stored(&sync_form).err(),
            Some(StoredKeysError::WrongKind)
        );
        assert_eq!(
            DeviceSyncKeys::from_stored(&vault_form).err(),
            Some(StoredKeysError::WrongKind)
        );
    }

    #[test]
    fn a_damaged_stored_form_is_refused() {
        let (account, _) = AccountKeys::generate().expect("rng");
        let form = account.to_stored();
        // Every truncation, and one byte too many.
        for len in 0..form.len() {
            assert_eq!(
                AccountKeys::from_stored(&form[..len]).err(),
                Some(StoredKeysError::Damaged),
                "length {len}"
            );
        }
        let mut long = form.to_vec();
        long.push(0);
        assert_eq!(
            AccountKeys::from_stored(&long).err(),
            Some(StoredKeysError::Damaged)
        );
        // Another version (version 1's X25519 secrets and version 2's
        // Ed25519 recovery key among them), and an unknown kind.
        for (index, value) in [(0, 1), (0, 2), (0, STORED_FORMAT_VERSION + 1), (1, b'?')] {
            let mut bad = form.to_vec();
            bad[index] = value;
            assert_eq!(
                AccountKeys::from_stored(&bad).err(),
                Some(StoredKeysError::Damaged)
            );
        }
    }

    #[test]
    fn stored_forms_leave_no_secret_in_freed_memory() {
        crate::heap_watch::start();
        let (account, _) = AccountKeys::generate().expect("rng");
        account.watch_secrets();
        let device = DeviceKeys::generate().expect("rng");
        device.sync_keys().watch_secrets();
        device.vault_key().watch_secrets();
        let account_form = account.to_stored();
        let sync_form = device.sync_keys().to_stored();
        let vault_form = device.vault_key().to_stored();
        let restored = (
            AccountKeys::from_stored(&account_form).expect("account"),
            DeviceSyncKeys::from_stored(&sync_form).expect("sync"),
            DeviceVaultKey::from_stored(&vault_form).expect("vault"),
        );
        drop((
            account_form,
            sync_form,
            vault_form,
            restored,
            account,
            device,
        ));
        assert_eq!(
            crate::heap_watch::finish(),
            0,
            "a block was freed holding a secret"
        );
    }

    #[test]
    fn a_recovery_secret_read_back_derives_the_same_key() {
        let (keys, recovery) = AccountKeys::generate().expect("rng");
        let read_back = RecoverySecret::from_bytes(recovery.as_bytes());
        assert_eq!(read_back.public_key(), keys.public_keys().recovery);
    }

    #[test]
    fn a_statement_signature_doesnt_verify_as_another_statement() {
        let (keys, _) = AccountKeys::generate().expect("rng");
        let identity = keys.public_keys().identity;
        let fields: [&[u8]; 2] = [b"one", b"two"];
        let signature = keys.sign_statement(SignedStatement::DeviceEnrolment, &fields);
        assert!(SignedStatement::DeviceEnrolment.verify(&identity, &fields, &signature));
        assert!(!SignedStatement::PersonKeys.verify(&identity, &fields, &signature));
        // The fields are length-prefixed: moving a byte across a boundary
        // is a different statement.
        assert!(!SignedStatement::DeviceEnrolment.verify(&identity, &[b"onet", b"wo"], &signature));
    }

    /// An X25519 public key, as X-Wing's X25519 half is.
    fn x25519_public() -> [u8; PUBLIC_KEY_BYTES] {
        MontgomeryPoint::mul_base_clamped(*random_secret().expect("rng")).to_bytes()
    }

    /// One key, one byte string: aliases of a key (X25519's ignored top bit,
    /// either encoding at or above the field prime) are refused.
    #[test]
    fn public_key_checks_refuse_non_canonical_encodings() {
        let (keys, _) = AccountKeys::generate().expect("rng");
        let public = keys.public_keys();
        let mut top_bit = x25519_public();
        top_bit[PUBLIC_KEY_BYTES - 1] ^= 0x80;
        assert!(!x25519_public_key_is_usable(&top_bit));
        // p + 9: the X25519 base point's u, unreduced (0xed + 9 carries
        // nothing).
        let mut base_plus_p = FIELD_PRIME;
        base_plus_p[0] += 9;
        assert!(!x25519_public_key_is_usable(&base_plus_p));
        let mut base = [0u8; PUBLIC_KEY_BYTES];
        base[0] = 9;
        assert!(x25519_public_key_is_usable(&base));
        assert!(!x25519_public_key_is_usable(&FIELD_PRIME));
        // Ed25519: y at or above the prime, with either sign bit.
        for offset in [3u8, 4, 9, 14] {
            let mut alias = FIELD_PRIME;
            alias[0] = 0xed + offset;
            for sign in [0, 0x80] {
                alias[PUBLIC_KEY_BYTES - 1] = 0x7f | sign;
                assert!(!ed25519_public_key_is_usable(&alias), "p + {offset}");
            }
        }
        assert!(ed25519_public_key_is_usable(&ed25519_half(
            &public.identity
        )));
    }

    /// A key plus a point of small order is another encoding of no use: it
    /// differs from the key, isn't itself of small order, but X25519's
    /// clamped scalar (a multiple of 8) can't tell it from the key, and an
    /// Ed25519 signer for the key can sign for it in a few tries. So a key
    /// must also have no small-order component.
    #[test]
    fn public_key_checks_refuse_keys_with_a_torsion_component() {
        use curve25519_dalek::constants::EIGHT_TORSION;
        let (keys, _) = AccountKeys::generate().expect("rng");
        let public = keys.public_keys();
        let torsion = EIGHT_TORSION[1];

        let honest = x25519_public();
        let encryption = MontgomeryPoint(honest).to_edwards(0).expect("on the curve");
        let aliased = (encryption + torsion).to_montgomery().to_bytes();
        assert_ne!(aliased, honest);
        // The same key agreement as the honest key, for every secret.
        let secret = [0x5a; SECRET_KEY_BYTES];
        assert_eq!(
            MontgomeryPoint(aliased).mul_clamped(secret),
            MontgomeryPoint(honest).mul_clamped(secret)
        );
        assert!(x25519_public_key_is_usable(&honest));
        assert!(!x25519_public_key_is_usable(&aliased));

        let half = ed25519_half(&public.identity);
        let identity = CompressedEdwardsY(half).decompress().expect("on the curve");
        let aliased = (identity + torsion).compress().to_bytes();
        assert_ne!(aliased, half);
        assert!(ed25519_public_key_is_usable(&half));
        assert!(!ed25519_public_key_is_usable(&aliased));
        assert!(signing_public_key_is_usable(&public.identity));
        assert!(!signing_public_key_is_usable(&with_ed25519_half(
            &public.identity,
            aliased
        )));
    }

    /// A Person's key set is refused if any of its three keys is another
    /// spelling of a key, the identity key included.
    #[test]
    fn a_key_set_with_a_torsion_component_is_not_well_formed() {
        use curve25519_dalek::constants::EIGHT_TORSION;
        let (keys, _) = AccountKeys::generate().expect("rng");
        let public = keys.public_keys();
        assert!(public.are_well_formed());
        let identity = CompressedEdwardsY(ed25519_half(&public.identity))
            .decompress()
            .expect("on the curve");
        let aliased = AccountPublicKeys {
            identity: with_ed25519_half(
                &public.identity,
                (identity + EIGHT_TORSION[1]).compress().to_bytes(),
            ),
            ..public
        };
        assert!(!aliased.are_well_formed());
    }

    #[test]
    fn public_key_checks_refuse_small_order_points() {
        assert!(!ed25519_public_key_is_usable(&IDENTITY_POINT));
        assert!(!x25519_public_key_is_usable(&[0; PUBLIC_KEY_BYTES]));
        let (keys, _) = AccountKeys::generate().expect("rng");
        let public = keys.public_keys();
        assert!(signing_public_key_is_usable(&public.identity));
        assert!(!signing_public_key_is_usable(&with_ed25519_half(
            &public.identity,
            IDENTITY_POINT
        )));
        assert!(x25519_public_key_is_usable(&x25519_public()));
    }

    /// The Edwards identity point's encoding: a valid point of small order.
    const IDENTITY_POINT: [u8; PUBLIC_KEY_BYTES] = {
        let mut point = [0u8; PUBLIC_KEY_BYTES];
        point[0] = 1;
        point
    };

    /// The stored forms' bytes, pinned with literal headers (version 4;
    /// kinds `A`, `S`, `V`) so a change to the format can't pass unnoticed:
    /// every existing device's keys would stop reading. Also pins the
    /// recovery key's derivation from its secret, each X-Wing seed's public
    /// key and each composite signing key (by SHA-256: they are 1,216 and
    /// 1,984 bytes). The composite keys' digests were computed apart from
    /// this crate, with OpenSSL's ML-DSA-65 from its seed and Ed25519.
    #[test]
    fn stored_forms_known_answers() {
        let recovery = RecoverySecret::from_bytes(&[0x33; RECOVERY_SECRET_BYTES]);
        assert_eq!(hex(&recovery.public_key()), KAT_RECOVERY_PUBLIC);

        let mut account_form = vec![0x04, 0x41];
        account_form.extend_from_slice(&[0x10; SECRET_KEY_BYTES]);
        account_form.extend_from_slice(&[0x11; SECRET_KEY_BYTES]);
        account_form.extend_from_slice(&[0x22; SECRET_KEY_BYTES]);
        account_form.extend_from_slice(&recovery.public_key());
        let account = AccountKeys::from_stored(&account_form).expect("pinned account form");
        let public = account.public_keys();
        // The Ed25519 half is the key for its seed alone (unchanged from
        // when the identity key was Ed25519); the whole key is pinned by
        // digest.
        assert_eq!(hex(&ed25519_half(&public.identity)), KAT_IDENTITY_ED25519);
        assert_eq!(digest_bytes(&public.identity), KAT_IDENTITY);
        assert_eq!(digest(&public.encryption), KAT_ENCRYPTION);
        assert_eq!(account.to_stored().as_slice(), account_form.as_slice());

        let mut sync_form = vec![0x04, 0x53];
        sync_form.extend_from_slice(&[0x43; SECRET_KEY_BYTES]);
        sync_form.extend_from_slice(&[0x44; SECRET_KEY_BYTES]);
        sync_form.extend_from_slice(&[0x55; SECRET_KEY_BYTES]);
        let sync = DeviceSyncKeys::from_stored(&sync_form).expect("pinned sync form");
        assert_eq!(
            hex(&ed25519_half(&sync.signing_public_key())),
            KAT_SIGNING_ED25519
        );
        assert_eq!(digest_bytes(&sync.signing_public_key()), KAT_SIGNING);
        assert_eq!(digest(&sync.relay_public_key()), KAT_RELAY);
        assert_eq!(sync.to_stored().as_slice(), sync_form.as_slice());

        let mut vault_form = vec![0x04, 0x56];
        vault_form.extend_from_slice(&[0x66; SECRET_KEY_BYTES]);
        let vault = DeviceVaultKey::from_stored(&vault_form).expect("pinned vault form");
        assert_eq!(digest(&vault.public_key()), KAT_VAULT);
        assert_eq!(vault.to_stored().as_slice(), vault_form.as_slice());
    }

    const KAT_RECOVERY_PUBLIC: &str =
        "3a3a5073d01e443dac39802e8da242d239c91435f5bbf38a68ccc6f5a41c27b0";
    const KAT_IDENTITY_ED25519: &str =
        "d04ab232742bb4ab3a1368bd4615e4e6d0224ab71a016baf8520a332c9778737";
    const KAT_IDENTITY: &str = "ec7d94736ccc572102ccc40ac50854e00aba011a781e52966553d5592267acd2";
    const KAT_ENCRYPTION: &str = "efa4292736dc4550e9e73c92b3736fbe48757cc0516d9b5468be59ce270227ad";
    const KAT_SIGNING_ED25519: &str =
        "d759793bbc13a2819a827c76adb6fba8a49aee007f49f2d0992d99b825ad2c48";
    const KAT_SIGNING: &str = "9ea902ed13ce91cfab8fa67bebd409f427c93624e163162af6f43c7510d4b411";
    const KAT_RELAY: &str = "d05c159f31d8ed88cb2d544e09f94a95cb95480b93853858587656d51f36e08e";
    const KAT_VAULT: &str = "70306d5fb0ace4f97b7d621d3e72c141045149a18823d3d41600dae878eba58a";

    /// SHA-256 of an X-Wing public key, in hex.
    fn digest(key: &KemPublic) -> String {
        digest_bytes(&key.to_bytes())
    }

    /// SHA-256 of `bytes`, in hex.
    fn digest_bytes(bytes: &[u8]) -> String {
        hex(&sha2::Sha256::digest(bytes))
    }

    fn hex(bytes: &[u8]) -> String {
        use std::fmt::Write as _;
        bytes.iter().fold(String::new(), |mut out, byte| {
            write!(out, "{byte:02x}").expect("writing to a String");
            out
        })
    }

    #[test]
    fn recovery_secret_debug_is_redacted() {
        let (_, recovery) = AccountKeys::generate().expect("rng");
        assert_eq!(format!("{recovery:?}"), "RecoverySecret(<redacted>)");
    }

    fn hex32(s: &str) -> [u8; 32] {
        let bytes: Vec<u8> = (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
            .collect();
        bytes.try_into().expect("32 bytes")
    }
}
