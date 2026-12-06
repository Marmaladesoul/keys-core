//! The account's backup key, and the cryptography of a disaster-recovery
//! backup sealed to it.
//!
//! **The backup key** is an X25519 key pair derived from the recovery
//! secret, beside the recovery signing key: its private key is
//! `HKDF-SHA256(salt = "keys backup key v1", ikm = secret, info = "x25519
//! private key")`, 32 bytes, clamped as RFC 7748 says. The recovery signing
//! key's seed is never converted. Devices hold only the public half, so any
//! device can seal a backup and none can open one: only the typed recovery
//! code can ([`BackupKey`]).
//!
//! **The binding** ([`BackupKeyBinding`]): the recovery key signs the backup
//! public key, its suite, and the account identity key of the moment, as a
//! [`RecoveryStatement::BackupKey`]. A device seals only to a key whose
//! binding verifies under the account's recovery public key, so whoever
//! holds an account identity key can't slip in a backup key of their own,
//! and signing the suite stops a later suite being swapped in. The binding's
//! identity key starts the chain a backup's writer is vouched for by
//! (`keys_account::backup`).
//!
//! **The code check** ([`code_check`]): `HKDF-SHA256(salt, ikm = backup
//! public key, info = "keys backup check v1")`, 16 bytes, under a random
//! salt of each file's own. A device computes it from the public key it
//! holds; restore, from the public key the typed code derives. It tells a
//! wrong code from a damaged file before anything is decrypted, and under a
//! fresh salt it links no two files to one account.
//!
//! **Sealing** is the one suite [`BackupSuite::X25519`]: HPKE (RFC 9180) in
//! base mode to the backup public key, DHKEM(X25519, HKDF-SHA256),
//! HKDF-SHA256, AES-256-GCM, whose export interface gives a 32-byte payload
//! key ([`seal_to`], [`BackupKey::open`]). The payload is then cut into
//! chunks, each sealed with AES-256-GCM under that key in the STREAM
//! construction ([`PayloadKey`]): the nonce is the chunk's index and a flag
//! for the last chunk, so a reordered, dropped, repeated or truncated chunk
//! fails. Every backup draws a fresh encapsulation, so no payload key, and
//! so no nonce under it, is used for two files.
//!
//! The HKDFs here are written out over HMAC-SHA256, whose state is wiped,
//! rather than taken from a crate that keeps its pseudorandom key unwiped:
//! the recovery secret is the account's root.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use hmac::{Hmac, Mac};
use hpke::aead::AesGcm256;
use hpke::kdf::HkdfSha256;
use hpke::{Deserializable, OpModeR, OpModeS, Serializable};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::keys::{
    PUBLIC_KEY_BYTES, RecoverySecret, RecoveryStatement, SIGNATURE_BYTES, X25519Secret,
    ed25519_public_key_is_usable, x25519_public_key_is_usable,
};
use crate::secret::Secret;
use crate::vault_seal::{EPHEMERAL_IKM_BYTES, EncappedKey, Kem, OneBlock, private_key, public_key};

/// HKDF's salt for the backup private key. Distinct from every other label
/// in the crate.
const BACKUP_KEY_SALT: &[u8] = b"keys backup key v1";
/// HKDF's info for the backup private key.
const BACKUP_KEY_INFO: &[u8] = b"x25519 private key";
/// HKDF's info for a file's code check.
const CODE_CHECK_INFO: &[u8] = b"keys backup check v1";
/// HPKE's export context for the payload key.
const PAYLOAD_KEY_CONTEXT: &[u8] = b"keys backup payload key";
/// The version of the fields the recovery key signs in a binding.
const BINDING_FIELDS_VERSION: u8 = 1;

/// Length of the random salt a code check is made under.
pub const CODE_CHECK_SALT_BYTES: usize = 16;
/// Length of a code check's tag.
pub const CODE_CHECK_TAG_BYTES: usize = 16;
/// Length of HPKE's encapsulated key: an X25519 public key.
pub const ENCAPPED_KEY_BYTES: usize = 32;
/// AES-256-GCM's tag, at the end of every sealed chunk.
pub const CHUNK_TAG_BYTES: usize = 16;
/// Length of a payload key.
const PAYLOAD_KEY_BYTES: usize = 32;
/// Length of a suite id in its byte form.
pub const SUITE_BYTES: usize = 2;
/// Length of a binding's generation in its byte form.
pub const GENERATION_BYTES: usize = 4;
/// Length of a binding's byte form: suite, generation, backup public key,
/// identity key, signature.
pub const BINDING_BYTES: usize =
    SUITE_BYTES + GENERATION_BYTES + 2 * PUBLIC_KEY_BYTES + SIGNATURE_BYTES;
/// HMAC-SHA256's output, the most one HKDF block gives.
const HKDF_BLOCK_BYTES: usize = 32;
/// The bytes of a chunk nonce before the index: zero, since every payload
/// key is fresh.
const NONCE_PREFIX_BYTES: usize = 7;
/// A chunk nonce's index: a big-endian `u32`.
const NONCE_INDEX_BYTES: usize = 4;
/// A chunk nonce's last byte, the flag below.
const NONCE_FLAG_BYTES: usize = 1;
/// A chunk nonce's last byte: the last chunk or not.
const NONCE_NOT_LAST: u8 = 0;
const NONCE_LAST: u8 = 1;

type HmacSha256 = Hmac<Sha256>;

/// How a backup is sealed, as a file's header names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackupSuite {
    /// HPKE base mode with DHKEM(X25519, HKDF-SHA256), HKDF-SHA256 and
    /// AES-256-GCM, then chunked AES-256-GCM. Id 1. Id 2 is kept for a
    /// hybrid X25519 + ML-KEM-768 suite derived from the same code.
    X25519,
}

impl BackupSuite {
    /// The suite's id.
    #[must_use]
    pub const fn id(self) -> u16 {
        match self {
            Self::X25519 => 1,
        }
    }

    /// The suite with this id, if this build knows it.
    #[must_use]
    pub const fn from_id(id: u16) -> Option<Self> {
        match id {
            1 => Some(Self::X25519),
            _ => None,
        }
    }
}

/// Why sealing a backup failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum BackupSealError {
    /// The system random source failed.
    #[error("the system random source failed")]
    Random,
    /// The backup public key isn't a usable X25519 key.
    #[error("the backup key isn't usable")]
    UnusableKey,
    /// More chunks than a payload key's nonces count.
    #[error("the backup is too large")]
    TooLarge,
}

/// `HKDF-SHA256(salt, ikm, info)` (RFC 5869), one block or less of output.
fn hkdf_sha256<const N: usize>(salt: &[u8], ikm: &[u8], info: &[u8]) -> Zeroizing<[u8; N]> {
    const { assert!(N <= HKDF_BLOCK_BYTES, "one HKDF block") };
    let mut prk = Zeroizing::new([0u8; HKDF_BLOCK_BYTES]);
    let mut extract = HmacSha256::new_from_slice(salt).expect("HMAC accepts any key length");
    extract.update(ikm);
    hmac::digest::FixedOutput::finalize_into(extract, (&mut *prk).into());
    let mut expand = HmacSha256::new_from_slice(&*prk).expect("HMAC accepts any key length");
    expand.update(info);
    expand.update(&[1]);
    let mut block = Zeroizing::new([0u8; HKDF_BLOCK_BYTES]);
    hmac::digest::FixedOutput::finalize_into(expand, (&mut *block).into());
    let mut out = Zeroizing::new([0u8; N]);
    out.copy_from_slice(&block[..N]);
    out
}

/// The backup key pair, derived from the recovery secret. Exists only on
/// the way to signing a binding or opening a backup; the secret is wiped on
/// drop.
pub struct BackupKey(X25519Secret);

impl std::fmt::Debug for BackupKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("BackupKey(<redacted>)")
    }
}

impl RecoverySecret {
    /// The account's backup key pair.
    #[must_use]
    pub fn backup_key(&self) -> BackupKey {
        let mut private =
            hkdf_sha256::<PUBLIC_KEY_BYTES>(BACKUP_KEY_SALT, self.as_bytes(), BACKUP_KEY_INFO);
        // RFC 7748's clamping, kept in the stored key itself.
        private[0] &= 0b1111_1000;
        private[PUBLIC_KEY_BYTES - 1] &= 0b0111_1111;
        private[PUBLIC_KEY_BYTES - 1] |= 0b0100_0000;
        BackupKey(X25519Secret::copy_of(&private))
    }
}

impl BackupKey {
    /// The backup public key.
    #[must_use]
    pub fn public_key(&self) -> [u8; PUBLIC_KEY_BYTES] {
        self.0.public_key()
    }

    /// The payload key a backup sealed to this key, with encapsulated key
    /// `enc` under HPKE `info`, carries. `None` if it doesn't open: sealed
    /// to another key, or under another `info`, gives some other key, so
    /// the first chunk fails; an `enc` that isn't a usable key fails here.
    #[must_use]
    pub fn open(&self, enc: &[u8; ENCAPPED_KEY_BYTES], info: &[u8]) -> Option<PayloadKey> {
        if !x25519_public_key_is_usable(enc) {
            return None;
        }
        let enc = EncappedKey::from_bytes(enc).ok()?;
        let context = hpke::setup_receiver::<AesGcm256, HkdfSha256, Kem>(
            &OpModeR::Base,
            &private_key(&self.0),
            &enc,
            info,
        )
        .ok()?;
        let mut key = PayloadKey(Secret::zeroed());
        context.export(PAYLOAD_KEY_CONTEXT, key.0.as_mut()).ok()?;
        Some(key)
    }

    #[cfg(test)]
    pub(crate) fn secret_bytes(&self) -> &[u8; PUBLIC_KEY_BYTES] {
        self.0.as_bytes()
    }
}

/// Seals a new backup to `backup_public` under HPKE `info`: the
/// encapsulated key to put in the file, and the payload key to seal its
/// chunks with. Every call draws a fresh encapsulation.
///
/// # Errors
/// [`BackupSealError::UnusableKey`] if `backup_public` isn't a usable
/// X25519 key, [`BackupSealError::Random`] if the system random source
/// fails.
pub fn seal_to(
    backup_public: &[u8; PUBLIC_KEY_BYTES],
    info: &[u8],
) -> Result<([u8; ENCAPPED_KEY_BYTES], PayloadKey), BackupSealError> {
    if !x25519_public_key_is_usable(backup_public) {
        return Err(BackupSealError::UnusableKey);
    }
    let mut ikm = Zeroizing::new([0; EPHEMERAL_IKM_BYTES]);
    crate::random::fill(ikm.as_mut()).map_err(|_| BackupSealError::Random)?;
    let mut rng = OneBlock(Some(ikm));
    let (enc, context) = hpke::setup_sender_with_rng::<AesGcm256, HkdfSha256, Kem>(
        &OpModeS::Base,
        &public_key(backup_public),
        info,
        &mut rng,
    )
    .map_err(|_| BackupSealError::UnusableKey)?;
    let mut key = PayloadKey(Secret::zeroed());
    context
        .export(PAYLOAD_KEY_CONTEXT, key.0.as_mut())
        .map_err(|_| BackupSealError::UnusableKey)?;
    let mut enc_bytes = [0; ENCAPPED_KEY_BYTES];
    enc_bytes.copy_from_slice(&enc.to_bytes());
    Ok((enc_bytes, key))
}

/// A backup's code check under `salt`, from the backup public key.
#[must_use]
pub fn code_check(
    backup_public: &[u8; PUBLIC_KEY_BYTES],
    salt: &[u8; CODE_CHECK_SALT_BYTES],
) -> [u8; CODE_CHECK_TAG_BYTES] {
    *hkdf_sha256::<CODE_CHECK_TAG_BYTES>(salt, backup_public, CODE_CHECK_INFO)
}

/// Whether two code checks are equal, in time that doesn't depend on where
/// they differ.
#[must_use]
pub fn code_checks_match(a: &[u8; CODE_CHECK_TAG_BYTES], b: &[u8; CODE_CHECK_TAG_BYTES]) -> bool {
    a.iter()
        .zip(b)
        .fold(0u8, |diff, (x, y)| diff | (x ^ y))
        .eq(&0)
}

/// The key a backup's chunks are sealed under, from HPKE's export. Wiped on
/// drop.
pub struct PayloadKey(Secret<PAYLOAD_KEY_BYTES>);

impl std::fmt::Debug for PayloadKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PayloadKey(<redacted>)")
    }
}

impl PayloadKey {
    /// Seals chunk `index` (counting from 0), the last one if `last`, binding
    /// `aad`.
    ///
    /// # Errors
    /// [`BackupSealError::TooLarge`] if AES-GCM refuses the chunk.
    pub fn seal_chunk(
        &self,
        index: u32,
        last: bool,
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, BackupSealError> {
        self.cipher()
            .encrypt(
                &chunk_nonce(index, last),
                Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .map_err(|_| BackupSealError::TooLarge)
    }

    /// Opens chunk `index`, sealed as the last one or not, binding `aad`.
    /// `None` if it doesn't open as exactly that.
    #[must_use]
    pub fn open_chunk(
        &self,
        index: u32,
        last: bool,
        aad: &[u8],
        sealed: &[u8],
    ) -> Option<Zeroizing<Vec<u8>>> {
        self.cipher()
            .decrypt(&chunk_nonce(index, last), Payload { msg: sealed, aad })
            .ok()
            .map(Zeroizing::new)
    }

    /// The cipher for one chunk. Built, used and dropped within one call.
    fn cipher(&self) -> Aes256Gcm {
        Aes256Gcm::new_from_slice(self.0.as_bytes()).expect("a 32-byte key")
    }
}

/// STREAM's nonce: a zero prefix, the chunk's index, and whether it is the
/// last.
fn chunk_nonce(index: u32, last: bool) -> Nonce<aes_gcm::aes::cipher::consts::U12> {
    const FLAG_AT: usize = NONCE_PREFIX_BYTES + NONCE_INDEX_BYTES;
    let mut nonce = [0u8; FLAG_AT + NONCE_FLAG_BYTES];
    nonce[NONCE_PREFIX_BYTES..FLAG_AT].copy_from_slice(&index.to_be_bytes());
    nonce[FLAG_AT] = if last { NONCE_LAST } else { NONCE_NOT_LAST };
    Nonce::from(nonce)
}

/// Why a binding was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum BindingError {
    /// Not a binding's byte form: the wrong length, a suite this build
    /// doesn't know, or a key that isn't usable.
    #[error("not a backup key binding")]
    Malformed,
    /// The recovery code given isn't the account's.
    #[error("the recovery code isn't this account's")]
    NotTheRecoveryKey,
}

/// The account's backup public key, signed by its recovery key with its
/// suite, the account identity key of the moment, and its generation: one
/// past the generation of the record it was set up over (the binding's own
/// plus the recovery-signed replacements after it), or 0 for the first, so
/// a binding made again later outranks every file under an older one.
/// The backup public key
/// is device-confidential (it is in no file and goes to no Person), so
/// `Debug` leaves it out.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct BackupKeyBinding {
    suite: BackupSuite,
    generation: u32,
    public: [u8; PUBLIC_KEY_BYTES],
    identity: [u8; PUBLIC_KEY_BYTES],
    signature: [u8; SIGNATURE_BYTES],
}

impl std::fmt::Debug for BackupKeyBinding {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BackupKeyBinding")
            .field("suite", &self.suite)
            .field("generation", &self.generation)
            .field("identity", &self.identity)
            .finish_non_exhaustive()
    }
}

impl BackupKeyBinding {
    /// The binding of the backup key `secret` derives, made while the code
    /// is in hand, for the account whose identity key is `identity` and
    /// recovery key `recovery`, at `generation`.
    ///
    /// # Errors
    /// [`BindingError::NotTheRecoveryKey`] if `secret` isn't the recovery
    /// key `recovery`, so nothing is signed by a mistyped code that happens
    /// to read; [`BindingError::Malformed`] if `identity` isn't a usable
    /// key.
    pub fn sign(
        secret: &RecoverySecret,
        identity: &[u8; PUBLIC_KEY_BYTES],
        recovery: &[u8; PUBLIC_KEY_BYTES],
        generation: u32,
    ) -> Result<Self, BindingError> {
        if secret.public_key() != *recovery {
            return Err(BindingError::NotTheRecoveryKey);
        }
        if !ed25519_public_key_is_usable(identity) {
            return Err(BindingError::Malformed);
        }
        let mut binding = Self {
            suite: BackupSuite::X25519,
            generation,
            public: secret.backup_key().public_key(),
            identity: *identity,
            signature: [0; SIGNATURE_BYTES],
        };
        binding.signature = binding.with_signed_fields(|fields| {
            secret.sign_statement(RecoveryStatement::BackupKey, fields)
        });
        Ok(binding)
    }

    /// Whether the recovery key `recovery` signed this binding.
    #[must_use]
    pub fn is_signed_by(&self, recovery: &[u8; PUBLIC_KEY_BYTES]) -> bool {
        self.with_signed_fields(|fields| {
            RecoveryStatement::BackupKey.verify(recovery, fields, &self.signature)
        })
    }

    fn with_signed_fields<T>(&self, with: impl FnOnce(&[&[u8]]) -> T) -> T {
        with(&[
            &[BINDING_FIELDS_VERSION],
            &self.suite.id().to_be_bytes(),
            &self.generation.to_be_bytes(),
            &self.public,
            &self.identity,
        ])
    }

    /// The suite a backup sealed to this key uses.
    #[must_use]
    pub fn suite(&self) -> BackupSuite {
        self.suite
    }

    /// Its generation, which the recovery key signs: 0 for the account's
    /// first backup key, else one past the record it was set up over.
    #[must_use]
    pub fn generation(&self) -> u32 {
        self.generation
    }

    /// The backup public key.
    #[must_use]
    pub fn public_key(&self) -> [u8; PUBLIC_KEY_BYTES] {
        self.public
    }

    /// The account identity key it was signed with: where a writer's chain
    /// starts.
    #[must_use]
    pub fn identity(&self) -> [u8; PUBLIC_KEY_BYTES] {
        self.identity
    }

    /// The byte form: `suite ‖ generation ‖ backup public key ‖ identity ‖
    /// signature`.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; BINDING_BYTES] {
        let mut out = [0; BINDING_BYTES];
        let mut at = 0;
        for field in [
            &self.suite.id().to_be_bytes()[..],
            &self.generation.to_be_bytes(),
            &self.public,
            &self.identity,
            &self.signature,
        ] {
            out[at..at + field.len()].copy_from_slice(field);
            at += field.len();
        }
        out
    }

    /// Reads a byte form back. The signature isn't checked here
    /// ([`Self::is_signed_by`]).
    ///
    /// # Errors
    /// [`BindingError::Malformed`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, BindingError> {
        if bytes.len() != BINDING_BYTES {
            return Err(BindingError::Malformed);
        }
        let field = |at: usize| -> [u8; PUBLIC_KEY_BYTES] {
            let mut out = [0; PUBLIC_KEY_BYTES];
            out.copy_from_slice(&bytes[at..at + PUBLIC_KEY_BYTES]);
            out
        };
        let keys_at = SUITE_BYTES + GENERATION_BYTES;
        let public = field(keys_at);
        let identity = field(keys_at + PUBLIC_KEY_BYTES);
        let mut signature = [0; SIGNATURE_BYTES];
        signature.copy_from_slice(&bytes[keys_at + 2 * PUBLIC_KEY_BYTES..]);
        let suite = BackupSuite::from_id(u16::from_be_bytes([bytes[0], bytes[1]]))
            .ok_or(BindingError::Malformed)?;
        let mut generation = [0; GENERATION_BYTES];
        generation.copy_from_slice(&bytes[SUITE_BYTES..keys_at]);
        let generation = u32::from_be_bytes(generation);
        if !x25519_public_key_is_usable(&public) || !ed25519_public_key_is_usable(&identity) {
            return Err(BindingError::Malformed);
        }
        Ok(Self {
            suite,
            generation,
            public,
            identity,
            signature,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::AccountKeys;

    fn hex(bytes: &[u8]) -> String {
        crate::hex::encode(bytes)
    }

    /// A fixed recovery secret, for the known answers.
    fn fixed_secret() -> RecoverySecret {
        RecoverySecret::from_bytes(&std::array::from_fn(|i| u8::try_from(i).expect("small")))
    }

    #[test]
    fn the_backup_labels_are_distinct_from_each_other_and_the_crates_others() {
        let ours = [
            BACKUP_KEY_SALT,
            BACKUP_KEY_INFO,
            CODE_CHECK_INFO,
            PAYLOAD_KEY_CONTEXT,
        ];
        let others: &[&[u8]] = &[
            crate::fleet_key::ENTRY_KEY_LABEL,
            crate::fleet_key::VALUE_KEY_LABEL,
            crate::fleet_key::VALUE_AAD_LABEL,
            crate::fleet_key::SUCCESSOR_CHECK_LABEL,
        ];
        for (i, label) in ours.iter().enumerate() {
            assert!(!ours[i + 1..].contains(label));
            assert!(!others.contains(label));
        }
        // A code check's salt is random and 16 bytes, so it is never the
        // key's salt.
        assert_ne!(BACKUP_KEY_SALT.len(), CODE_CHECK_SALT_BYTES);
    }

    #[test]
    fn the_hkdf_is_rfc_5869() {
        // Cross-checked against an independent implementation.
        let ours = hkdf_sha256::<32>(b"salt", b"input key material", b"info");
        let mut theirs = [0u8; 32];
        hkdf::Hkdf::<Sha256>::new(Some(b"salt"), b"input key material")
            .expand(b"info", &mut theirs)
            .expect("one block");
        assert_eq!(*ours, theirs);
        let short = hkdf_sha256::<16>(b"s", b"k", b"i");
        let mut theirs = [0u8; 16];
        hkdf::Hkdf::<Sha256>::new(Some(b"s"), b"k")
            .expand(b"i", &mut theirs)
            .expect("one block");
        assert_eq!(*short, theirs);
    }

    #[test]
    fn the_backup_key_has_known_answers() {
        let key = fixed_secret().backup_key();
        assert_eq!(hex(key.secret_bytes()), BACKUP_PRIVATE_KAT);
        assert_eq!(hex(&key.public_key()), BACKUP_PUBLIC_KAT);
        let check = code_check(&key.public_key(), &[7; CODE_CHECK_SALT_BYTES]);
        assert_eq!(hex(&check), CODE_CHECK_KAT);
    }

    // Computed independently (RFC 5869 over Python's hmac, and an RFC 7748
    // ladder) for the secret 00 01 … 0f and a salt of sixteen 07s.
    const BACKUP_PRIVATE_KAT: &str =
        "38787d69ee78dd1003d64893de88669763abe6c01152dd664ac1ecdf0282e24c";
    const BACKUP_PUBLIC_KAT: &str =
        "76f4852f69680b79112f49ab0e163bcf82f2dadb1d1830e91c9af24c1e199f0b";
    const CODE_CHECK_KAT: &str = "0660442d5d964e5126fcdde7ea982dc5";

    #[test]
    fn the_backup_key_is_clamped_and_independent_of_the_signing_key() {
        let secret = fixed_secret();
        let key = secret.backup_key();
        let bytes = key.secret_bytes();
        assert_eq!(bytes[0] & 0b111, 0);
        assert_eq!(bytes[31] & 0b1100_0000, 0b0100_0000);
        assert_ne!(&bytes[..], &secret.signing_key().to_bytes()[..]);
        assert_ne!(key.public_key(), secret.public_key());
        // Another secret, another key.
        let (_, other) = AccountKeys::generate().expect("rng");
        assert_ne!(other.backup_key().public_key(), key.public_key());
    }

    #[test]
    fn a_sealed_payload_key_opens_only_with_the_backup_key_and_info() {
        let secret = fixed_secret();
        let key = secret.backup_key();
        let (enc, sealing) = seal_to(&key.public_key(), b"info").expect("seal");
        let opened = key.open(&enc, b"info").expect("opens");
        let chunk = sealing.seal_chunk(0, true, b"aad", b"hello").expect("seal");
        assert_eq!(
            opened
                .open_chunk(0, true, b"aad", &chunk)
                .as_deref()
                .map(Vec::as_slice),
            Some(&b"hello"[..])
        );
        // Another info, another key: the chunk fails.
        let other = key.open(&enc, b"infp").expect("a key");
        assert!(other.open_chunk(0, true, b"aad", &chunk).is_none());
        // Another account's backup key.
        let (_, stranger) = AccountKeys::generate().expect("rng");
        let wrong = stranger.backup_key().open(&enc, b"info").expect("a key");
        assert!(wrong.open_chunk(0, true, b"aad", &chunk).is_none());
        // A fresh encapsulation each time.
        let (again, _) = seal_to(&key.public_key(), b"info").expect("seal");
        assert_ne!(enc, again);
        // An unusable key is refused, either way.
        assert_eq!(
            seal_to(&[0; PUBLIC_KEY_BYTES], b"info").err(),
            Some(BackupSealError::UnusableKey)
        );
        assert!(key.open(&[0; ENCAPPED_KEY_BYTES], b"info").is_none());
    }

    #[test]
    fn a_chunk_opens_only_at_its_index_and_lastness_with_its_aad() {
        let key = fixed_secret().backup_key();
        let (enc, sealing) = seal_to(&key.public_key(), b"info").expect("seal");
        let opening = key.open(&enc, b"info").expect("opens");
        let chunk = sealing
            .seal_chunk(3, false, b"aad", b"middle")
            .expect("seal");
        assert!(opening.open_chunk(3, false, b"aad", &chunk).is_some());
        assert!(opening.open_chunk(3, true, b"aad", &chunk).is_none());
        assert!(opening.open_chunk(2, false, b"aad", &chunk).is_none());
        assert!(opening.open_chunk(3, false, b"aae", &chunk).is_none());
        let mut flipped = chunk.clone();
        flipped[0] ^= 1;
        assert!(opening.open_chunk(3, false, b"aad", &flipped).is_none());
    }

    #[test]
    fn a_binding_verifies_under_its_recovery_key_and_binds_every_field() {
        let (account, secret) = AccountKeys::generate().expect("rng");
        let public = account.public_keys();
        let binding =
            BackupKeyBinding::sign(&secret, &public.identity, &public.recovery, 3).expect("signs");
        assert!(binding.is_signed_by(&public.recovery));
        assert_eq!(binding.public_key(), secret.backup_key().public_key());
        assert_eq!(binding.identity(), public.identity);
        assert_eq!(binding.generation(), 3);
        let read = BackupKeyBinding::from_bytes(&binding.to_bytes()).expect("reads");
        assert_eq!(read, binding);
        assert!(read.is_signed_by(&public.recovery));

        // Not under another recovery key.
        let (other, other_secret) = AccountKeys::generate().expect("rng");
        assert!(!binding.is_signed_by(&other.public_keys().recovery));
        // Nothing is signed with a code that isn't the account's.
        assert_eq!(
            BackupKeyBinding::sign(&other_secret, &public.identity, &public.recovery, 3),
            Err(BindingError::NotTheRecoveryKey)
        );
        // Every field is signed: another backup key, another identity.
        let mut swapped = binding;
        swapped.public = other_secret.backup_key().public_key();
        assert!(!swapped.is_signed_by(&public.recovery));
        let mut swapped = binding;
        swapped.identity = other.public_keys().identity;
        assert!(!swapped.is_signed_by(&public.recovery));
        // And the generation: an old binding can't be moved up.
        let mut promoted = binding;
        promoted.generation = 4;
        assert!(!promoted.is_signed_by(&public.recovery));
    }

    #[test]
    fn a_binding_byte_form_is_refused_unless_well_formed() {
        let (account, secret) = AccountKeys::generate().expect("rng");
        let public = account.public_keys();
        let bytes = BackupKeyBinding::sign(&secret, &public.identity, &public.recovery, 3)
            .expect("signs")
            .to_bytes();
        assert!(BackupKeyBinding::from_bytes(&bytes[1..]).is_err());
        // The reserved hybrid suite isn't one this build reads.
        let mut hybrid = bytes;
        hybrid[1] = 2;
        assert_eq!(
            BackupKeyBinding::from_bytes(&hybrid),
            Err(BindingError::Malformed)
        );
        // A small-order backup key.
        let mut small = bytes;
        let keys_at = SUITE_BYTES + GENERATION_BYTES;
        small[keys_at..keys_at + PUBLIC_KEY_BYTES].fill(0);
        assert_eq!(
            BackupKeyBinding::from_bytes(&small),
            Err(BindingError::Malformed)
        );
    }

    #[test]
    fn code_checks_tell_codes_apart_under_a_salt() {
        let key = fixed_secret().backup_key().public_key();
        let (_, other) = AccountKeys::generate().expect("rng");
        let other = other.backup_key().public_key();
        let salt = [1; CODE_CHECK_SALT_BYTES];
        assert!(code_checks_match(
            &code_check(&key, &salt),
            &code_check(&key, &salt)
        ));
        assert!(!code_checks_match(
            &code_check(&key, &salt),
            &code_check(&other, &salt)
        ));
        // Another salt, an unlinkable tag.
        assert!(!code_checks_match(
            &code_check(&key, &salt),
            &code_check(&key, &[2; CODE_CHECK_SALT_BYTES])
        ));
    }
}
