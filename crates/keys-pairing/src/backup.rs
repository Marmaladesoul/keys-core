//! The account's backup key, and the cryptography of a disaster-recovery
//! backup sealed to it.
//!
//! **The backup key** is an X-Wing (X25519 + ML-KEM-768) key pair derived
//! from the recovery secret, beside the recovery signing key: its private
//! key is X-Wing's 32-byte seed, `HKDF-SHA256(salt = "keys backup key v2",
//! ikm = secret, info = "x-wing seed")`, taken as the seed directly (never
//! through HPKE's `DeriveKeyPair`, which would hash it again; X-Wing does
//! its own expansion, so no clamping is ours). The recovery signing key's
//! seed is never converted. Devices hold only the public half (1,216
//! bytes), so any device can seal a backup and none can open one: only the
//! typed recovery code can ([`BackupKey`]).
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
//! **Sealing** is the one suite [`BackupSuite::XWing`] (id 2): HPKE (RFC
//! 9180) in base mode to the backup public key with the X-Wing KEM,
//! HKDF-SHA256, AES-256-GCM, whose export interface gives a 32-byte payload
//! key ([`seal_to`], [`BackupKey::open`]), through the post-quantum seam
//! ([`crate::hybrid`]). Suite 1 (DHKEM(X25519) alone) is deleted: no
//! reader of it is kept, so a file sealed with it is refused by its id. The payload is then cut into
//! chunks, each sealed with AES-256-GCM under that key in the STREAM
//! construction ([`PayloadKey`]): the nonce is the chunk's index and a flag
//! for the last chunk, so a reordered, dropped, repeated or truncated chunk
//! fails. Every backup draws a fresh encapsulation, so no payload key, and
//! so no nonce under it, is used for two files.
//!
//! The HKDFs here are written out over HMAC-SHA256, whose state is wiped
//! (its stack copies aside: see known limitation 3), rather than taken from
//! a crate that keeps its pseudorandom key unwiped: the recovery secret is
//! the account's root.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use zeroize::Zeroizing;

use crate::hybrid::{
    EXPORT_BYTES, HybridError, KEM_CIPHERTEXT_BYTES, KEM_PUBLIC_BYTES, KEM_SECRET_BYTES, KemPublic,
    KemSecret, open_export, seal_export,
};
use crate::kdf::hkdf_sha256;
use crate::keys::{
    RECOVERY_PUBLIC_KEY_BYTES, RECOVERY_SIGNATURE_BYTES, RecoverySecret, RecoveryStatement,
    SIGNING_PUBLIC_KEY_BYTES, signing_public_key_is_usable,
};
use crate::secret::Secret;

/// HKDF's salt for the backup private key. Distinct from every other label
/// in the crate.
const BACKUP_KEY_SALT: &[u8] = b"keys backup key v2";
/// HKDF's info for the backup private key: X-Wing's seed.
const BACKUP_KEY_INFO: &[u8] = b"x-wing seed";
/// HKDF's info for a file's code check.
const CODE_CHECK_INFO: &[u8] = b"keys backup check v1";
/// HPKE's export context for the payload key.
const PAYLOAD_KEY_CONTEXT: &[u8] = b"keys backup payload key";
/// The version of the fields the recovery key signs in a binding. Version 1
/// named an X25519 backup key; version 2 counted code links that signed no
/// generation, so its generation doesn't rank beside this version's.
/// Neither is read.
const BINDING_FIELDS_VERSION: u8 = 3;

/// Length of the random salt a code check is made under.
pub const CODE_CHECK_SALT_BYTES: usize = 16;
/// Length of a code check's tag.
pub const CODE_CHECK_TAG_BYTES: usize = 16;
/// Length of HPKE's encapsulated key: an X-Wing ciphertext.
pub const ENCAPPED_KEY_BYTES: usize = KEM_CIPHERTEXT_BYTES;
/// AES-256-GCM's tag, at the end of every sealed chunk.
pub const CHUNK_TAG_BYTES: usize = 16;
/// Length of a payload key: what the seam's export gives.
const PAYLOAD_KEY_BYTES: usize = EXPORT_BYTES;
/// Length of a suite id in its byte form.
pub const SUITE_BYTES: usize = 2;
/// Length of a binding's generation in its byte form.
pub const GENERATION_BYTES: usize = 4;
/// Length of a binding's byte form: suite, generation, backup public key,
/// identity key, the recovery key's SLH-DSA signature.
pub const BINDING_BYTES: usize = SUITE_BYTES
    + GENERATION_BYTES
    + KEM_PUBLIC_BYTES
    + SIGNING_PUBLIC_KEY_BYTES
    + RECOVERY_SIGNATURE_BYTES;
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

/// How a backup is sealed, as a file's header names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackupSuite {
    /// HPKE base mode with the X-Wing KEM (X25519 + ML-KEM-768),
    /// HKDF-SHA256 and AES-256-GCM, then chunked AES-256-GCM. Id 2. Id 1,
    /// DHKEM(X25519) alone, is deleted and never read.
    XWing,
}

impl BackupSuite {
    /// The suite's id.
    #[must_use]
    pub const fn id(self) -> u16 {
        match self {
            Self::XWing => 2,
        }
    }

    /// The suite with this id, if this build knows it.
    #[must_use]
    pub const fn from_id(id: u16) -> Option<Self> {
        match id {
            2 => Some(Self::XWing),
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
    /// More chunks than a payload key's nonces count.
    #[error("the backup is too large")]
    TooLarge,
}

/// The backup key pair, derived from the recovery secret. Exists only on
/// the way to signing a binding or opening a backup; the secret is wiped on
/// drop.
pub struct BackupKey(KemSecret);

impl std::fmt::Debug for BackupKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("BackupKey(<redacted>)")
    }
}

impl RecoverySecret {
    /// The account's backup key pair.
    #[must_use]
    pub fn backup_key(&self) -> BackupKey {
        let seed =
            hkdf_sha256::<KEM_SECRET_BYTES>(BACKUP_KEY_SALT, self.as_bytes(), BACKUP_KEY_INFO);
        BackupKey(KemSecret::from_seed(&seed))
    }
}

impl BackupKey {
    /// The backup public key.
    #[must_use]
    pub fn public_key(&self) -> KemPublic {
        self.0.public_key()
    }

    /// The payload key a backup sealed to this key, with encapsulated key
    /// `enc` under HPKE `info`, carries. Always some key: X-Wing never
    /// refuses an encapsulation, so one sealed to another key or under
    /// another `info` gives some other key, and the first chunk fails.
    #[must_use]
    pub fn open(&self, enc: &[u8; ENCAPPED_KEY_BYTES], info: &[u8]) -> PayloadKey {
        let mut key = PayloadKey(Secret::zeroed());
        open_export(&self.0, enc, info, PAYLOAD_KEY_CONTEXT, key.0.as_mut());
        key
    }

    #[cfg(test)]
    pub(crate) fn seed(&self) -> &[u8; KEM_SECRET_BYTES] {
        self.0.as_seed()
    }
}

/// Seals a new backup to `backup_public` under HPKE `info`: the
/// encapsulated key to put in the file, and the payload key to seal its
/// chunks with. Every call draws a fresh encapsulation.
///
/// # Errors
/// [`BackupSealError::Random`] if the system random source fails.
pub fn seal_to(
    backup_public: &KemPublic,
    info: &[u8],
) -> Result<([u8; ENCAPPED_KEY_BYTES], PayloadKey), BackupSealError> {
    let mut key = PayloadKey(Secret::zeroed());
    // The seam's export fails only when the random source does.
    let enc = seal_export(backup_public, info, PAYLOAD_KEY_CONTEXT, key.0.as_mut())
        .map_err(|_: HybridError| BackupSealError::Random)?;
    Ok((enc, key))
}

/// A backup's code check under `salt`, from the backup public key.
#[must_use]
pub fn code_check(
    backup_public: &KemPublic,
    salt: &[u8; CODE_CHECK_SALT_BYTES],
) -> [u8; CODE_CHECK_TAG_BYTES] {
    *hkdf_sha256::<CODE_CHECK_TAG_BYTES>(salt, backup_public.as_bytes(), CODE_CHECK_INFO)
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
    /// The system random source failed while signing (the recovery key's
    /// signatures are hedged).
    #[error("the system random source failed")]
    Random,
}

/// The account's backup public key, signed by its recovery key with its
/// suite, the account identity key of the moment, and its generation: one
/// past the generation of the record it was set up over (the binding's own
/// plus the recovery-signed replacements after it), or 0 for the first, so
/// a binding made again later outranks every file under an older one.
/// The backup public key
/// is device-confidential (it is in no file and goes to no Person), so
/// `Debug` leaves it out.
#[derive(Clone, PartialEq, Eq)]
pub struct BackupKeyBinding {
    suite: BackupSuite,
    generation: u32,
    public: KemPublic,
    identity: [u8; SIGNING_PUBLIC_KEY_BYTES],
    signature: Box<[u8; RECOVERY_SIGNATURE_BYTES]>,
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
    /// key; [`BindingError::Random`].
    pub fn sign(
        secret: &RecoverySecret,
        identity: &[u8; SIGNING_PUBLIC_KEY_BYTES],
        recovery: &[u8; RECOVERY_PUBLIC_KEY_BYTES],
        generation: u32,
    ) -> Result<Self, BindingError> {
        if secret.public_key() != *recovery {
            return Err(BindingError::NotTheRecoveryKey);
        }
        if !signing_public_key_is_usable(identity) {
            return Err(BindingError::Malformed);
        }
        let mut binding = Self {
            suite: BackupSuite::XWing,
            generation,
            public: secret.backup_key().public_key(),
            identity: *identity,
            signature: Box::new([0; RECOVERY_SIGNATURE_BYTES]),
        };
        binding.signature = binding
            .with_signed_fields(|fields| {
                secret.sign_statement(RecoveryStatement::BackupKey, fields)
            })
            .map_err(|_| BindingError::Random)?;
        Ok(binding)
    }

    /// Whether the recovery key `recovery` signed this binding.
    #[must_use]
    pub fn is_signed_by(&self, recovery: &[u8; RECOVERY_PUBLIC_KEY_BYTES]) -> bool {
        self.with_signed_fields(|fields| {
            RecoveryStatement::BackupKey.verify(recovery, fields, &self.signature)
        })
    }

    fn with_signed_fields<T>(&self, with: impl FnOnce(&[&[u8]]) -> T) -> T {
        with(&[
            &[BINDING_FIELDS_VERSION],
            &self.suite.id().to_be_bytes(),
            &self.generation.to_be_bytes(),
            self.public.as_bytes(),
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
    pub fn public_key(&self) -> &KemPublic {
        &self.public
    }

    /// The account identity key it was signed with: where a writer's chain
    /// starts.
    #[must_use]
    pub fn identity(&self) -> [u8; SIGNING_PUBLIC_KEY_BYTES] {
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
            self.public.as_bytes(),
            &self.identity,
            &self.signature[..],
        ] {
            out[at..at + field.len()].copy_from_slice(field);
            at += field.len();
        }
        out
    }

    /// Reads a byte form back. The signature isn't checked here
    /// ([`Self::is_signed_by`]); the backup public key is (ML-KEM's
    /// encapsulation-key check and the X25519 half's usable-key check).
    ///
    /// # Errors
    /// [`BindingError::Malformed`].
    ///
    /// # Panics
    /// Never: the length is checked first, so every field is there.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, BindingError> {
        if bytes.len() != BINDING_BYTES {
            return Err(BindingError::Malformed);
        }
        let mut reader = bytes;
        let mut take = |length: usize| {
            let (field, rest) = reader.split_at(length);
            reader = rest;
            field
        };
        let suite = take(SUITE_BYTES);
        let suite = BackupSuite::from_id(u16::from_be_bytes([suite[0], suite[1]]))
            .ok_or(BindingError::Malformed)?;
        let generation = u32::from_be_bytes(
            take(GENERATION_BYTES)
                .try_into()
                .expect("the generation's length"),
        );
        let public = KemPublic::from_bytes(
            take(KEM_PUBLIC_BYTES)
                .try_into()
                .expect("the public key's length"),
        )
        .map_err(|_| BindingError::Malformed)?;
        let identity: [u8; SIGNING_PUBLIC_KEY_BYTES] = take(SIGNING_PUBLIC_KEY_BYTES)
            .try_into()
            .expect("the identity key's length");
        let signature: Box<[u8; RECOVERY_SIGNATURE_BYTES]> = Box::new(
            take(RECOVERY_SIGNATURE_BYTES)
                .try_into()
                .expect("the signature's length"),
        );
        if !signing_public_key_is_usable(&identity) {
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
    use sha2::Digest as _;

    use super::*;
    use crate::hybrid::X25519_PUBLIC_BYTES;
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
            crate::friendship_key::ENTRY_KEY_LABEL,
            crate::friendship_key::VALUE_KEY_LABEL,
            crate::friendship_key::VALUE_AAD_LABEL,
            // The other derivation that takes the recovery secret: the
            // recovery key's.
            crate::hybrid::RECOVERY_DERIVATION_SALT,
            crate::hybrid::RECOVERY_DERIVATION_INFO,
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
    fn the_backup_key_has_known_answers() {
        let key = fixed_secret().backup_key();
        assert_eq!(hex(key.seed()), BACKUP_SEED_KAT);
        // The public key is X-Wing's expansion of that seed, which the
        // seam's draft vectors pin; its 1,216 bytes are pinned here by hash.
        assert_eq!(
            hex(&sha2::Sha256::digest(key.public_key().as_bytes())),
            BACKUP_PUBLIC_SHA256_KAT
        );
        let check = code_check(&key.public_key(), &[7; CODE_CHECK_SALT_BYTES]);
        assert_eq!(hex(&check), CODE_CHECK_KAT);
    }

    // The seed computed independently (RFC 5869 over Python's hmac) for the
    // secret 00 01 … 0f; the code check likewise, over the public key's
    // bytes, for a salt of sixteen 07s.
    const BACKUP_SEED_KAT: &str =
        "db3ad562f9621fcc316a9afb8f51e417f42c13003d10dd2f776b392ce346d4e4";
    const BACKUP_PUBLIC_SHA256_KAT: &str =
        "886ea29a06177a65a1a127a68858c27ba3fcbbcfd4d99a4edc89e1600c60dbec";
    const CODE_CHECK_KAT: &str = "e51a4de0379c35634bcbcd3d9c58cba6";

    #[test]
    fn the_backup_key_is_independent_of_the_signing_key() {
        let secret = fixed_secret();
        let key = secret.backup_key();
        let recovery_seeds = hkdf_sha256::<48>(
            crate::hybrid::RECOVERY_DERIVATION_SALT,
            secret.as_bytes(),
            crate::hybrid::RECOVERY_DERIVATION_INFO,
        );
        for seed in recovery_seeds.chunks(16) {
            assert!(!key.seed().windows(16).any(|window| window == seed));
        }
        // Another secret, another key.
        let (_, other) = AccountKeys::generate().expect("rng");
        assert_ne!(other.backup_key().public_key(), key.public_key());
    }

    #[test]
    fn a_sealed_payload_key_opens_only_with_the_backup_key_and_info() {
        let secret = fixed_secret();
        let key = secret.backup_key();
        let (enc, sealing) = seal_to(&key.public_key(), b"info").expect("seal");
        let opened = key.open(&enc, b"info");
        let chunk = sealing.seal_chunk(0, true, b"aad", b"hello").expect("seal");
        assert_eq!(
            opened
                .open_chunk(0, true, b"aad", &chunk)
                .as_deref()
                .map(Vec::as_slice),
            Some(&b"hello"[..])
        );
        // Another info, another key: the chunk fails.
        let other = key.open(&enc, b"infp");
        assert!(other.open_chunk(0, true, b"aad", &chunk).is_none());
        // Another account's backup key.
        let (_, stranger) = AccountKeys::generate().expect("rng");
        let wrong = stranger.backup_key().open(&enc, b"info");
        assert!(wrong.open_chunk(0, true, b"aad", &chunk).is_none());
        // A changed encapsulation gives another key (X-Wing's implicit
        // rejection), so the chunk fails too.
        let mut flipped = enc;
        flipped[0] ^= 1;
        let rejected = key.open(&flipped, b"info");
        assert!(rejected.open_chunk(0, true, b"aad", &chunk).is_none());
        // A fresh encapsulation each time.
        let (again, _) = seal_to(&key.public_key(), b"info").expect("seal");
        assert_ne!(enc, again);
    }

    #[test]
    fn a_chunk_opens_only_at_its_index_and_lastness_with_its_aad() {
        let key = fixed_secret().backup_key();
        let (enc, sealing) = seal_to(&key.public_key(), b"info").expect("seal");
        let opening = key.open(&enc, b"info");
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
        assert_eq!(*binding.public_key(), secret.backup_key().public_key());
        assert_eq!(binding.identity(), public.identity);
        assert_eq!(binding.generation(), 3);
        let read = BackupKeyBinding::from_bytes(&binding.to_bytes()).expect("reads");
        assert_eq!(read, binding);
        assert_eq!(read.suite(), BackupSuite::XWing);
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
        let mut swapped = binding.clone();
        swapped.public = other_secret.backup_key().public_key();
        assert!(!swapped.is_signed_by(&public.recovery));
        let mut swapped = binding.clone();
        swapped.identity = other.public_keys().identity;
        assert!(!swapped.is_signed_by(&public.recovery));
        // And the generation: an old binding can't be moved up.
        let mut promoted = binding.clone();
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
        // Suite 1, X25519 alone, is deleted: not one this build reads.
        let mut suite_1 = bytes;
        suite_1[1] = 1;
        assert_eq!(
            BackupKeyBinding::from_bytes(&suite_1),
            Err(BindingError::Malformed)
        );
        // A small-order X25519 half of the backup key.
        let mut small = bytes;
        let x25519_at = SUITE_BYTES + GENERATION_BYTES + KEM_PUBLIC_BYTES - X25519_PUBLIC_BYTES;
        small[x25519_at..x25519_at + X25519_PUBLIC_BYTES].fill(0);
        assert_eq!(
            BackupKeyBinding::from_bytes(&small),
            Err(BindingError::Malformed)
        );
        // An ML-KEM half failing the encapsulation-key check: a coefficient
        // not reduced mod q (the first twelve bits all set, 4095 > 3328).
        let mut unreduced = bytes;
        let mlkem_at = SUITE_BYTES + GENERATION_BYTES;
        unreduced[mlkem_at] = 0xff;
        unreduced[mlkem_at + 1] |= 0x0f;
        assert_eq!(
            BackupKeyBinding::from_bytes(&unreduced),
            Err(BindingError::Malformed)
        );
        // The identity key is checked too.
        let mut identity = bytes;
        let identity_at = SUITE_BYTES + GENERATION_BYTES + KEM_PUBLIC_BYTES;
        identity[identity_at..identity_at + SIGNING_PUBLIC_KEY_BYTES].fill(0);
        assert_eq!(
            BackupKeyBinding::from_bytes(&identity),
            Err(BindingError::Malformed)
        );
    }

    #[test]
    fn a_binding_is_its_fields_and_signature_exactly() {
        assert_eq!(BINDING_BYTES, 2 + 4 + 1216 + 1984 + 7856);
        // Every field the recovery key signs is versioned, past the X25519
        // binding of version 1 and the one of version 2, whose generation
        // counted code links that signed none.
        assert_eq!(BINDING_FIELDS_VERSION, 3);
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
