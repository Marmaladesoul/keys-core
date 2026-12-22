//! The construction behind a document's symmetric key: how it names the
//! document's entries and seals their values. The account's fleet document
//! ([`crate::fleet_key`]) and a friendship's ([`crate::friendship_key`]) each
//! have a key of a type of their own, with labels of their own, so nothing
//! sealed or named under one reads as the other's.
//!
//! **Entry keys.** A record's entry key is `HMAC-SHA-256(K, lv_cat(label,
//! slot))`, where the slot is what the record is about. The same slot gives
//! the same key on every device, so a device rewriting a record replaces it,
//! and the key says nothing about the slot to anyone without `K`.
//!
//! **Sealing.** Each value gets a fresh 32-byte salt and a key of its own,
//! `HMAC-SHA-256(K, lv_cat(label, salt))`, used once with AES-256-GCM under
//! the all-zero nonce. With a key per value there is no nonce to repeat, and
//! no limit on how many values one key seals. The associated data is
//! `lv_cat(label, version, bound...)`, where the caller binds the value to
//! its place (the document id and entry key), so a sealed value moved
//! anywhere else no longer opens. The byte form is `version ‖ salt ‖
//! ciphertext ‖ tag`.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::PairingError;
use crate::cpace::lv_cat;
use crate::keys::random_secret;
use crate::secret::Secret;

/// Length of a document's key.
pub(crate) const DOC_KEY_BYTES: usize = 32;
/// Length of an entry key a document's key names.
pub const ENTRY_KEY_BYTES: usize = 32;
/// The version of the sealed form. There is one.
const SEALED_VERSION: u8 = 1;
/// Length of the salt each sealed value's key is derived from.
pub(crate) const SALT_BYTES: usize = 32;
/// Length of the AES-GCM tag.
const TAG_BYTES: usize = 16;
/// What sealing adds to a value: the version, the salt and the tag.
pub const SEALED_OVERHEAD_BYTES: usize = 1 + SALT_BYTES + TAG_BYTES;

type HmacSha256 = Hmac<Sha256>;

/// What keeps one kind of document's key apart from another's: the label of
/// each thing derived from it.
pub(crate) struct DocKeyLabels {
    pub(crate) entry_key: &'static [u8],
    pub(crate) value_key: &'static [u8],
    pub(crate) value: &'static [u8],
}

/// A document's key, with its kind's labels. Wiped on drop.
#[derive(Clone)]
pub(crate) struct DocKey {
    secret: Secret<DOC_KEY_BYTES>,
    labels: &'static DocKeyLabels,
}

impl DocKey {
    pub(crate) fn generate(labels: &'static DocKeyLabels) -> Result<Self, PairingError> {
        Ok(Self::copy_of(&*random_secret()?, labels))
    }

    /// The key with these bytes. The caller still owns, and must wipe,
    /// `bytes`.
    pub(crate) fn copy_of(bytes: &[u8; DOC_KEY_BYTES], labels: &'static DocKeyLabels) -> Self {
        Self {
            secret: Secret::copy_of(bytes),
            labels,
        }
    }

    pub(crate) fn as_bytes(&self) -> &[u8; DOC_KEY_BYTES] {
        self.secret.as_bytes()
    }

    /// The entry key for `slot`.
    pub(crate) fn entry_key(&self, slot: &[u8]) -> [u8; ENTRY_KEY_BYTES] {
        *self.mac(&lv_cat(&[self.labels.entry_key, slot]))
    }

    /// Seals `plaintext` for the place `bound` names.
    ///
    /// # Errors
    /// [`PairingError::Random`] if the system random source fails.
    ///
    /// # Panics
    /// If `plaintext` is longer than AES-GCM allows (64 GiB).
    pub(crate) fn seal(&self, bound: &[&[u8]], plaintext: &[u8]) -> Result<Vec<u8>, PairingError> {
        let mut salt = [0u8; SALT_BYTES];
        crate::random::fill(&mut salt).map_err(|_| PairingError::Random)?;
        let ciphertext = self
            .value_cipher(&salt)
            .encrypt(
                &Nonce::default(),
                Payload {
                    msg: plaintext,
                    aad: &self.value_aad(bound),
                },
            )
            .expect("a document's value is far below AES-GCM's length limit");
        let mut out = Vec::with_capacity(1 + SALT_BYTES + ciphertext.len());
        out.push(SEALED_VERSION);
        out.extend_from_slice(&salt);
        out.extend_from_slice(&ciphertext);
        Ok(out)
    }

    /// Opens a value sealed for the place `bound` names. `None` if it isn't
    /// a sealed value, wasn't sealed under this key, or was sealed for
    /// another place. The plaintext is wiped when the caller drops it.
    pub(crate) fn open(&self, bound: &[&[u8]], sealed: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
        let (&[version], rest) = sealed.split_first_chunk::<1>()?;
        if version != SEALED_VERSION {
            return None;
        }
        let (salt, ciphertext) = rest.split_first_chunk::<SALT_BYTES>()?;
        self.value_cipher(salt)
            .decrypt(
                &Nonce::default(),
                Payload {
                    msg: ciphertext,
                    aad: &self.value_aad(bound),
                },
            )
            .ok()
            .map(Zeroizing::new)
    }

    pub(crate) fn mac(&self, message: &[u8]) -> Zeroizing<[u8; 32]> {
        let mut mac = HmacSha256::new_from_slice(self.secret.as_bytes())
            .expect("HMAC accepts any key length");
        mac.update(message);
        let mut out = Zeroizing::new([0u8; 32]);
        hmac::digest::FixedOutput::finalize_into(mac, (&mut *out).into());
        out
    }

    /// The cipher for one value, keyed from its salt. Built, used and
    /// dropped within one call.
    fn value_cipher(&self, salt: &[u8; SALT_BYTES]) -> Aes256Gcm {
        let key = self.mac(&lv_cat(&[self.labels.value_key, salt]));
        Aes256Gcm::new_from_slice(&*key).expect("a 32-byte key")
    }

    fn value_aad(&self, bound: &[&[u8]]) -> Vec<u8> {
        let mut parts: Vec<&[u8]> = Vec::with_capacity(bound.len() + 2);
        parts.push(self.labels.value);
        parts.push(&[SEALED_VERSION]);
        parts.extend_from_slice(bound);
        lv_cat(&parts)
    }
}
