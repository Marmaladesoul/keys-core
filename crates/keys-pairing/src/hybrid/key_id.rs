//! A signing public key's 32-byte id.

use sha2::{Digest, Sha256};

use super::{SIG_PUBLIC_BYTES, SigPublic};
use crate::cpace::lv_cat;

/// A key id's length.
pub const KEY_ID_BYTES: usize = 32;

/// What a signing key is for. Each role hashes under its own label, so a
/// device id can never equal an account id, even for the same key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyRole {
    /// A device's signing key.
    Device,
    /// An account's identity key.
    AccountIdentity,
}

impl KeyRole {
    const fn label(self) -> &'static [u8] {
        match self {
            Self::Device => b"keys device key id v1",
            Self::AccountIdentity => b"keys account identity key id v1",
        }
    }
}

/// `SHA-256(lv_cat(role label, public key))`: a signing key's id, which
/// fits every 32-byte id slot whatever the key's length. Ordered by its
/// bytes, so readers that sort by id agree.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KeyId([u8; KEY_ID_BYTES]);

impl KeyId {
    /// The id of `key` in `role`.
    #[must_use]
    pub fn of(role: KeyRole, key: &SigPublic) -> Self {
        Self::of_bytes(role, &key.to_bytes())
    }

    /// The id of the composite key whose bytes are `key`, in `role`: the
    /// same id as [`KeyId::of`] gives the key once read, without reading it.
    /// Every composite key has one spelling, so its bytes name it.
    #[must_use]
    pub fn of_signing_key(role: KeyRole, key: &[u8; SIG_PUBLIC_BYTES]) -> Self {
        Self::of_bytes(role, key)
    }

    fn of_bytes(role: KeyRole, key: &[u8]) -> Self {
        Self(Sha256::digest(lv_cat(&[role.label(), key])).into())
    }

    /// An id read back in.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; KEY_ID_BYTES]) -> Self {
        Self(bytes)
    }

    /// The id's bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; KEY_ID_BYTES] {
        &self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hybrid::SigSecret;

    #[test]
    fn roles_never_collide_and_the_id_is_the_hash() {
        let key = SigSecret::generate().expect("rng");
        let public = key.public_key();
        let device = KeyId::of(KeyRole::Device, public);
        let account = KeyId::of(KeyRole::AccountIdentity, public);
        assert_ne!(device, account);
        let expected: [u8; KEY_ID_BYTES] =
            Sha256::digest(lv_cat(&[b"keys device key id v1", &public.to_bytes()])).into();
        assert_eq!(device.as_bytes(), &expected);
        assert_eq!(KeyId::from_bytes(*device.as_bytes()), device);
        let other = SigSecret::generate().expect("rng");
        assert_ne!(KeyId::of(KeyRole::Device, other.public_key()), device);
    }

    #[test]
    fn a_keys_bytes_give_the_id_the_key_does() {
        let key = SigSecret::generate().expect("rng");
        let bytes = key.public_key().to_bytes();
        for role in [KeyRole::Device, KeyRole::AccountIdentity] {
            assert_eq!(
                KeyId::of_signing_key(role, &bytes),
                KeyId::of(role, key.public_key())
            );
        }
    }
}
