//! A signing public key's 32-byte id.

use sha2::{Digest, Sha256};

use super::SigPublic;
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

/// `SHA-256(lv_cat(role label, public key))`: a composite signing key's id,
/// which fits every 32-byte id slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct KeyId([u8; KEY_ID_BYTES]);

impl KeyId {
    /// The id of `key` in `role`.
    #[must_use]
    pub fn of(role: KeyRole, key: &SigPublic) -> Self {
        Self(Sha256::digest(lv_cat(&[role.label(), &key.to_bytes()])).into())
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
}
