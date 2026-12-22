//! The pairwise key: one random symmetric key per friendship, held by every
//! device of both accounts, that seals every value in the friendship's
//! document and names its entries.
//!
//! Anyone holding the document's id, its write ticket or a copy of a
//! device's document store sees only sealed values under opaque entry keys.
//! The inviter makes it once the two accounts have verified each other, and
//! sends it down the verified session. Both accounts hold it, so it says
//! nothing about which of them wrote a value: that is the account's
//! signature on what is sealed.
//!
//! **Entry keys.** A record's entry key is a MAC under the key of what the
//! record is about, so a device rewriting a record replaces it, and the key
//! says nothing about the record to anyone without the key. **Sealing.**
//! Each value is sealed with AES-256-GCM under a key of its own, derived
//! from a fresh salt, for one place (the document id and entry key), so a
//! sealed value moved anywhere else no longer opens. Both are set out byte
//! for byte in this crate's `doc_key` module.

use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::PairingError;
use crate::doc_key::{DOC_KEY_BYTES, DocKey, DocKeyLabels, ENTRY_KEY_BYTES};

/// Length of the pairwise key.
pub const FRIENDSHIP_KEY_BYTES: usize = DOC_KEY_BYTES;

pub(crate) const ENTRY_KEY_LABEL: &[u8] = b"keys friendship entry key";
pub(crate) const VALUE_KEY_LABEL: &[u8] = b"keys friendship value key";
pub(crate) const VALUE_AAD_LABEL: &[u8] = b"keys friendship value";
const LABELS: DocKeyLabels = DocKeyLabels {
    entry_key: ENTRY_KEY_LABEL,
    value_key: VALUE_KEY_LABEL,
    value: VALUE_AAD_LABEL,
};

/// A friendship's pairwise key. Wiped on drop, compared in constant time.
#[derive(Clone)]
pub struct FriendshipKey(DocKey);

impl FriendshipKey {
    /// A fresh pairwise key.
    ///
    /// # Errors
    /// [`PairingError::Random`] if the system random source fails.
    pub fn generate() -> Result<Self, PairingError> {
        DocKey::generate(&LABELS).map(Self)
    }

    /// The pairwise key with these bytes, as a verified session or the
    /// account's own record of the friendship carried them. The caller still
    /// owns, and must wipe, `bytes`.
    #[must_use]
    pub fn copy_of(bytes: &[u8; FRIENDSHIP_KEY_BYTES]) -> Self {
        Self(DocKey::copy_of(bytes, &LABELS))
    }

    /// The key itself, for the verified session and the account's own
    /// record of the friendship, which is sealed under the fleet key.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; FRIENDSHIP_KEY_BYTES] {
        self.0.as_bytes()
    }

    /// The entry key for `slot`.
    #[must_use]
    pub fn entry_key(&self, slot: &[u8]) -> [u8; ENTRY_KEY_BYTES] {
        self.0.entry_key(slot)
    }

    /// Seals `plaintext` for the place `bound` names.
    ///
    /// # Errors
    /// [`PairingError::Random`] if the system random source fails.
    ///
    /// # Panics
    /// If `plaintext` is longer than AES-GCM allows (64 GiB).
    pub fn seal(&self, bound: &[&[u8]], plaintext: &[u8]) -> Result<Vec<u8>, PairingError> {
        self.0.seal(bound, plaintext)
    }

    /// Opens a value sealed for the place `bound` names. `None` if it isn't
    /// a sealed value, wasn't sealed under this key, or was sealed for
    /// another place. The plaintext is wiped when the caller drops it.
    #[must_use]
    pub fn open(&self, bound: &[&[u8]], sealed: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
        self.0.open(bound, sealed)
    }
}

impl PartialEq for FriendshipKey {
    fn eq(&self, other: &Self) -> bool {
        self.as_bytes().ct_eq(other.as_bytes()).into()
    }
}

impl Eq for FriendshipKey {}

impl std::fmt::Debug for FriendshipKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("FriendshipKey(<redacted>)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::FleetKey;

    const PLACE: [&[u8]; 2] = [b"doc", b"entry"];

    #[test]
    fn a_sealed_value_opens_only_in_its_place_under_its_key() {
        let key = FriendshipKey::generate().expect("random");
        let sealed = key.seal(&PLACE, b"device list").expect("random");
        assert_eq!(
            key.open(&PLACE, &sealed).as_deref().map(Vec::as_slice),
            Some(&b"device list"[..])
        );
        assert!(key.open(&[b"doc", b"other entry"], &sealed).is_none());
        assert!(key.open(&[b"other doc", b"entry"], &sealed).is_none());
        let other = FriendshipKey::generate().expect("random");
        assert!(other.open(&PLACE, &sealed).is_none());
        assert_ne!(key, other);
        assert_eq!(key, FriendshipKey::copy_of(key.as_bytes()));
    }

    /// Even with the same bytes, a fleet key and a pairwise key name other
    /// entries and open none of each other's values.
    #[test]
    fn it_is_kept_apart_from_a_fleet_key_of_the_same_bytes() {
        let bytes = [0x4b; FRIENDSHIP_KEY_BYTES];
        let (key, fleet) = (FriendshipKey::copy_of(&bytes), FleetKey::copy_of(&bytes));
        assert_ne!(key.entry_key(b"slot"), fleet.entry_key(b"slot"));
        let sealed = key.seal(&PLACE, b"value").expect("random");
        assert!(fleet.open(&PLACE, &sealed).is_none());
        let sealed = fleet.seal(&PLACE, b"value").expect("random");
        assert!(key.open(&PLACE, &sealed).is_none());
    }

    #[test]
    fn it_never_prints_itself() {
        let key = FriendshipKey::copy_of(&[0x4b; FRIENDSHIP_KEY_BYTES]);
        assert_eq!(format!("{key:?}"), "FriendshipKey(<redacted>)");
    }
}
