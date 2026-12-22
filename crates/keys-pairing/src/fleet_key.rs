//! The fleet key: one random symmetric key per account fleet document, held
//! by every device of the account, that seals every value in that document
//! and names its entries.
//!
//! Anyone holding the document's id, its write ticket or a copy of a
//! device's document store sees only sealed values under opaque entry keys.
//! It is for the pairing bundle to carry to a new device (that bundle isn't
//! built yet), and is stored readable after the
//! device's first unlock, like the device's sync keys: a locked device still
//! reads the fleet document to know which authors its vault documents bind.
//!
//! **Entry keys.** A record's entry key is a MAC under the key of what the
//! record is about, so a device rewriting a record replaces it, and the key
//! says nothing about the record to anyone without the key. **Sealing.**
//! Each value is sealed with AES-256-GCM under a key of its own, derived
//! from a fresh salt, for one place (the document id and entry key), so a
//! sealed value moved anywhere else no longer opens. Both are set out byte
//! for byte in this crate's `doc_key` module.
//!
//! **Successor checks.** When an account's fleet document is replaced (a
//! device removed), the account signs a check naming the new document and
//! its new fleet key at once: `HMAC-SHA-256(K', lv_cat(label, doc_id))`
//! under the new key `K'`. Whoever is given a key and a document can tell
//! whether they are the ones the account signed for; whoever holds only the
//! old fleet key learns neither from it.

use zeroize::Zeroizing;

use crate::PairingError;
use crate::cpace::lv_cat;
use crate::doc_key::{DOC_KEY_BYTES, DocKey, DocKeyLabels};
pub use crate::doc_key::{ENTRY_KEY_BYTES, SEALED_OVERHEAD_BYTES};
use crate::keys::{
    STORED_HEADER_BYTES, STORED_KIND_FLEET, StoredKeysError, stored_fields, stored_form,
};

/// Length of the fleet key.
pub const FLEET_KEY_BYTES: usize = DOC_KEY_BYTES;
/// Length of the fleet key's stored form: the header and the key.
pub const FLEET_KEY_STORED_BYTES: usize = STORED_HEADER_BYTES + FLEET_KEY_BYTES;

pub(crate) const ENTRY_KEY_LABEL: &[u8] = b"keys fleet entry key";
pub(crate) const VALUE_KEY_LABEL: &[u8] = b"keys fleet value key";
pub(crate) const VALUE_AAD_LABEL: &[u8] = b"keys fleet value";
const LABELS: DocKeyLabels = DocKeyLabels {
    entry_key: ENTRY_KEY_LABEL,
    value_key: VALUE_KEY_LABEL,
    value: VALUE_AAD_LABEL,
};
pub(crate) const SUCCESSOR_CHECK_LABEL: &[u8] = b"keys fleet successor check";
/// Length of a successor check.
pub const SUCCESSOR_CHECK_BYTES: usize = 32;

/// An account's fleet key. Wiped on drop.
pub struct FleetKey(DocKey);

impl std::fmt::Debug for FleetKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("FleetKey(<redacted>)")
    }
}

impl FleetKey {
    /// A fresh fleet key.
    ///
    /// # Errors
    /// [`PairingError::Random`] if the system random source fails.
    pub fn generate() -> Result<Self, PairingError> {
        DocKey::generate(&LABELS).map(Self)
    }

    /// The stored form: a version, a kind and the key.
    #[must_use]
    pub fn to_stored(&self) -> Zeroizing<Vec<u8>> {
        stored_form(STORED_KIND_FLEET, &[self.0.as_bytes()])
    }

    /// Reads a stored form.
    ///
    /// # Errors
    /// [`StoredKeysError`] if it isn't a fleet key's stored form.
    pub fn from_stored(stored: &[u8]) -> Result<Self, StoredKeysError> {
        let [key] = stored_fields(stored, STORED_KIND_FLEET)?;
        Ok(Self::copy_of(key))
    }

    /// The entry key for `slot`.
    #[must_use]
    pub fn entry_key(&self, slot: &[u8]) -> [u8; ENTRY_KEY_BYTES] {
        self.0.entry_key(slot)
    }

    /// The check naming document `doc_id` as this key's: what the account
    /// signs when its fleet document moves to `doc_id` under this key.
    #[must_use]
    pub fn successor_check(&self, doc_id: &[u8]) -> [u8; SUCCESSOR_CHECK_BYTES] {
        *self.0.mac(&lv_cat(&[SUCCESSOR_CHECK_LABEL, doc_id]))
    }

    /// The key itself, for sealing it to a device.
    pub(crate) fn as_bytes(&self) -> &[u8; FLEET_KEY_BYTES] {
        self.0.as_bytes()
    }

    /// The fleet key with these bytes, as opened from an envelope. The
    /// caller still owns, and must wipe, `bytes`.
    pub(crate) fn copy_of(bytes: &[u8; FLEET_KEY_BYTES]) -> Self {
        Self(DocKey::copy_of(bytes, &LABELS))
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::doc_key::SALT_BYTES;
    use crate::random::scripted;

    const PLACE: [&[u8]; 2] = [b"doc", b"entry"];

    fn key() -> FleetKey {
        FleetKey::copy_of(&[0x4b; FLEET_KEY_BYTES])
    }

    #[test]
    fn a_sealed_value_opens_only_in_its_place_under_its_key() {
        let key = key();
        let sealed = key.seal(&PLACE, b"roster entry").expect("random");
        assert_eq!(sealed.len(), SEALED_OVERHEAD_BYTES + b"roster entry".len());
        assert_eq!(
            key.open(&PLACE, &sealed).as_deref().map(Vec::as_slice),
            Some(&b"roster entry"[..])
        );
        assert!(key.open(&[b"doc", b"other entry"], &sealed).is_none());
        assert!(key.open(&[b"other doc", b"entry"], &sealed).is_none());
        assert!(key.open(&[b"doc"], &sealed).is_none());
        // lv_cat keeps the parts apart: the same bytes split differently
        // are another place.
        assert!(key.open(&[b"docentry"], &sealed).is_none());
        assert!(key.open(&[b"doc", b"entry", b""], &sealed).is_none());
        let other = FleetKey::generate().expect("random");
        assert!(other.open(&PLACE, &sealed).is_none());
    }

    #[test]
    fn every_change_to_a_sealed_value_is_refused() {
        let key = key();
        let sealed = key.seal(&PLACE, b"value").expect("random");
        for index in 0..sealed.len() {
            for bit in 0..8 {
                let mut altered = sealed.clone();
                altered[index] ^= 1 << bit;
                assert!(
                    key.open(&PLACE, &altered).is_none(),
                    "byte {index} bit {bit}"
                );
            }
        }
        for length in 0..sealed.len() {
            assert!(
                key.open(&PLACE, &sealed[..length]).is_none(),
                "cut to {length}"
            );
        }
        let mut longer = sealed.clone();
        longer.push(0);
        assert!(key.open(&PLACE, &longer).is_none());
    }

    #[test]
    fn each_value_has_a_salt_of_its_own() {
        let key = key();
        let first = key.seal(&PLACE, b"same").expect("random");
        let second = key.seal(&PLACE, b"same").expect("random");
        assert_ne!(first[1..=SALT_BYTES], second[1..=SALT_BYTES]);
        assert_ne!(first, second);
    }

    #[test]
    fn entry_keys_are_per_slot_and_per_key() {
        let key = key();
        assert_eq!(key.entry_key(b"slot"), key.entry_key(b"slot"));
        assert_ne!(key.entry_key(b"slot"), key.entry_key(b"slot2"));
        let other = FleetKey::generate().expect("random");
        assert_ne!(key.entry_key(b"slot"), other.entry_key(b"slot"));
    }

    #[test]
    fn a_successor_check_names_one_document_under_one_key() {
        let key = key();
        let check = key.successor_check(b"doc");
        assert_eq!(check, key.successor_check(b"doc"));
        assert_ne!(check, key.successor_check(b"other doc"));
        let other = FleetKey::generate().expect("random");
        assert_ne!(check, other.successor_check(b"doc"));
        // Kept apart from entry keys of the same bytes.
        assert_ne!(check, key.entry_key(b"doc"));
        assert_eq!(
            crate::hex::encode(&check),
            "7cf74eb7b1b5d67e9643429cf3e03a136852e859f372db91328fc75cc8f01a14"
        );
    }

    #[test]
    fn the_stored_form_round_trips_and_is_kept_apart_from_other_keys() {
        let key = FleetKey::generate().expect("random");
        let stored = key.to_stored();
        assert_eq!(stored.len(), 2 + FLEET_KEY_BYTES);
        let back = FleetKey::from_stored(&stored).expect("stored form");
        assert_eq!(back.entry_key(b"slot"), key.entry_key(b"slot"));
        let vault = crate::DeviceKeys::generate().expect("random");
        assert_eq!(
            FleetKey::from_stored(&vault.vault_key().to_stored()).unwrap_err(),
            StoredKeysError::WrongKind
        );
        assert_eq!(
            FleetKey::from_stored(&stored[..stored.len() - 1]).unwrap_err(),
            StoredKeysError::Damaged
        );
    }

    #[test]
    fn a_failing_random_source_seals_nothing() {
        scripted::with_seed(b"fleet key", || {
            scripted::set_failing(true);
            assert_eq!(key().seal(&PLACE, b"value"), Err(PairingError::Random));
            assert!(matches!(FleetKey::generate(), Err(PairingError::Random)));
        });
    }

    /// Known answers, recomputed independently from the construction in the
    /// module docs (HMAC-SHA-256, `lv_cat`, AES-256-GCM).
    #[test]
    fn fleet_key_known_answer() {
        let key = key();
        assert_eq!(
            crate::hex::encode(&key.entry_key(b"slot")),
            "b24989b88d408d942ad1f80f2aac22b20c17b0a2f5584633b40d613e23af87bf"
        );
        let sealed = scripted::with_seed(b"fleet key known answer", || {
            key.seal(&PLACE, b"roster entry").expect("scripted random")
        });
        assert_eq!(
            crate::hex::encode(&sealed),
            "016c32090ee796807a8140cb5faaa3617899d693bc8b2c830b716984489aef65d130b3856f1aeda246b318a3b0aae8be996f394b25353282d3cd1096a4"
        );
    }
}
