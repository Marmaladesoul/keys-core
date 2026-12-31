//! Signatures one reader has already found good, so a document read again
//! and again checks each signature once rather than on every read.
//!
//! [`VerifiedOnce`] remembers, for each signature that verified, a digest of
//! the key, the signature and the whole message signed. A record that
//! changes in any byte, or one checked under any other key, has another
//! digest and is checked in full: only what was already proven is taken as
//! proven. A signature that failed is not remembered, so it is checked again
//! each time, as before. For the length of one read it keeps each signing
//! key it parsed too, as parsing a composite key costs about as much as a
//! verification, and a read checks many records by each signer.
//!
//! Which key a record is checked under (an enrolment's, the account
//! identity's, a removed device's or none) is still the caller's choice,
//! made afresh on every read: this only saves doing the same arithmetic over
//! the same bytes twice.
//!
//! It is in memory only, owned by its reader and dropped with it, and
//! bounded: past [`MAX_VERIFIED`] signatures or [`MAX_PARSED_KEYS`] keys it
//! starts again empty. Between reads it holds only the signatures' digests,
//! 32 bytes each.
//!
//! A digest outlives the message it was taken over, so this is for messages
//! that are public: what the workspace signs is keys, ids and records, not
//! secrets.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};

use sha2::{Digest, Sha256};

use crate::hybrid::SigPublic;
use crate::keys::{SIGNATURE_BYTES, SIGNING_PUBLIC_KEY_BYTES};

/// How many good signatures one reader remembers, 32 bytes each. An account
/// at its limits (16 devices, 50 vaults, each vault held by every device)
/// has about 900 records carrying about 1,000 distinct signatures (an
/// enrolment carries several). This holds eight times that, room for the
/// records replaced over a long session, before it starts again: 256 KB of
/// digests, about twice that as a hash set.
pub const MAX_VERIFIED: usize = 8_192;

/// How many parsed signing keys one read keeps: two full accounts' devices
/// and identities, as a friendship's read checks. A parsed key holds
/// ML-DSA's expanded matrix, some tens of kilobytes, so none outlasts the
/// read.
pub const MAX_PARSED_KEYS: usize = 64;

/// Separates these digests from any other SHA-256 of the same bytes.
const DIGEST_LABEL: &[u8] = b"keys-pairing verified signature";

/// Signatures a reader has found good, and the keys it parsed. See the
/// module documentation.
#[derive(Default)]
pub struct VerifiedOnce {
    good: HashSet<[u8; 32]>,
    keys: HashMap<[u8; SIGNING_PUBLIC_KEY_BYTES], SigPublic>,
}

thread_local! {
    /// The reader's memory in use on this thread, while
    /// [`VerifiedOnce::scope`] runs.
    static ACTIVE: RefCell<Option<VerifiedOnce>> = const { RefCell::new(None) };
}

/// Gives the memory back to its reader when a scope ends, however it ends,
/// less the keys it parsed.
struct Restore<'a>(&'a mut VerifiedOnce);

impl Drop for Restore<'_> {
    fn drop(&mut self) {
        if let Some(mut memory) = ACTIVE.take() {
            memory.keys = HashMap::new();
            *self.0 = memory;
        }
    }
}

impl VerifiedOnce {
    /// Runs `read` with every signature check on this thread consulting and
    /// adding to this memory. Inside another scope, `read` runs under that
    /// one's memory instead.
    pub fn scope<R>(&mut self, read: impl FnOnce() -> R) -> R {
        if ACTIVE.with_borrow(Option::is_some) {
            return read();
        }
        ACTIVE.set(Some(std::mem::take(self)));
        let _restore = Restore(self);
        read()
    }

    /// How many good signatures it remembers.
    #[cfg(test)]
    fn len(&self) -> usize {
        self.good.len()
    }

    /// Whether it remembers none.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.good.is_empty()
    }

    fn verify(
        &mut self,
        public_key: &[u8; SIGNING_PUBLIC_KEY_BYTES],
        message: &[u8],
        signature: &[u8; SIGNATURE_BYTES],
    ) -> bool {
        let digest = digest(public_key, message, signature);
        if self.good.contains(&digest) {
            return true;
        }
        let verified = match self.keys.get(public_key) {
            Some(key) => key.verify(message, signature),
            None => match SigPublic::from_bytes(public_key) {
                Ok(key) => {
                    let verified = key.verify(message, signature);
                    if self.keys.len() >= MAX_PARSED_KEYS {
                        self.keys.clear();
                    }
                    self.keys.insert(*public_key, key);
                    verified
                }
                Err(_) => false,
            },
        };
        if verified {
            if self.good.len() >= MAX_VERIFIED {
                self.good.clear();
            }
            self.good.insert(digest);
        }
        verified
    }
}

/// Whether `signature` is `public_key`'s over `message`, from the memory of
/// the [`VerifiedOnce::scope`] running on this thread, if any; `None` if
/// none is.
pub(crate) fn verify_in_scope(
    public_key: &[u8; SIGNING_PUBLIC_KEY_BYTES],
    message: &[u8],
    signature: &[u8; SIGNATURE_BYTES],
) -> Option<bool> {
    ACTIVE.with_borrow_mut(|active| {
        active
            .as_mut()
            .map(|memory| memory.verify(public_key, message, signature))
    })
}

/// The key, the signature and the message, as one digest. The key and the
/// signature are of fixed length, so the message is the rest.
fn digest(
    public_key: &[u8; SIGNING_PUBLIC_KEY_BYTES],
    message: &[u8],
    signature: &[u8; SIGNATURE_BYTES],
) -> [u8; 32] {
    Sha256::new()
        .chain_update(DIGEST_LABEL)
        .chain_update(public_key)
        .chain_update(signature)
        .chain_update(message)
        .finalize()
        .into()
}

#[cfg(test)]
mod tests {
    use std::panic::{AssertUnwindSafe, catch_unwind};

    use super::*;
    use crate::keys::{DeviceKeys, DeviceStatement, verify_signature};

    const STATEMENT: DeviceStatement = DeviceStatement::FleetRecord;
    const RECORD: &[&[u8]] = &[b"a record"];
    const CHANGED: &[&[u8]] = &[b"a record, changed"];

    fn signer() -> DeviceKeys {
        DeviceKeys::generate().expect("rng")
    }

    fn key_of(device: &DeviceKeys) -> [u8; SIGNING_PUBLIC_KEY_BYTES] {
        device.sync_keys().signing_public_key()
    }

    fn sign(device: &DeviceKeys, fields: &[&[u8]]) -> [u8; SIGNATURE_BYTES] {
        device.sync_keys().sign_statement(STATEMENT, fields)
    }

    #[test]
    fn a_good_signature_is_remembered_once_and_found_again() {
        let device = signer();
        let signature = sign(&device, RECORD);
        let mut memory = VerifiedOnce::default();
        assert!(memory.scope(|| STATEMENT.verify(&key_of(&device), RECORD, &signature)));
        assert_eq!(memory.len(), 1);
        assert_eq!(memory.keys.capacity(), 0, "a parsed key outlasted its read");
        assert!(memory.scope(|| STATEMENT.verify(&key_of(&device), RECORD, &signature)));
        assert_eq!(memory.len(), 1);
    }

    /// What it remembers is consulted, and only for those exact bytes under
    /// that exact key: a digest planted for a signature that doesn't verify
    /// is taken as proven, which shows a read is answered from memory.
    #[test]
    fn memory_answers_only_for_the_bytes_and_key_it_holds() {
        let device = signer();
        let key = key_of(&device);
        let forged = [0x5a; SIGNATURE_BYTES];
        let message = message(RECORD);
        let mut memory = VerifiedOnce::default();
        memory.good.insert(digest(&key, &message, &forged));
        assert!(memory.scope(|| STATEMENT.verify(&key, RECORD, &forged)));
        assert!(!memory.scope(|| STATEMENT.verify(&key, CHANGED, &forged)));
        assert!(!memory.scope(|| STATEMENT.verify(&key_of(&signer()), RECORD, &forged)));
    }

    #[test]
    fn a_changed_record_is_checked_again_and_refused() {
        let device = signer();
        let signature = sign(&device, RECORD);
        let mut memory = VerifiedOnce::default();
        assert!(memory.scope(|| STATEMENT.verify(&key_of(&device), RECORD, &signature)));
        assert!(!memory.scope(|| STATEMENT.verify(&key_of(&device), CHANGED, &signature)));
        assert_eq!(memory.len(), 1);
    }

    /// The same record and signature, checked under any other key (another
    /// device's, or the signer's after it was replaced), is checked in full.
    #[test]
    fn a_signature_checked_under_another_key_is_checked_again_and_refused() {
        let device = signer();
        let other = signer();
        let signature = sign(&device, RECORD);
        let mut memory = VerifiedOnce::default();
        assert!(memory.scope(|| STATEMENT.verify(&key_of(&device), RECORD, &signature)));
        assert!(!memory.scope(|| STATEMENT.verify(&key_of(&other), RECORD, &signature)));
        assert_eq!(memory.len(), 1);
    }

    #[test]
    fn a_signature_that_fails_is_never_remembered() {
        let device = signer();
        let mut signature = sign(&device, RECORD);
        signature[0] ^= 1;
        let mut memory = VerifiedOnce::default();
        for _ in 0..2 {
            assert!(!memory.scope(|| STATEMENT.verify(&key_of(&device), RECORD, &signature)));
        }
        assert!(memory.is_empty());
    }

    /// Once a scope ends, however it ends, the memory is the reader's
    /// again and checks on the thread are made in full.
    #[test]
    fn the_memory_comes_back_even_from_a_read_that_panics() {
        let device = signer();
        let signature = sign(&device, RECORD);
        let mut memory = VerifiedOnce::default();
        let panicked = catch_unwind(AssertUnwindSafe(|| {
            memory.scope(|| {
                assert!(STATEMENT.verify(&key_of(&device), RECORD, &signature));
                panic!("the read failed");
            })
        }));
        assert!(panicked.is_err());
        assert_eq!(memory.len(), 1);
        assert!(memory.keys.is_empty());
        assert!(ACTIVE.with_borrow(Option::is_none));
        let message = message(RECORD);
        assert!(verify_signature(&key_of(&device), &message, &signature));
        assert_eq!(memory.len(), 1);
    }

    #[test]
    fn a_scope_inside_another_uses_the_outer_memory() {
        let device = signer();
        let signature = sign(&device, RECORD);
        let mut outer = VerifiedOnce::default();
        let mut inner = VerifiedOnce::default();
        outer.scope(|| {
            inner.scope(|| assert!(STATEMENT.verify(&key_of(&device), RECORD, &signature)));
        });
        assert_eq!(outer.len(), 1);
        assert!(inner.is_empty());
    }

    #[test]
    fn past_its_bound_it_starts_again_empty() {
        let device = signer();
        let signature = sign(&device, RECORD);
        let mut memory = VerifiedOnce::default();
        memory.good.extend((0..MAX_VERIFIED).map(|n| {
            digest(
                &[0; SIGNING_PUBLIC_KEY_BYTES],
                &n.to_be_bytes(),
                &[0; SIGNATURE_BYTES],
            )
        }));
        assert!(memory.scope(|| STATEMENT.verify(&key_of(&device), RECORD, &signature)));
        assert_eq!(memory.len(), 1);
    }

    /// A remembered signature changed in either half, or checked under its
    /// key changed in either half, is checked in full and refused: the
    /// signature and the key are both part of what is remembered.
    #[test]
    fn a_remembered_record_with_either_half_changed_is_refused() {
        let device = signer();
        let key = key_of(&device);
        let signature = sign(&device, RECORD);
        let mut memory = VerifiedOnce::default();
        assert!(memory.scope(|| STATEMENT.verify(&key, RECORD, &signature)));
        // ML-DSA's half comes first in both, Ed25519's last.
        for at in [0, SIGNATURE_BYTES - 1] {
            let mut changed = signature;
            changed[at] ^= 1;
            assert!(
                !memory.scope(|| STATEMENT.verify(&key, RECORD, &changed)),
                "a signature changed at byte {at} was taken as proven"
            );
        }
        for at in [0, SIGNING_PUBLIC_KEY_BYTES - 1] {
            let mut changed = key;
            changed[at] ^= 1;
            assert!(
                !memory.scope(|| STATEMENT.verify(&changed, RECORD, &signature)),
                "a key changed at byte {at} was taken as proven"
            );
        }
        assert_eq!(memory.len(), 1);
    }

    /// One read with more signers than [`MAX_PARSED_KEYS`] keeps no more
    /// parsed keys than that.
    #[test]
    fn a_read_keeps_at_most_its_bound_of_parsed_keys() {
        let mut memory = VerifiedOnce::default();
        let most = memory.scope(|| {
            let mut most = 0;
            for _ in 0..=MAX_PARSED_KEYS {
                let device = signer();
                assert!(STATEMENT.verify(&key_of(&device), RECORD, &sign(&device, RECORD)));
                most = most.max(ACTIVE.with_borrow(|a| a.as_ref().map_or(0, |m| m.keys.len())));
            }
            most
        });
        assert!(most <= MAX_PARSED_KEYS, "{most} keys kept");
        assert_eq!(memory.len(), MAX_PARSED_KEYS + 1);
    }

    /// The bytes [`STATEMENT`] signs over `fields`.
    fn message(fields: &[&[u8]]) -> Vec<u8> {
        crate::keys::device_statement_message(STATEMENT, fields)
    }
}
