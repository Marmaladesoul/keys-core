//! Twelve characters a person reads off one device and types or checks on
//! another: the first 60 bits of `SHA-256(label || parts)`, as characters of
//! the recovery code's alphabet in three groups of four
//! ([`crate::recovery_code`]: no lookalikes).
//!
//! Each use has a label of its own, and parts of fixed length.

use sha2::{Digest, Sha256};

use crate::recovery_code::{BITS_PER_CHARACTER, GROUP_LENGTH, symbol};

/// Groups in a short code.
const GROUPS: usize = 3;
/// Characters in a short code, separators aside.
pub(crate) const CHARACTERS: usize = GROUPS * GROUP_LENGTH;

/// The short code of `parts` under `label`, as character values.
pub(crate) fn short_code(label: &[u8], parts: &[&[u8]]) -> [u8; CHARACTERS] {
    let mut hash = Sha256::new().chain_update(label);
    for part in parts {
        hash.update(part);
    }
    let digest = hash.finalize();
    let mut first = [0; size_of::<u128>()];
    first.copy_from_slice(&digest[..size_of::<u128>()]);
    let bits = u128::from_be_bytes(first);
    let top = u128::BITS as usize;
    std::array::from_fn(|index| symbol(bits >> (top - (index + 1) * BITS_PER_CHARACTER)))
}
