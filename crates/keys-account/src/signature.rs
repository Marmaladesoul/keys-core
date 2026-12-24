//! A composite signature, held on the heap.
//!
//! Every signed record carries a signature of [`SIGNATURE_BYTES`]. Held
//! inline, it makes each record thousands of bytes, and an enum of records
//! (a fleet record) as large as its largest, so a small record's unused
//! space, copied from the stack whenever it moves, is thousands of bytes
//! too. Boxed, a record carries a pointer, and the byte forms are
//! unchanged.

use keys_pairing::keys::SIGNATURE_BYTES;

/// A composite signature's bytes, boxed.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct Signature(Box<[u8; SIGNATURE_BYTES]>);

impl From<[u8; SIGNATURE_BYTES]> for Signature {
    fn from(bytes: [u8; SIGNATURE_BYTES]) -> Self {
        Self(Box::new(bytes))
    }
}

impl std::ops::Deref for Signature {
    type Target = [u8; SIGNATURE_BYTES];

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}
