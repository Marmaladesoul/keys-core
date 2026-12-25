//! Document tickets as the account's flows carry them, and what one gives.

use keys_pairing::vault_seal::DOC_SECRET_BYTES;
use zeroize::Zeroizing;

use crate::statement::DOC_ID_BYTES;

/// Whether `ticket` is a document ticket as the document layer writes one:
/// one to `max_bytes` bytes of printable ASCII.
pub(crate) fn is_document_ticket(ticket: &[u8], max_bytes: usize) -> bool {
    (1..=max_bytes).contains(&ticket.len()) && ticket.iter().all(u8::is_ascii_graphic)
}

/// What a document's write ticket gives: the document, and the secret that
/// writes to it, which only the devices given a ticket have. The document
/// layer reads it from a ticket; this crate takes that reading as a closure,
/// `write_access`.
#[derive(Clone)]
pub struct WriteAccess {
    pub doc_id: [u8; DOC_ID_BYTES],
    pub secret: Zeroizing<[u8; DOC_SECRET_BYTES]>,
}

/// Names the document only.
impl std::fmt::Debug for WriteAccess {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WriteAccess")
            .field("doc_id", &self.doc_id)
            .finish_non_exhaustive()
    }
}
