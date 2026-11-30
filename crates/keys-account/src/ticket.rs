//! Document tickets as the account's flows carry them.

/// Whether `ticket` is a document ticket as the document layer writes one:
/// one to `max_bytes` bytes of printable ASCII.
pub(crate) fn is_document_ticket(ticket: &[u8], max_bytes: usize) -> bool {
    (1..=max_bytes).contains(&ticket.len()) && ticket.iter().all(u8::is_ascii_graphic)
}
