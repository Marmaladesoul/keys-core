//! What a document ticket gives access to.

use iroh_docs::{Capability, DocTicket};
use keys_sync::WriteAccess;
use zeroize::Zeroizing;

/// The document `ticket` gives write access to, and the secret that writes to
/// it, or `None` if it isn't a document ticket or gives read access only.
#[must_use]
pub fn ticket_write_access(ticket: &[u8]) -> Option<WriteAccess> {
    let ticket: DocTicket = std::str::from_utf8(ticket).ok()?.parse().ok()?;
    match ticket.capability {
        Capability::Write(secret) => Some(WriteAccess {
            doc_id: secret.id().to_bytes(),
            secret: Zeroizing::new(secret.to_bytes()),
        }),
        Capability::Read(_) => None,
    }
}

/// The id of the document `ticket` gives write access to, or `None` if it
/// isn't a document ticket or gives read access only.
#[must_use]
pub fn write_ticket_document(ticket: &[u8]) -> Option<[u8; 32]> {
    ticket_write_access(ticket).map(|access| access.doc_id)
}

#[cfg(test)]
mod tests {
    use iroh::{EndpointAddr, SecretKey};
    use iroh_docs::NamespaceSecret;

    use super::*;

    fn ticket(capability: Capability) -> Vec<u8> {
        let peer = SecretKey::from_bytes(&[1; 32]).public();
        DocTicket::new(capability, vec![EndpointAddr::new(peer)])
            .to_string()
            .into_bytes()
    }

    #[test]
    fn a_write_ticket_gives_its_document_and_the_documents_secret() {
        let secret = NamespaceSecret::from_bytes(&[7; 32]);
        let id = secret.id().to_bytes();
        let ticket = ticket(Capability::Write(secret));
        assert_eq!(write_ticket_document(&ticket), Some(id));
        let access = ticket_write_access(&ticket).unwrap();
        assert_eq!((access.doc_id, *access.secret), (id, [7; 32]));
    }

    #[test]
    fn a_read_ticket_or_anything_else_gives_none() {
        let secret = NamespaceSecret::from_bytes(&[7; 32]);
        assert_eq!(
            write_ticket_document(&ticket(Capability::Read(secret.id()))),
            None
        );
        assert_eq!(write_ticket_document(b"docaaaa"), None);
        assert_eq!(write_ticket_document(&[0xff, 0xfe]), None);
    }
}
