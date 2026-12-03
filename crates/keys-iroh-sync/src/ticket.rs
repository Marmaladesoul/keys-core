//! What a document ticket gives access to.

use iroh_docs::{Capability, DocTicket};
use keys_pairing::keys::SIGNATURE_BYTES;
use keys_sync::RekeyProofMessage;

/// `message` signed with the write secret `ticket` gives, or `None` if it
/// isn't a document ticket or gives read access only. A re-key's proof is
/// all it signs ([`RekeyProofMessage`]).
#[must_use]
pub fn prove_rekey(ticket: &[u8], message: &RekeyProofMessage) -> Option<[u8; SIGNATURE_BYTES]> {
    let ticket: DocTicket = std::str::from_utf8(ticket).ok()?.parse().ok()?;
    sign_rekey_proof(&ticket.capability, message)
}

/// `message` signed with `capability`'s write secret, if it has one.
pub(crate) fn sign_rekey_proof(
    capability: &Capability,
    message: &RekeyProofMessage,
) -> Option<[u8; SIGNATURE_BYTES]> {
    match capability {
        Capability::Write(secret) => Some(secret.sign(message.as_bytes()).to_bytes()),
        Capability::Read(_) => None,
    }
}

/// The id of the document `ticket` gives write access to, or `None` if it
/// isn't a document ticket or gives read access only.
#[must_use]
pub fn write_ticket_document(ticket: &[u8]) -> Option<[u8; 32]> {
    let ticket: DocTicket = std::str::from_utf8(ticket).ok()?.parse().ok()?;
    match ticket.capability {
        Capability::Write(secret) => Some(secret.id().to_bytes()),
        Capability::Read(_) => None,
    }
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
    fn a_write_ticket_gives_its_document() {
        let secret = NamespaceSecret::from_bytes(&[7; 32]);
        let id = secret.id().to_bytes();
        assert_eq!(
            write_ticket_document(&ticket(Capability::Write(secret))),
            Some(id)
        );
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

    /// The vault and new document a test move names.
    const VAULT: [u8; 16] = [0x7a; 16];
    const NEW_DOC: [u8; 32] = [0xd2; 32];

    #[test]
    fn a_write_ticket_proves_a_move_under_its_document() {
        let secret = NamespaceSecret::from_bytes(&[7; 32]);
        let id = secret.id().to_bytes();
        let message = RekeyProofMessage::new(&VAULT, &NEW_DOC);
        let signature = prove_rekey(&ticket(Capability::Write(secret)), &message).expect("proved");
        assert!(keys_pairing::keys::verify_signature(
            &id,
            message.as_bytes(),
            &signature
        ));
    }

    #[test]
    fn a_read_ticket_or_anything_else_proves_nothing() {
        let secret = NamespaceSecret::from_bytes(&[7; 32]);
        let message = RekeyProofMessage::new(&VAULT, &NEW_DOC);
        assert_eq!(
            prove_rekey(&ticket(Capability::Read(secret.id())), &message),
            None
        );
        assert_eq!(prove_rekey(b"docaaaa", &message), None);
        assert_eq!(prove_rekey(&[0xff, 0xfe], &message), None);
    }
}
