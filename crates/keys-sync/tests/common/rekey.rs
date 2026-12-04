//! Helpers for re-keying a vault by hand: the account moves it to a new
//! document, proven as asked, and a sealer seals the new document's ticket
//! and keyfile key to the members, as a removal that re-keys it writes them.

use keys_account::fleet::{
    EpochBinding, FleetRecord, RekeyProof, VaultId as FleetVaultId, VaultSecrets,
};
use keys_sync::{DocId, RekeyProofMessage, Transport};

use super::index::indexed;
use super::{Pair, Peer};

/// The new keyfile's key the re-key seals.
pub const NEW_KEYFILE_KEY: [u8; 32] = [0x6b; 32];

/// Which document, if any, proves the move a re-key sealed by hand writes.
#[derive(Clone, Copy)]
pub enum MoveProof {
    /// The document the account indexes the vault at, as a removal that
    /// re-keys the vault proves it.
    FromIndexed,
    /// Another document the sealer holds.
    From(DocId),
    /// None: the epoch carries no proof.
    Unproven,
}

/// The account moves `fleet_vault` to a new document at epoch 2, with
/// `sealer` making the new document, proving the move as `proof` says,
/// and sealing it to each of `members`.
pub async fn rekey_by(
    sealer: &Peer,
    p: &Pair,
    fleet_vault: FleetVaultId,
    members: &[&Peer],
    proof: MoveProof,
) -> DocId {
    let doc = sealer.net.new_doc();
    let node = sealer.service.node().await.expect("node");
    sealer.net.store(Transport::node_id(&*node), doc);
    let from = match proof {
        MoveProof::FromIndexed => {
            Some(DocId(indexed(sealer, fleet_vault).expect("indexed").doc_id))
        }
        MoveProof::From(from) => Some(from),
        MoveProof::Unproven => None,
    };
    let moved_from = match from {
        Some(from) => Some(RekeyProof {
            from_doc: from.0,
            signature: node
                .prove_rekey(from, RekeyProofMessage::new(&fleet_vault, &doc.0))
                .await
                .expect("proved"),
        }),
        None => None,
    };
    let ticket = node.share_ticket(doc).await.expect("ticket");
    let epoch = p
        .account
        .moved_epoch(fleet_vault, doc, 2, moved_from.as_ref());
    let binding = EpochBinding::from(&epoch);
    sealer
        .service
        .write_fleet(FleetRecord::VaultEpoch(epoch))
        .await
        .expect("epoch");
    for member in members {
        let secrets = VaultSecrets::seal(
            &sealer.device.enrolment,
            &sealer.device.vault_key(),
            &binding,
            &member.device.enrolment,
            ticket.as_bytes(),
            &NEW_KEYFILE_KEY,
        )
        .expect("sealed");
        sealer
            .service
            .write_fleet(FleetRecord::VaultSecrets(secrets))
            .await
            .expect("secrets");
    }
    doc
}
