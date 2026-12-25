//! Helpers for re-keying a vault by hand: the account moves it to a new
//! document under a new keyfile it commits to, proven as asked, and a
//! sealer seals the new document's ticket and keyfile key to the members,
//! as a removal that re-keys it writes them.

use keys_account::fleet::{
    EpochBinding, FleetRecord, MovedFrom, VaultId as FleetVaultId, VaultSecrets,
};
use keys_sync::{DocId, Transport};

use super::index::{KEYFILE_KEY, indexed};
use super::{Pair, Peer, ticket_for, until};

/// The new keyfile's key the re-key seals.
pub const NEW_KEYFILE_KEY: [u8; 32] = [0x6b; 32];

/// A keyfile key a forger proves a move with: not the vault's.
const FORGED_KEYFILE_KEY: [u8; 32] = [0x99; 32];

/// The epoch a re-key by hand moves the vault to.
pub const NEW_EPOCH: u64 = 2;

/// Which document, if any, proves the move a re-key sealed by hand writes.
#[derive(Clone, Copy)]
pub enum MoveProof {
    /// The document the account indexes the vault at, as a removal that
    /// re-keys the vault proves it.
    FromIndexed,
    /// Another document the sealer holds, under the vault's keyfile.
    From(DocId),
    /// The document the account indexes the vault at, but made under a
    /// keyfile key other than that epoch's: a forgery.
    ForgedFromIndexed,
    /// The document the account indexes the vault at, under the keyfile a
    /// re-key by hand gives it: proven to whoever took that keyfile.
    FromIndexedUnderNew,
    /// None: the epoch carries no proof.
    Unproven,
}

/// [`rekey_to`], to the vault's second epoch.
pub async fn rekey_by(
    sealer: &Peer,
    p: &Pair,
    fleet_vault: FleetVaultId,
    members: &[&Peer],
    proof: MoveProof,
) -> DocId {
    rekey_to(NEW_EPOCH, sealer, p, fleet_vault, members, proof).await
}

/// The account moves `fleet_vault` to a new document at `epoch`, with
/// `sealer` making the new document, proving the move as `proof` says,
/// and sealing it to each of `members`.
pub async fn rekey_to(
    epoch: u64,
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
        MoveProof::FromIndexed | MoveProof::ForgedFromIndexed | MoveProof::FromIndexedUnderNew => {
            // The sealer proves the move from the document its own read
            // indexes the vault at, which may trail what it or others wrote.
            until("the sealer to read the vault indexed", || {
                indexed(sealer, fleet_vault).is_some()
            })
            .await;
            Some(indexed(sealer, fleet_vault).expect("indexed").doc_id)
        }
        MoveProof::From(from) => Some(from.0),
        MoveProof::Unproven => None,
    };
    let from_key = match proof {
        MoveProof::ForgedFromIndexed => FORGED_KEYFILE_KEY,
        MoveProof::FromIndexedUnderNew => NEW_KEYFILE_KEY,
        _ => KEYFILE_KEY,
    };
    let moved_from = from.map(|doc_id| MovedFrom {
        doc_id,
        keyfile_key: &from_key,
    });
    let ticket = node.share_ticket(doc).await.expect("ticket");
    let epoch = p
        .account
        .moved_epoch(fleet_vault, doc, epoch, moved_from.as_ref());
    let binding = EpochBinding::from(&epoch);
    let epoch_commitment = epoch.keyfile_commitment();
    sealer
        .service
        .write_fleet(FleetRecord::VaultEpoch(epoch))
        .await
        .expect("epoch");
    for member in members {
        seal(sealer, &binding, &epoch_commitment, member, &ticket).await;
    }
    doc
}

/// `sealer` seals `member` the re-key it reads `fleet_vault` at, beside
/// whatever others sealed.
pub async fn seal_too(sealer: &Peer, fleet_vault: FleetVaultId, member: &Peer) {
    let read = indexed(sealer, fleet_vault).expect("indexed");
    let ticket = ticket_for(DocId(read.doc_id));
    let commitment = &read.keyfile_commitment;
    seal(sealer, &read.binding(), commitment, member, &ticket).await;
}

async fn seal(
    sealer: &Peer,
    binding: &EpochBinding,
    commitment: &[u8; 32],
    member: &Peer,
    ticket: &str,
) {
    let secrets = VaultSecrets::seal(
        &sealer.device.enrolment.device_id(),
        binding,
        commitment,
        &member.device.enrolment,
        ticket.as_bytes(),
        &NEW_KEYFILE_KEY,
        &[],
    )
    .expect("sealed");
    sealer
        .service
        .write_fleet(FleetRecord::VaultSecrets(secrets))
        .await
        .expect("secrets");
}
