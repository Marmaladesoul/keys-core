//! Helpers for re-keying a vault by hand: the account moves it to a new
//! document under a new keyfile it commits to, proven as asked, and a
//! sealer seals the new document's ticket and keyfile key to the members,
//! as a removal that re-keys it writes them.

use keys_account::fleet::{
    EpochBinding, FleetRecord, RekeyProof, VaultId as FleetVaultId, VaultSecrets,
};
use keys_sync::{DocId, Transport};

use super::index::{KEYFILE_KEY, indexed};
use super::{Pair, Peer};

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
    /// Another document the sealer holds, at the given epoch, under the
    /// vault's keyfile.
    From(DocId, u64),
    /// The document the account indexes the vault at, but made under a
    /// keyfile key other than that epoch's: a forgery.
    ForgedFromIndexed,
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
        MoveProof::FromIndexed | MoveProof::ForgedFromIndexed => {
            let indexed = indexed(sealer, fleet_vault).expect("indexed");
            Some((indexed.doc_id, indexed.epoch))
        }
        MoveProof::From(from, epoch) => Some((from.0, epoch)),
        MoveProof::Unproven => None,
    };
    let from_key = match proof {
        MoveProof::ForgedFromIndexed => FORGED_KEYFILE_KEY,
        _ => KEYFILE_KEY,
    };
    let moved_from = from.map(|(from_doc, from_epoch)| {
        RekeyProof::make(
            &from_key,
            &fleet_vault,
            &from_doc,
            from_epoch,
            &doc.0,
            NEW_EPOCH,
        )
    });
    let ticket = node.share_ticket(doc).await.expect("ticket");
    let epoch = p
        .account
        .moved_epoch(fleet_vault, doc, NEW_EPOCH, moved_from.as_ref());
    let binding = EpochBinding::from(&epoch);
    let epoch_commitment = epoch.keyfile_commitment();
    sealer
        .service
        .write_fleet(FleetRecord::VaultEpoch(epoch))
        .await
        .expect("epoch");
    for member in members {
        let secrets = VaultSecrets::seal(
            &sealer.device.enrolment.device_id(),
            &binding,
            &epoch_commitment,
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
