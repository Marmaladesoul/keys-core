//! Helpers for re-keying a vault by hand: the account moves it to a new
//! document under a new keyfile it commits to, proven as asked, and a
//! sealer writes the vault's password there and seals the new document's
//! ticket and factors to the members, as a removal that re-keys it writes
//! them.

use keys_account::DeviceCode;
use keys_account::fleet::{
    EpochBinding, EpochChecks, FleetRecord, HeldSecrets, MovedFrom, PasswordSlot, PasswordVersion,
    VaultId as FleetVaultId, VaultPassword, VaultSecrets,
};
use keys_sync::{DocId, MoveWord, RekeyOffer, RekeyedVault, Transport, VaultId, VerbError, Vouch};

use super::index::{KEYFILE_KEY, PASSWORD, factors, indexed, once_read};
use super::{Device, Pair, Peer, access, ticket_for, until};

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

/// [`rekey_to`], with `password` the vault's there, or none written at all.
pub async fn rekey_with_password(
    p: &Pair,
    fleet_vault: FleetVaultId,
    members: &[&Peer],
    proof: MoveProof,
    password: Option<&[u8]>,
) -> DocId {
    rekey_as(NEW_EPOCH, &p.a, p, fleet_vault, members, proof, password).await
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
    rekey_as(
        epoch,
        sealer,
        p,
        fleet_vault,
        members,
        proof,
        Some(PASSWORD),
    )
    .await
}

async fn rekey_as(
    epoch: u64,
    sealer: &Peer,
    p: &Pair,
    fleet_vault: FleetVaultId,
    members: &[&Peer],
    proof: MoveProof,
    password: Option<&[u8]>,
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
    let from = from.map(|doc| access(DocId(doc)));
    let moved_from = from.as_ref().map(|access| MovedFrom {
        access,
        keyfile_key: &from_key,
    });
    let ticket = node.share_ticket(doc).await.expect("ticket");
    let epoch = p
        .account
        .moved_epoch(fleet_vault, doc, epoch, moved_from.as_ref());
    let binding = EpochBinding::from(&epoch);
    let checks = epoch.checks();
    sealer
        .service
        .write_fleet(FleetRecord::VaultEpoch(epoch))
        .await
        .expect("epoch");
    if let Some(password) = password {
        write_password(sealer, &binding, password).await;
    }
    for member in members {
        seal(sealer, &binding, &checks, member, &ticket).await;
    }
    doc
}

/// `writer` writes `password` as the first at the epoch by hand `binding`
/// names.
async fn write_password(writer: &Peer, binding: &EpochBinding, password: &[u8]) {
    let written = VaultPassword::seal(
        &writer.device.enrolment.device_id(),
        binding,
        PasswordSlot::A,
        PasswordVersion::first().expect("rng"),
        &factors(NEW_KEYFILE_KEY).password_key,
        password,
    )
    .expect("sealed");
    writer
        .service
        .write_fleet(FleetRecord::VaultPassword(Box::new(written)))
        .await
        .expect("password");
}

/// `sealer` seals `member` the re-key it reads `fleet_vault` at, beside
/// whatever others sealed.
pub async fn seal_too(sealer: &Peer, fleet_vault: FleetVaultId, member: &Peer) {
    let read = indexed(sealer, fleet_vault).expect("indexed");
    let ticket = ticket_for(DocId(read.doc_id));
    seal(sealer, &read.binding(), &read.checks, member, &ticket).await;
}

async fn seal(
    sealer: &Peer,
    binding: &EpochBinding,
    checks: &EpochChecks,
    member: &Peer,
    ticket: &str,
) {
    let secrets = VaultSecrets::seal(
        &sealer.device.enrolment.device_id(),
        binding,
        checks,
        &member.device.enrolment,
        &HeldSecrets {
            ticket: ticket.as_bytes(),
            doc_secret: &access(DocId(binding.doc_id)).secret,
            factors: &factors(NEW_KEYFILE_KEY),
            move_keys: &[],
        },
    )
    .expect("sealed");
    sealer
        .service
        .write_fleet(FleetRecord::VaultSecrets(secrets))
        .await
        .expect("secrets");
}

/// What taking up `v`'s re-key on `peer` takes.
pub fn rekeyed(peer: &Peer, v: &VaultId) -> RekeyedVault {
    RekeyedVault {
        vault: v.clone(),
        vault_key: peer.device.vault_key(),
        word: MoveWord::Proof,
        previous_keyfile: peer.keys.kept_aside(),
        typed_password: None,
    }
}

/// What taking up `v`'s re-key on `peer` takes once the user vouched for it.
pub fn vouched(peer: &Peer, v: &VaultId, vouch: Vouch) -> RekeyedVault {
    RekeyedVault {
        word: MoveWord::User(vouch),
        ..rekeyed(peer, v)
    }
}

/// What `peer` offers its user of `v`'s re-key.
pub async fn offered(peer: &Peer, v: &VaultId) -> Result<RekeyOffer, VerbError> {
    once_read(|| {
        let vault_key = rekeyed(peer, v).vault_key;
        peer.service.rekey_offer(v.clone(), vault_key)
    })
    .await
}

/// The user's word on `peer`'s offer of `v`'s re-key, with the code read off
/// `device`, which is all that gave it.
pub async fn word_for(peer: &Peer, v: &VaultId, device: &Device) -> Vouch {
    let offer = offered(peer, v).await.expect("offered");
    assert_eq!(offer.from, [device.fleet_id()]);
    Vouch {
        moved: offer.moved,
        device: device.fleet_id(),
        code: DeviceCode::of(&device.fleet_id()),
    }
}

/// Whether `peer` reads `count` seals for itself at the re-key's epoch
/// ([`NEW_EPOCH`]) of `fleet_vault`. The epoch is checked too: until the
/// re-key reaches `peer`, its read still holds the vault at the epoch it
/// was indexed at, where each member already has its seal, so a count
/// alone would be met before the move or its seals have been read.
pub fn sealed_to(peer: &Peer, fleet_vault: FleetVaultId, count: usize) -> bool {
    indexed(peer, fleet_vault).is_some_and(|vault| {
        vault.epoch == NEW_EPOCH
            && vault
                .members
                .iter()
                .find(|member| member.device_id == peer.device.fleet_id())
                .is_some_and(|member| member.sealed.len() == count)
    })
}
