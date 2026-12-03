//! Taking up a re-key over the fake network: the account moves an indexed
//! vault to a new document under a new keyfile, sealed to the members it
//! keeps, and each takes it up; a device it left out can't.

mod common;

use common::index::{
    KEYFILE_KEY, index_request, indexed, naming, once_read, take_part_request, taken, with_keyfile,
};
use common::{FakeNet, Pair, Peer, SETTLE, pair, syncing, tunables, until, vault};
use keys_account::fleet::{EpochBinding, FleetRecord, VaultId as FleetVaultId, VaultSecrets};
use keys_sync::{
    DocId, IndexedVault, PublishStatus, RekeyRefused, RekeyedVault, Transport, VaultId, VerbError,
};

/// The new keyfile's key the re-key seals.
const NEW_KEYFILE_KEY: [u8; 32] = [0x6b; 32];

/// What taking up `v`'s re-key on `peer` takes.
fn rekeyed(peer: &Peer, v: &VaultId) -> RekeyedVault {
    RekeyedVault {
        vault: v.clone(),
        vault_key: peer.device.vault_key(),
    }
}

/// A vault both devices sync, indexed by a, named by its id in the account
/// on both, and taken part in by b.
async fn indexed_on_both(p: &Pair, v: &VaultId) -> (DocId, FleetVaultId) {
    let doc = syncing(p, v, None).await;
    with_keyfile(p);
    let fleet_vault = once_read(|| p.a.service.index_vault(index_request(p, v)))
        .await
        .expect("indexed");
    for peer in [&p.a, &p.b] {
        naming(peer, v, doc, fleet_vault).await;
    }
    until("b to read the vault indexed", || {
        indexed(&p.b, fleet_vault).is_some()
    })
    .await;
    assert_eq!(
        once_read(|| p.b.service.take_part(take_part_request(p))).await,
        Ok(taken(vec![IndexedVault {
            vault: v.clone(),
            fleet_vault,
        }]))
    );
    (doc, fleet_vault)
}

/// The account moves `fleet_vault` to a new document at epoch 2, and a
/// seals its ticket and the new keyfile's key to each of `members`, as a
/// removal that re-keys the vault writes it.
async fn rekey(p: &Pair, fleet_vault: FleetVaultId, members: &[&Peer]) -> DocId {
    let doc = p.a.net.new_doc();
    let node = p.a.service.node().await.expect("node");
    p.a.net.store(Transport::node_id(&*node), doc);
    let ticket = node.share_ticket(doc).await.expect("ticket");
    let epoch = p.account.vault_epoch(fleet_vault, doc, 2);
    let binding = EpochBinding::from(&epoch);
    p.a.service
        .write_fleet(FleetRecord::VaultEpoch(epoch))
        .await
        .expect("epoch");
    for member in members {
        let secrets = VaultSecrets::seal(
            &p.da.enrolment,
            &p.da.vault_key(),
            &binding,
            &member.device.enrolment,
            ticket.as_bytes(),
            &NEW_KEYFILE_KEY,
        )
        .expect("sealed");
        p.a.service
            .write_fleet(FleetRecord::VaultSecrets(secrets))
            .await
            .expect("secrets");
    }
    doc
}

/// A device the account keeps in a re-keyed vault opens the new keyfile's
/// key, and once its key store gives that key, takes up the vault's new
/// document and publishes there; a device the re-key left out is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn each_member_a_rekey_keeps_takes_up_the_new_document() {
    let net = FakeNet::default();
    let p = pair(&net, tunables()).await;
    let v = vault("v");
    let (old_doc, fleet_vault) = indexed_on_both(&p, &v).await;

    // Nothing to take up before the account moves the vault.
    assert_eq!(
        once_read(|| p.b.service.rekeyed_keyfile(rekeyed(&p.b, &v))).await,
        Err(VerbError::Rekey(RekeyRefused::NotMovedOn))
    );

    // The re-key keeps b alone: a is left out.
    let engine_b = p.b.unlock(&v).await;
    let new_doc = rekey(&p, fleet_vault, &[&p.b]).await;
    for peer in [&p.a, &p.b] {
        until("each to see the vault moved on", || {
            peer.status(&v).publish == PublishStatus::MovedOn
        })
        .await;
    }
    assert_eq!(
        once_read(|| p.a.service.rekeyed_keyfile(rekeyed(&p.a, &v))).await,
        Err(VerbError::Rekey(RekeyRefused::NotSealedHere))
    );
    assert_eq!(
        once_read(|| p.a.service.take_up_rekey(rekeyed(&p.a, &v))).await,
        Err(VerbError::Rekey(RekeyRefused::NotSealedHere))
    );

    // b opens the new key, but takes up nothing while its vault still opens
    // with the old keyfile.
    let opened = once_read(|| p.b.service.rekeyed_keyfile(rekeyed(&p.b, &v)))
        .await
        .expect("opened");
    assert_eq!(*opened, NEW_KEYFILE_KEY);
    assert_eq!(
        once_read(|| p.b.service.take_up_rekey(rekeyed(&p.b, &v))).await,
        Err(VerbError::Rekey(RekeyRefused::KeyfileNotRekeyed))
    );
    assert_eq!(
        *p.b.keys.keyfile_key.lock().expect("lock"),
        Some(KEYFILE_KEY)
    );
    // An edit b saves before it takes the re-key up goes nowhere yet: not
    // to the old document, which the left-out device can still read.
    engine_b.save(b"saved before the take-up");
    tokio::time::sleep(SETTLE).await;
    assert!(!net.offers(old_doc, p.db.author, b"saved before the take-up"));

    // Its vault changed to the new keyfile, b takes up the new document,
    // publishes there on the account's word, and lets go of the old one.
    // Taken up, that edit is what b publishes to the new document.
    *p.b.keys.keyfile_key.lock().expect("lock") = Some(NEW_KEYFILE_KEY);
    assert_eq!(
        once_read(|| p.b.service.take_up_rekey(rekeyed(&p.b, &v))).await,
        Ok(new_doc)
    );
    naming(&p.b, &v, new_doc, fleet_vault).await;
    p.b.offers(new_doc, b"saved before the take-up").await;
    until("b to publish to the new document", || {
        p.b.status(&v).publish == PublishStatus::Current
    })
    .await;
    let b_node = Transport::node_id(&*p.b.service.node().await.expect("node"));
    until("b to let go of the old document", || {
        !net.is_open(b_node, old_doc)
    })
    .await;

    // Taken up, there is nothing left to take up; b takes its part at the
    // new epoch.
    assert_eq!(
        once_read(|| p.b.service.take_up_rekey(rekeyed(&p.b, &v))).await,
        Err(VerbError::Rekey(RekeyRefused::NotMovedOn))
    );
    assert_eq!(
        once_read(|| p.b.service.take_part(take_part_request(&p))).await,
        Ok(taken(vec![IndexedVault {
            vault: v.clone(),
            fleet_vault,
        }]))
    );
}
