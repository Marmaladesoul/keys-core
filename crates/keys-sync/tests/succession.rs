//! The account moving to a new fleet document over the fake network: a
//! removal run by the core, the remaining devices following it, the client
//! naming the move, the old document served while a device is still on it,
//! and forgetting the account.

mod common;

use std::sync::Arc;
use std::sync::atomic::Ordering;

use common::{Account, Device, FakeNet, Peer, SETTLE, WAIT_LIMIT, config, fleet_key, lock, until};
use keys_account::fleet::{DeviceInfo, FleetRecord};
use keys_pairing::FleetKey;
use keys_sync::state_file::{Loaded, load};
use keys_sync::{
    AccountConfig, AccountPhase, DocId, FleetMove, RemoveDevice, RemoveDeviceError, VerbError,
};

/// Every device of an account running the core on one fleet document, each
/// having written its own enrolment and what it is.
struct Fleet {
    account: Account,
    devices: Vec<Arc<Device>>,
    peers: Vec<Peer>,
    key: Arc<FleetKey>,
    doc: DocId,
}

impl Fleet {
    async fn of(net: &FakeNet, count: usize) -> Self {
        let account = Account::new();
        let devices: Vec<_> = (0..count).map(|_| account.device()).collect();
        let peers: Vec<_> = devices.iter().map(|d| Peer::start(net, d)).collect();
        for peer in &peers {
            peer.service.set_desired(Vec::new()).await.expect("desired");
        }
        let key = fleet_key();
        let doc = peers[0].service.create_fleet().await.expect("fleet");
        let mut ticket = None;
        for (index, (peer, device)) in peers.iter().zip(&devices).enumerate() {
            if let Some(ticket) = &ticket {
                assert_eq!(
                    peer.service.join_fleet(String::clone(ticket)).await,
                    Ok(doc)
                );
            }
            peer.service
                .set_account(Some(config(&account, &key, doc)))
                .await
                .expect("account");
            peer.service
                .write_fleet(FleetRecord::Enrolment(device.enrolment))
                .await
                .expect("enrolment");
            peer.service
                .write_fleet(FleetRecord::DeviceInfo(DeviceInfo {
                    platform: "macos".to_owned(),
                    paired_at: 1,
                    last_seen: 2,
                }))
                .await
                .expect("info");
            if index == 0 {
                ticket = Some(peer.service.share_fleet().await.expect("ticket"));
            }
        }
        let fleet = Self {
            account,
            devices,
            peers,
            key,
            doc,
        };
        for peer in &fleet.peers {
            fleet.everyone_seen(peer).await;
        }
        fleet
    }

    /// Waits until `peer` reads every device and what each one is.
    async fn everyone_seen(&self, peer: &Peer) {
        let count = self.devices.len();
        until("every device and its word to be read", || {
            peer.service.account_status().read.is_some_and(|r| {
                r.view.devices.len() == count && r.view.devices.iter().all(|d| d.info.is_some())
            })
        })
        .await;
    }

    /// Device `by` removes device `target`, asking again while its reads
    /// aren't enough yet, as a client does.
    async fn remove_once_read(&self, by: usize, target: usize) -> FleetMove {
        let deadline = tokio::time::Instant::now() + WAIT_LIMIT;
        loop {
            match self.remove(by, target).await {
                Err(RemoveDeviceError::Verb(VerbError::FleetUnread))
                    if tokio::time::Instant::now() < deadline =>
                {
                    tokio::time::sleep(SETTLE).await;
                }
                result => return result.expect("removed"),
            }
        }
    }

    /// Device `by` removes device `target`, with no vaults to re-key or
    /// write off.
    async fn remove(&self, by: usize, target: usize) -> Result<FleetMove, RemoveDeviceError> {
        self.peers[by]
            .service
            .remove_device(RemoveDevice {
                removed: self.devices[target].id().0,
                account: self.account.keys(),
                vault_key: self.devices[by].vault_key(),
                rekeyed: Vec::new(),
                held: Vec::new(),
                written_off: Vec::new(),
            })
            .await
    }

    /// The account named as `moved` names it.
    fn config_of(&self, moved: &FleetMove) -> AccountConfig {
        AccountConfig {
            identity: moved.new_identity.unwrap_or(self.account.identity()),
            ..config(&self.account, &moved.fleet_key, moved.doc)
        }
    }
}

/// Refused until the account is read in full and shown not to be moving.
fn refused<T>(result: &Result<T, VerbError>) -> bool {
    matches!(
        result,
        Err(VerbError::FleetUnread | VerbError::MoveInFlight)
    )
}

/// What a device says it is, on `platform`.
fn info(platform: &str) -> DeviceInfo {
    DeviceInfo {
        platform: platform.to_owned(),
        paired_at: 1,
        last_seen: 2,
    }
}

/// The same document under the same key.
fn same_move(a: &FleetMove, b: &FleetMove) -> bool {
    a.doc == b.doc
        && a.epoch == b.epoch
        && a.fleet_key.successor_check(&a.doc.0) == b.fleet_key.successor_check(&b.doc.0)
}

fn waiting_move(peer: &Peer) -> Option<FleetMove> {
    peer.service.account_status().moved
}

/// The fleet record of `peer`'s state file, once it has shut down.
async fn fleet_record(peer: &Peer) -> keys_sync::state_file::FleetRecord {
    peer.service.shutdown().await;
    let Loaded::Read(state) = load(&peer.state_dir()) else {
        panic!("no state file");
    };
    state.fleet.expect("a fleet record")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_removal_moves_the_remaining_devices_and_not_the_removed_one() {
    let net = FakeNet::default();
    let fleet = Fleet::of(&net, 3).await;
    let (a, b, c) = (&fleet.peers[0], &fleet.peers[1], &fleet.peers[2]);

    let moved = fleet.remove(0, 2).await.expect("removed");
    assert_eq!(moved.epoch, 1);
    assert_ne!(moved.doc, fleet.doc);
    assert_eq!(moved.new_identity, None);
    // Never the old key, which the removed device holds.
    assert_ne!(
        moved.fleet_key.successor_check(&moved.doc.0),
        fleet.key.successor_check(&moved.doc.0)
    );
    // The same move waits in the status for the client to name.
    until("the move to wait in a's status", || {
        waiting_move(a).is_some_and(|m| same_move(&m, &moved))
    })
    .await;

    // The other remaining device follows on its own read of the old
    // document, to the very same document and key.
    until("b to follow", || {
        waiting_move(b).is_some_and(|m| same_move(&m, &moved))
    })
    .await;
    // The removed device is sealed nothing to follow with.
    tokio::time::sleep(SETTLE).await;
    assert!(waiting_move(c).is_none());

    // Each names the move; the core takes it up and reads the new document:
    // two devices, each having carried over what it is, the third removed.
    for peer in [a, b] {
        peer.service
            .set_account(Some(fleet.config_of(&moved)))
            .await
            .expect("named");
        until("the new document to be read", || {
            waiting_move(peer).is_none()
                && peer.service.account_status().read.is_some_and(|r| {
                    r.view.doc_id == moved.doc.0
                        && r.view.epoch == Some(1)
                        && r.view.devices.len() == 2
                        && r.view.devices.iter().all(|d| d.info.is_some())
                        && r.view.is_removed(&fleet.devices[2].id().0)
                })
        })
        .await;
    }

    // The epoch is accepted with the move and survives a relaunch.
    for peer in [a, b] {
        let record = fleet_record(peer).await;
        assert_eq!((record.doc, record.accepted_epoch), (moved.doc, Some(1)));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_old_document_is_served_until_every_device_has_followed() {
    let net = FakeNet::default();
    let fleet = Fleet::of(&net, 3).await;
    let (a, b) = (&fleet.peers[0], &fleet.peers[1]);
    // b is away for now.
    b.faults().offline.store(true, Ordering::SeqCst);

    let moved = fleet.remove(0, 2).await.expect("removed");
    a.service
        .set_account(Some(fleet.config_of(&moved)))
        .await
        .expect("named");
    until("a to read the new document", || {
        a.service
            .account_status()
            .read
            .is_some_and(|r| r.view.doc_id == moved.doc.0)
    })
    .await;
    // b hasn't said what it is in the new document, so a keeps the old one
    // open for it.
    tokio::time::sleep(SETTLE).await;
    let node = a.node().expect("node");
    assert!(net.is_open(node, fleet.doc));

    // b comes back, follows and carries over; a lets the old document go.
    b.faults().offline.store(false, Ordering::SeqCst);
    until("b to follow", || waiting_move(b).is_some()).await;
    until("a to leave the old document", || {
        !net.is_open(node, fleet.doc)
    })
    .await;
    assert!(net.is_open(node, moved.doc));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_move_named_wrongly_is_not_taken_up() {
    let net = FakeNet::default();
    let fleet = Fleet::of(&net, 2).await;
    let a = &fleet.peers[0];
    let moved = fleet.remove(0, 1).await.expect("removed");

    // The new document under another key isn't the move: nothing is
    // accepted.
    a.service
        .set_account(Some(config(&fleet.account, &fleet_key(), moved.doc)))
        .await
        .expect("named");
    until("the move to be let go", || waiting_move(a).is_none()).await;
    // Naming the old document again finds the move again, in its successor.
    a.service
        .set_account(Some(config(&fleet.account, &fleet.key, fleet.doc)))
        .await
        .expect("named");
    until("the move to be found again", || {
        waiting_move(a).is_some_and(|m| same_move(&m, &moved))
    })
    .await;
    let record = fleet_record(a).await;
    assert_eq!((record.doc, record.accepted_epoch), (fleet.doc, None));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn another_removal_waits_for_the_move_to_be_named() {
    let net = FakeNet::default();
    let fleet = Fleet::of(&net, 3).await;
    let (a, b) = (&fleet.peers[0], &fleet.peers[1]);
    let moved = fleet.remove(0, 2).await.expect("removed");
    assert!(matches!(
        fleet.remove(0, 1).await,
        Err(RemoveDeviceError::Verb(VerbError::MoveInFlight))
    ));
    // Nor is anything written to the document being left: it would be lost
    // from the new one.
    assert_eq!(
        a.service
            .write_fleet(FleetRecord::DeviceInfo(info("linux")))
            .await,
        Err(VerbError::MoveInFlight)
    );
    // A device that followed is in the same place until it names the move.
    until("b to follow", || waiting_move(b).is_some()).await;
    assert!(matches!(
        fleet.remove(1, 0).await,
        Err(RemoveDeviceError::Verb(VerbError::MoveInFlight))
    ));

    // Named, the next removal runs from the new document, a step on.
    a.service
        .set_account(Some(fleet.config_of(&moved)))
        .await
        .expect("named");
    until("a to read the new document", || {
        a.service
            .account_status()
            .read
            .is_some_and(|r| r.view.doc_id == moved.doc.0 && r.view.epoch == Some(1))
    })
    .await;
    let second = fleet.remove(0, 1).await.expect("removed again");
    assert_eq!(second.epoch, 2);
}

/// A device whose naming of a move couldn't be written down gets the same
/// answer naming it again, until it can be: it stores the move only on Ok.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn naming_a_move_again_waits_for_it_to_be_written_down() {
    use std::os::unix::fs::PermissionsExt;
    let net = FakeNet::default();
    let fleet = Fleet::of(&net, 3).await;
    let b = &fleet.peers[1];
    fleet.remove(0, 2).await.expect("removed");
    until("b to follow", || waiting_move(b).is_some()).await;
    let moved = waiting_move(b).expect("a move");
    let named = fleet.config_of(&moved);

    let read_only = std::fs::Permissions::from_mode(0o500);
    std::fs::set_permissions(b.state_dir(), read_only).expect("chmod");
    for _ in 0..2 {
        assert_eq!(
            b.service.set_account(Some(named.clone())).await,
            Err(VerbError::StateUnwritable)
        );
    }
    let writable = std::fs::Permissions::from_mode(0o700);
    std::fs::set_permissions(b.state_dir(), writable).expect("chmod");
    b.service.set_account(Some(named)).await.expect("named");
    let record = fleet_record(b).await;
    assert_eq!((record.doc, record.accepted_epoch), (moved.doc, Some(1)));
}

/// A device that names the document it left after taking up a move follows
/// again without writing its old word over what it has said since.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn following_again_keeps_what_was_said_since() {
    let net = FakeNet::default();
    let fleet = Fleet::of(&net, 3).await;
    let (a, b) = (&fleet.peers[0], &fleet.peers[1]);
    let moved = fleet.remove(0, 2).await.expect("removed");
    a.service
        .set_account(Some(fleet.config_of(&moved)))
        .await
        .expect("a named");
    until("b to follow", || waiting_move(b).is_some()).await;
    b.service
        .set_account(Some(fleet.config_of(&moved)))
        .await
        .expect("b named");
    b.service
        .write_fleet(FleetRecord::DeviceInfo(info("linux")))
        .await
        .expect("info");

    b.service
        .set_account(Some(config(&fleet.account, &fleet.key, fleet.doc)))
        .await
        .expect("old named");
    until("b to follow again", || waiting_move(b).is_some()).await;
    let platform_of_b = || {
        a.service.account_status().read.and_then(|r| {
            r.view
                .devices
                .iter()
                .find(|d| d.enrolment.device_id() == fleet.devices[1].id().0)
                .and_then(|d| d.info.as_ref().map(|info| info.platform.clone()))
        })
    };
    until("a to read b's newer word", || {
        platform_of_b().as_deref() == Some("linux")
    })
    .await;
    tokio::time::sleep(SETTLE).await;
    assert_eq!(platform_of_b().as_deref(), Some("linux"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_removal_cut_short_finishes_on_the_same_new_document_when_asked_again() {
    let net = FakeNet::default();
    let fleet = Fleet::of(&net, 3).await;
    let (a, b) = (&fleet.peers[0], &fleet.peers[1]);
    let made = net.docs_made();
    // The new document is written whole; the old document's records don't
    // land.
    lock(&a.faults().fail_set_entry_in).insert(fleet.doc);
    assert!(matches!(
        fleet.remove(0, 2).await,
        Err(RemoveDeviceError::Verb(VerbError::Transport(_)))
    ));
    assert!(waiting_move(a).is_none());
    tokio::time::sleep(SETTLE).await;
    assert!(waiting_move(b).is_none());
    // Another removal is refused while this one is unfinished.
    assert!(matches!(
        fleet.remove(0, 1).await,
        Err(RemoveDeviceError::Verb(VerbError::MoveInFlight))
    ));

    lock(&a.faults().fail_set_entry_in).clear();
    let moved = fleet.remove_once_read(0, 2).await;
    assert_eq!(net.docs_made(), made + 1);
    until("b to follow", || {
        waiting_move(b).is_some_and(|m| same_move(&m, &moved))
    })
    .await;
}

/// What device `index` says it is, as device `reader` reads it.
fn platform_of(fleet: &Fleet, reader: &Peer, index: usize) -> Option<String> {
    reader.service.account_status().read.and_then(|r| {
        r.view
            .devices
            .iter()
            .find(|d| d.enrolment.device_id() == fleet.devices[index].id().0)
            .and_then(|d| d.info.as_ref().map(|info| info.platform.clone()))
    })
}

/// A device that took a move up and then names the document it left, as a
/// client does that crashed before storing the move, isn't offered the new
/// document as an orphan; and what it writes to the old one before a read
/// shows the move (here, while every read of it is incomplete) reaches the
/// new document once it follows again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_write_to_a_document_left_behind_reaches_the_new_one() {
    let net = FakeNet::default();
    let fleet = Fleet::of(&net, 3).await;
    let (a, b) = (&fleet.peers[0], &fleet.peers[1]);
    let moved = fleet.remove(0, 2).await.expect("removed");
    let named = fleet.config_of(&moved);
    a.service
        .set_account(Some(named.clone()))
        .await
        .expect("a named");
    until("b to follow", || waiting_move(b).is_some()).await;
    b.service
        .set_account(Some(named.clone()))
        .await
        .expect("b named");

    b.faults().flooded.store(true, Ordering::SeqCst);
    let old = config(&fleet.account, &fleet.key, fleet.doc);
    b.service.set_account(Some(old)).await.expect("old named");
    assert!(refused(&b.service.orphaned_docs().await));
    until("a read of the old document", || {
        b.service.account_status().read.is_some()
    })
    .await;
    b.service
        .write_fleet(FleetRecord::DeviceInfo(info("linux")))
        .await
        .expect("written to the old document");
    assert!(refused(&b.service.orphaned_docs().await));

    b.faults().flooded.store(false, Ordering::SeqCst);
    until("b to follow again", || waiting_move(b).is_some()).await;
    b.service
        .set_account(Some(named))
        .await
        .expect("b named again");
    until("a to read what b wrote meanwhile", || {
        platform_of(&fleet, a, 1).as_deref() == Some("linux")
    })
    .await;
}

/// The same with the move waiting to be named, and no account named for a
/// moment: what it writes before the read that shows the move reaches the
/// new document.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_write_while_a_move_waits_and_the_account_is_named_again_reaches_the_new_one() {
    let net = FakeNet::default();
    let fleet = Fleet::of(&net, 3).await;
    let (a, b) = (&fleet.peers[0], &fleet.peers[1]);
    let moved = fleet.remove(0, 2).await.expect("removed");
    let named = fleet.config_of(&moved);
    a.service
        .set_account(Some(named.clone()))
        .await
        .expect("a named");
    until("b to follow", || waiting_move(b).is_some()).await;
    let old = config(&fleet.account, &fleet.key, fleet.doc);
    b.service.set_account(None).await.expect("none");
    b.service.set_account(Some(old)).await.expect("old named");
    let wrote = b
        .service
        .write_fleet(FleetRecord::DeviceInfo(info("linux")))
        .await;
    assert!(matches!(wrote, Ok(()) | Err(VerbError::MoveInFlight)));
    until("b to follow again", || waiting_move(b).is_some()).await;
    b.service.set_account(Some(named)).await.expect("b named");
    if wrote.is_ok() {
        until("a to read what b wrote meanwhile", || {
            platform_of(&fleet, a, 1).as_deref() == Some("linux")
        })
        .await;
    }
}

/// A removal isn't planned from a read that came before this device's
/// latest fleet write, even once a read that would list it has begun: it
/// waits for that read, so the write is carried into the new document.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_removal_waits_for_a_read_holding_this_devices_write() {
    let net = FakeNet::default();
    let fleet = Fleet::of(&net, 3).await;
    let (a, b) = (&fleet.peers[0], &fleet.peers[1]);
    a.faults().hang_list_all.store(true, Ordering::SeqCst);
    a.service
        .write_fleet(FleetRecord::DeviceInfo(info("linux")))
        .await
        .expect("written");
    // The read that would list it is under way, held mid-listing.
    tokio::time::sleep(SETTLE).await;
    let early = tokio::time::timeout(SETTLE, fleet.remove(0, 2)).await;
    assert!(
        matches!(
            early,
            Ok(Err(RemoveDeviceError::Verb(VerbError::FleetUnread)))
        ),
        "{early:?}"
    );

    a.faults().hang_list_all.store(false, Ordering::SeqCst);
    until("a to read its own write", || {
        platform_of(&fleet, a, 0).as_deref() == Some("linux")
    })
    .await;
    let moved = fleet.remove_once_read(0, 2).await;
    until("b to follow", || waiting_move(b).is_some()).await;
    b.service
        .set_account(Some(fleet.config_of(&moved)))
        .await
        .expect("b named");
    until("b to read a's write in the new document", || {
        platform_of(&fleet, b, 0).as_deref() == Some("linux")
    })
    .await;
}

/// Naming the account again, as it was, while a fleet write to it is still
/// landing: a removal isn't planned from a read that came before the write
/// landed, so the write is carried into the new document.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn naming_the_account_again_waits_for_a_write_still_landing() {
    let net = FakeNet::default();
    let fleet = Fleet::of(&net, 3).await;
    let (a, b) = (&fleet.peers[0], &fleet.peers[1]);
    a.faults().hang_set_entry.store(true, Ordering::SeqCst);
    let service = Arc::clone(&a.service);
    let write = tokio::spawn(async move {
        service
            .write_fleet(FleetRecord::DeviceInfo(info("linux")))
            .await
    });
    tokio::time::sleep(SETTLE).await;
    let old = config(&fleet.account, &fleet.key, fleet.doc);
    a.service.set_account(None).await.expect("none");
    a.service.set_account(Some(old)).await.expect("named again");
    until("a read of the account named again", || {
        a.service.account_status().read.is_some()
    })
    .await;
    let early = tokio::time::timeout(SETTLE, fleet.remove(0, 2)).await;
    assert!(
        matches!(
            early,
            Ok(Err(RemoveDeviceError::Verb(VerbError::FleetUnread)))
        ),
        "{early:?}"
    );

    a.faults().hang_set_entry.store(false, Ordering::SeqCst);
    write.await.expect("joined").expect("written");
    until("a to read its own write", || {
        platform_of(&fleet, a, 0).as_deref() == Some("linux")
    })
    .await;
    let moved = fleet.remove_once_read(0, 2).await;
    until("b to follow", || waiting_move(b).is_some()).await;
    b.service
        .set_account(Some(fleet.config_of(&moved)))
        .await
        .expect("b named");
    until("b to read a's write in the new document", || {
        platform_of(&fleet, b, 0).as_deref() == Some("linux")
    })
    .await;
}

/// A removal cut short gives way to one another device made: its device
/// follows that one instead of staying where it was.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_removal_cut_short_follows_one_made_elsewhere() {
    let net = FakeNet::default();
    let fleet = Fleet::of(&net, 3).await;
    let a = &fleet.peers[0];
    lock(&a.faults().fail_set_entry_in).insert(fleet.doc);
    assert!(matches!(
        fleet.remove(0, 2).await,
        Err(RemoveDeviceError::Verb(VerbError::Transport(_)))
    ));
    let theirs = fleet.remove(1, 2).await.expect("removed by b");
    until("a to follow b's removal", || {
        waiting_move(a).is_some_and(|m| same_move(&m, &theirs))
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_follower_puts_back_a_tombstone_a_removal_stopped_short_of() {
    let net = FakeNet::default();
    let fleet = Fleet::of(&net, 3).await;
    let (a, b, c) = (&fleet.peers[0], &fleet.peers[1], &fleet.peers[2]);
    let removed = fleet.devices[2].id().0;
    // The old document takes the remaining devices' keys and tickets and
    // the successor, but not the tombstone.
    *lock(&a.faults().fail_set_entry_in_after) = Some((fleet.doc, 3));
    assert!(matches!(
        fleet.remove(0, 2).await,
        Err(RemoveDeviceError::Verb(VerbError::Transport(_)))
    ));
    // b follows, and copies the tombstone the new document has into the
    // old one: c reads itself removed there.
    until("b to follow", || waiting_move(b).is_some()).await;
    until("c to read itself removed", || {
        c.service
            .account_status()
            .read
            .is_some_and(|r| r.view.doc_id == fleet.doc.0 && r.view.is_removed(&removed))
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_removal_the_plan_refuses_writes_nothing() {
    let net = FakeNet::default();
    let fleet = Fleet::of(&net, 2).await;
    let a = &fleet.peers[0];
    let made = net.docs_made();
    assert!(matches!(
        fleet.remove(0, 0).await,
        Err(RemoveDeviceError::Refused(
            keys_account::fleet::RemovalRefused::Itself
        ))
    ));
    // The new document made for it is let go of, and nothing waits.
    assert_eq!(net.docs_made(), made + 1);
    let node = a.node().expect("node");
    until("the new document to go", || {
        net.drops_started().iter().any(|(n, _)| *n == node)
    })
    .await;
    assert!(waiting_move(a).is_none());
    // Nothing is in flight: a removal can run.
    fleet.remove(0, 1).await.expect("removed");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn forgetting_the_account_brings_the_node_back_under_new_ids() {
    let net = FakeNet::default();
    let fleet = Fleet::of(&net, 2).await;
    let (a, da) = (&fleet.peers[0], &fleet.devices[0]);
    let node = a.node().expect("node");
    let binds = a.binds.load(Ordering::SeqCst);

    a.service.forget_account().await.expect("forgotten");
    let status = a.service.account_status();
    assert_eq!(status.phase, AccountPhase::NoAccount);
    assert!(status.read.is_none());
    // The fleet document is gone from the store and the author replaced.
    assert!(net.drops_started().contains(&(node, fleet.doc)));
    assert_eq!(net.replaced_authors(), vec![da.author]);
    // Nothing needs the node now; asked for, it binds again under a new
    // identity.
    let again = a.service.node().await.expect("node");
    assert_ne!(keys_sync::Transport::node_id(&*again), node);
    assert!(a.binds.load(Ordering::SeqCst) > binds);

    // Nothing of the account is kept.
    a.service.shutdown().await;
    let Loaded::Read(state) = load(&a.state_dir()) else {
        panic!("no state file");
    };
    assert!(state.fleet.is_none());
}
