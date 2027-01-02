//! The account moving to a new fleet document over the fake network: a
//! removal or Lost or Stolen run by the core, the remaining devices
//! following it, the client naming the move, the old document served while
//! a device is still on it or for a window after the move, and forgetting
//! the account.

mod common;

use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use common::{
    Account, Device, FakeNet, Peer, SETTLE, WAIT_LIMIT, config, devices_seen, fleet_key, lock,
    tunables, until,
};
use keys_account::fleet::{
    DeviceInfo, FleetRecord, FleetRefused, REPLACEMENT_EPOCH, RecoveryChangeId, RemovalRefused,
    ReplacementAuthority, Tombstone,
};
use keys_pairing::{AccountKeys, FleetKey, RecoverySecret};
use keys_sync::state_file::{Loaded, load, store};
use keys_sync::{
    AccountConfig, AccountPhase, AccountProblem, DocId, FleetMove, KeysReplacedBy, LostOrStolen,
    MAX_BYTES_BY_OTHERS, MAX_BYTES_PER_KNOWN_WRITER, MAX_BYTES_PER_READ,
    MAX_ENTRIES_PER_KNOWN_WRITER, MAX_FLEET_ENTRIES, MAX_WRITERS_TAKEN_FIRST, NodeId, RemoveDevice,
    RemoveDeviceError, RoundEnd, SyncHint, TakePart, Tunables, VerbError,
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
        Self::of_tuned(net, count, &tunables()).await
    }

    async fn of_tuned(net: &FakeNet, count: usize, tuned: &Tunables) -> Self {
        let account = Account::new();
        let devices: Vec<_> = (0..count).map(|_| account.device()).collect();
        let peers: Vec<_> = devices
            .iter()
            .map(|d| Peer::start_tuned(net, d, tuned.clone()))
            .collect();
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
                .write_fleet(FleetRecord::Enrolment(device.enrolment.clone()))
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
                // No ticket goes before the account's first read.
                devices_seen(peer, 1).await;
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
                removed: self.devices[target].fleet_id(),
                account: self.account.keys(),
                rekeyed: Vec::new(),
                written_off: Vec::new(),
            })
            .await
    }

    /// Device `by` runs Lost or Stolen keeping `survivors`, replacing the
    /// account's keys with `new_account`, with the recovery key or without,
    /// and no vaults to re-key or write off.
    async fn lost_or_stolen(
        &self,
        by: usize,
        survivors: &[usize],
        new_account: &Arc<AccountKeys>,
        with_recovery: bool,
    ) -> Result<FleetMove, RemoveDeviceError> {
        let signed = common::replaced_by(with_recovery, self.account.recovery_secret());
        self.replace_keys(by, survivors, new_account, signed).await
    }

    /// [`Self::lost_or_stolen`], signed by `signed`.
    async fn replace_keys(
        &self,
        by: usize,
        survivors: &[usize],
        new_account: &Arc<AccountKeys>,
        signed: KeysReplacedBy,
    ) -> Result<FleetMove, RemoveDeviceError> {
        self.peers[by]
            .service
            .lost_or_stolen(LostOrStolen {
                survivors: survivors
                    .iter()
                    .map(|&i| self.devices[i].fleet_id())
                    .collect(),
                account: self.account.keys(),
                new_account: Arc::clone(new_account),
                by: signed,
                my_enrolment: self.devices[by].enrolment.clone(),
                rekeyed: Vec::new(),
            })
            .await
    }

    /// The account named as `moved` names it.
    fn config_of(&self, moved: &FleetMove) -> AccountConfig {
        AccountConfig {
            identity: moved.new_identity().unwrap_or(self.account.identity()),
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
    assert_eq!(moved.new_identity(), None);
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
                        && r.view.is_removed(&fleet.devices[2].fleet_id())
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
async fn a_device_yet_to_follow_is_named_and_stops_no_removal() {
    let net = FakeNet::default();
    let fleet = Fleet::of(&net, 4).await;
    let (a, away) = (&fleet.peers[0], &fleet.peers[1]);
    let waiting = || a.service.account_status().yet_to_follow;
    until("a to read the account", || waiting().is_some()).await;
    // No move made this document, so nobody is behind.
    assert_eq!(waiting(), Some(Vec::new()));
    // Two devices are away through a removal.
    away.faults().offline.store(true, Ordering::SeqCst);
    fleet.peers[3]
        .faults()
        .offline
        .store(true, Ordering::SeqCst);
    let first = fleet.remove(0, 2).await.expect("removed");
    a.service
        .set_account(Some(fleet.config_of(&first)))
        .await
        .expect("named");
    // Named before its first read there, a can't tell.
    let mut behind = vec![fleet.devices[1].fleet_id(), fleet.devices[3].fleet_id()];
    behind.sort();
    until("a to say who hasn't followed", || {
        waiting().as_ref() == Some(&behind)
    })
    .await;

    // Removing one of them goes ahead at once, the other still away.
    let second = fleet.remove(0, 3).await.expect("removed too");
    a.service
        .set_account(Some(fleet.config_of(&second)))
        .await
        .expect("named");
    until("a to say who still hasn't", || {
        waiting() == Some(vec![fleet.devices[1].fleet_id()])
    })
    .await;
}

/// A device that goes on refusing the document is named, until this device
/// reads that it was removed, and what it said before this device was
/// suspended counts for nothing afterwards.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn refusals_either_side_of_a_suspension_are_no_stretch() {
    const AFTER: Duration = Duration::from_millis(100);
    let net = FakeNet::default();
    let tuned = Tunables {
        not_served_after: AFTER,
        ..tunables()
    };
    let fleet = Fleet::of_tuned(&net, 2, &tuned).await;
    let a = &fleet.peers[0];
    let other = NodeId(fleet.devices[1].enrolment.endpoint_id());
    let refuses = || {
        let node = a.node().expect("a node");
        net.round_ended(node, fleet.doc, other, RoundEnd::NotServed);
    };
    let named = || a.service.account_status().no_longer_served_by;
    let open = || a.service.account_status().phase == AccountPhase::Open;
    until("a to read both devices", || {
        let read = a.service.account_status().read;
        read.is_some_and(|read| read.view.devices.len() == 2)
    })
    .await;

    refuses();
    tokio::time::sleep(SETTLE).await;
    a.service.hint(SyncHint::AppBackground);
    until("a to be suspended", || a.node().is_none()).await;
    a.service.hint(SyncHint::AppForeground);
    until("a to have the document open again", open).await;
    tokio::time::sleep(AFTER).await;
    refuses();
    tokio::time::sleep(SETTLE).await;
    assert_eq!(named(), []);

    refuses();
    until("the refusals to be named", || named() == [other]).await;

    a.service
        .write_fleet(FleetRecord::Tombstone(Tombstone::sign(
            &fleet.account.keys(),
            &fleet.devices[1].fleet_id(),
        )))
        .await
        .expect("tombstone");
    until("the device removed to go unnamed", || named().is_empty()).await;
    refuses();
    tokio::time::sleep(AFTER).await;
    refuses();
    tokio::time::sleep(SETTLE).await;
    assert_eq!(named(), []);
}

/// The test tunables, with a move serving the document it left for
/// `window` whoever has followed.
fn serving_for(window: Duration) -> Tunables {
    Tunables {
        previous_doc_serve_window: window,
        ..tunables()
    }
}

/// Whether `peer`'s read of the old document says `device` was removed and
/// names the account's successor.
fn reads_removal(peer: &Peer, device: &Device) -> bool {
    peer.service
        .account_status()
        .read
        .is_some_and(|r| r.view.is_removed(&device.fleet_id()) && r.view.successor.is_some())
}

/// `peer` names `moved` and reads the new document with itself the only
/// device, having carried over what it is.
async fn name_alone(fleet: &Fleet, peer: &Peer, moved: &FleetMove) {
    peer.service
        .set_account(Some(fleet.config_of(moved)))
        .await
        .expect("named");
    until("the new document to be read alone", || {
        peer.service.account_status().read.is_some_and(|r| {
            r.view.doc_id == moved.doc.0
                && r.view.devices.len() == 1
                && r.view.devices.iter().all(|d| d.info.is_some())
        })
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_device_removed_from_an_account_of_two_reads_its_removal_later() {
    let net = FakeNet::default();
    let fleet = Fleet::of_tuned(&net, 2, &serving_for(WAIT_LIMIT * 6)).await;
    let (a, b) = (&fleet.peers[0], &fleet.peers[1]);
    // b is away through the removal.
    b.faults().offline.store(true, Ordering::SeqCst);

    let moved = fleet.remove(0, 1).await.expect("removed");
    name_alone(&fleet, a, &moved).await;
    // a is the only device left and has carried itself over, yet it serves
    // the old document on: the move is younger than its window.
    tokio::time::sleep(SETTLE).await;
    let node = a.node().expect("node");
    assert!(net.is_open(node, fleet.doc));
    assert!(!reads_removal(b, &fleet.devices[1]));

    // b comes back and reads, from a, that it was removed.
    b.faults().offline.store(false, Ordering::SeqCst);
    until("b to read its removal", || {
        reads_removal(b, &fleet.devices[1])
    })
    .await;
    assert!(waiting_move(b).is_none());
    assert!(net.is_open(node, fleet.doc));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_old_document_is_let_go_once_the_window_closes() {
    let net = FakeNet::default();
    let window = Duration::from_secs(1);
    // No safety tick within the test: the window's own wake lets go.
    let tuned = Tunables {
        safety_tick: WAIT_LIMIT * 2,
        ..serving_for(window)
    };
    let fleet = Fleet::of_tuned(&net, 2, &tuned).await;
    let a = &fleet.peers[0];
    let moved = fleet.remove(0, 1).await.expect("removed");
    let named_at = tokio::time::Instant::now();
    name_alone(&fleet, a, &moved).await;
    let node = a.node().expect("node");
    assert!(net.is_open(node, fleet.doc));

    until("a to let the old document go", || {
        !net.is_open(node, fleet.doc)
    })
    .await;
    assert!(named_at.elapsed() >= window);
    assert!(net.is_open(node, moved.doc));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_move_stamped_ahead_of_the_clock_serves_a_window_from_now() {
    let net = FakeNet::default();
    let window = Duration::from_secs(1);
    let fleet = Fleet::of_tuned(&net, 2, &serving_for(window)).await;
    let a = &fleet.peers[0];
    let moved = fleet.remove(0, 1).await.expect("removed");
    name_alone(&fleet, a, &moved).await;
    let _ = fleet_record(a).await;
    // Before its state file is changed, which it would write over.
    a.service.shutdown().await;

    // As if the clock had read a year ahead when the move was taken up.
    let Loaded::Read(mut state) = load(&a.state_dir()) else {
        panic!("no state file");
    };
    let ahead = now_ms() + 365 * 24 * 60 * 60 * 1000;
    state.fleet.as_mut().expect("fleet").took_up_at_ms = Some(ahead);
    store(&a.state_dir(), &state.encode()).expect("stored");

    // Before the relaunch: the window runs from its first pass.
    let relaunched_at = tokio::time::Instant::now();
    let a = a.relaunch();
    a.service.set_desired(Vec::new()).await.expect("desired");
    name_alone(&fleet, &a, &moved).await;
    let node = a.node().expect("node");
    // The core opens it in a task of its own, so it may not be open yet. A
    // relaunch slower than the window never needs to open it.
    until("a to serve the old document, or the window to pass", || {
        net.is_open(node, fleet.doc) || relaunched_at.elapsed() >= window
    })
    .await;
    until("a to let the old document go", || {
        !net.is_open(node, fleet.doc)
    })
    .await;
    assert!(relaunched_at.elapsed() >= window);
    let record = fleet_record(&a).await;
    assert!(record.took_up_at_ms.is_some_and(|at| at <= now_ms()));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_window_runs_from_the_move_across_a_relaunch() {
    let net = FakeNet::default();
    let fleet = Fleet::of_tuned(&net, 2, &serving_for(WAIT_LIMIT * 6)).await;
    let a = &fleet.peers[0];
    let moved = fleet.remove(0, 1).await.expect("removed");
    let before = now_ms();
    name_alone(&fleet, a, &moved).await;
    let record = fleet_record(a).await;
    let took_up_at = record.took_up_at_ms.expect("the time it was taken up");
    assert!((before..=now_ms()).contains(&took_up_at));

    // Relaunched, a serves the old document again: the window is the
    // move's, not the run's.
    a.service.shutdown().await;
    let a = a.relaunch();
    a.service.set_desired(Vec::new()).await.expect("desired");
    name_alone(&fleet, &a, &moved).await;
    let node = a.node().expect("node");
    until("a to serve the old document again", || {
        net.is_open(node, fleet.doc)
    })
    .await;
    let record = fleet_record(&a).await;
    assert_eq!(record.took_up_at_ms, Some(took_up_at));

    // Relaunched with the window already past, it serves it no more.
    let tuned = Tunables {
        previous_doc_serve_window: Duration::from_millis(now_ms() - took_up_at),
        ..tunables()
    };
    a.service.shutdown().await;
    let a = a.relaunch_tuned(tuned);
    a.service.set_desired(Vec::new()).await.expect("desired");
    name_alone(&fleet, &a, &moved).await;
    let node = a.node().expect("node");
    tokio::time::sleep(SETTLE).await;
    assert!(!net.is_open(node, fleet.doc));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_device_removed_by_lost_or_stolen_reads_its_removal_later() {
    let net = FakeNet::default();
    let fleet = Fleet::of_tuned(&net, 2, &serving_for(WAIT_LIMIT * 6)).await;
    let (a, b) = (&fleet.peers[0], &fleet.peers[1]);
    b.faults().offline.store(true, Ordering::SeqCst);

    let new_account = replaced(&fleet);
    let moved = fleet
        .lost_or_stolen(0, &[], &new_account, true)
        .await
        .expect("replaced");
    name_alone(&fleet, a, &moved).await;
    tokio::time::sleep(SETTLE).await;
    assert!(net.is_open(a.node().expect("node"), fleet.doc));

    b.faults().offline.store(false, Ordering::SeqCst);
    until("b to read its removal", || {
        reads_removal(b, &fleet.devices[1])
    })
    .await;
    assert!(waiting_move(b).is_none());
}

/// Milliseconds since the Unix epoch, as the core's clock reads them.
fn now_ms() -> u64 {
    let since = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("after the epoch");
    u64::try_from(since.as_millis()).expect("in range")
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
                .find(|d| d.enrolment.device_id() == fleet.devices[1].fleet_id())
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
            .find(|d| d.enrolment.device_id() == fleet.devices[index].fleet_id())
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
    let removed = fleet.devices[2].fleet_id();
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

/// New keys for the test account, as a client makes and keeps them before
/// Lost or Stolen.
fn replaced(fleet: &Fleet) -> Arc<AccountKeys> {
    Arc::new(fleet.account.keys().replaced().expect("rng"))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lost_or_stolen_moves_the_kept_devices_to_the_new_identity() {
    for with_recovery in [true, false] {
        let net = FakeNet::default();
        let fleet = Fleet::of(&net, 3).await;
        let (a, b, c) = (&fleet.peers[0], &fleet.peers[1], &fleet.peers[2]);
        let new_account = replaced(&fleet);
        let new_identity = new_account.public_keys().identity;

        let moved = fleet
            .lost_or_stolen(0, &[1], &new_account, with_recovery)
            .await
            .expect("replaced");
        assert_eq!(moved.epoch, 1);
        assert_ne!(moved.doc, fleet.doc);
        assert_eq!(moved.new_identity(), Some(new_identity));
        assert_eq!(
            moved
                .replacement
                .as_ref()
                .map(|replacement| replacement.encryption().clone()),
            Some(new_account.public_keys().encryption)
        );
        until("the move to wait in a's status", || {
            waiting_move(a).is_some_and(|m| same_move(&m, &moved))
        })
        .await;
        // The kept device follows to the same document and new identity.
        until("b to follow", || {
            waiting_move(b)
                .is_some_and(|m| same_move(&m, &moved) && m.new_identity() == moved.new_identity())
        })
        .await;
        tokio::time::sleep(SETTLE).await;
        assert!(waiting_move(c).is_none());

        // Named with the new identity, the new document reads as its: two
        // devices, nothing of the third, and the new account keys sealed to b.
        let b_id = fleet.devices[1].fleet_id();
        for peer in [a, b] {
            peer.service
                .set_account(Some(fleet.config_of(&moved)))
                .await
                .expect("named");
            until("the new document to be read as the new identity's", || {
                waiting_move(peer).is_none()
                    && peer.service.account_status().read.is_some_and(|r| {
                        r.view.doc_id == moved.doc.0
                            && r.view.epoch == Some(1)
                            && r.view.devices.len() == 2
                            && r.view.enrolled.len() == 2
                            && r.view.removed.is_empty()
                            && r.view.sealed_account_keys.iter().any(|(_, sealed)| {
                                sealed.member() == b_id && sealed.identity() == new_identity
                            })
                    })
            })
            .await;
        }
        for peer in [a, b] {
            let record = fleet_record(peer).await;
            assert_eq!((record.doc, record.accepted_epoch), (moved.doc, Some(1)));
        }
    }
}

/// Whether `peer`'s waiting move is `moved`, with the very replacement of
/// the account's keys `moved` made.
fn hands_over(peer: &Peer, moved: &FleetMove) -> bool {
    waiting_move(peer).is_some_and(|waiting| {
        same_move(&waiting, moved)
            && waiting
                .replacement
                .zip(moved.replacement.as_ref())
                .is_some_and(|(handed, made)| handed.is_same_as(made))
    })
}

/// The device that ran a replacement and one that follows it are each handed
/// it with the move, and again at every launch that names the old document:
/// one that stopped before it named the move, or after but before it stored
/// it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_replacement_is_handed_over_again_until_the_move_is_stored() {
    let net = FakeNet::default();
    let mut fleet = Fleet::of(&net, 3).await;
    let new_account = replaced(&fleet);
    let moved = lost_or_stolen_once_read(&fleet, 0, &[1], &new_account).await;
    assert_eq!(
        moved.replacement.as_ref().map(|r| r.authority()),
        Some(ReplacementAuthority::Recovery)
    );
    for index in [0, 1] {
        until("the replacement with the move", || {
            hands_over(&fleet.peers[index], &moved)
        })
        .await;
        relaunch(&mut fleet, index).await;
        until("it again, the move never named", || {
            hands_over(&fleet.peers[index], &moved)
        })
        .await;
        fleet.peers[index]
            .service
            .set_account(Some(fleet.config_of(&moved)))
            .await
            .expect("named");
        relaunch(&mut fleet, index).await;
        until("it again, the move named but not stored", || {
            hands_over(&fleet.peers[index], &moved)
        })
        .await;
    }
}

/// A device whose client hasn't named a move the old identity key made yet
/// is handed the one the recovery key signed in its place, or none if that
/// one doesn't keep it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_waiting_move_gives_way_to_a_recovery_signed_replacement() {
    for kept in [true, false] {
        let net = FakeNet::default();
        let fleet = Fleet::of(&net, 3).await;
        let b = &fleet.peers[1];
        let first = replaced_once_read(&fleet, 2, &[1], &replaced(&fleet), false).await;
        until("b to be handed the first", || hands_over(b, &first)).await;

        let survivors: &[usize] = if kept { &[1] } else { &[] };
        let second = lost_or_stolen_once_read(&fleet, 0, survivors, &replaced(&fleet)).await;
        until("a to be handed its own", || {
            hands_over(&fleet.peers[0], &second)
        })
        .await;
        until("b's first move to give way", || {
            if kept {
                hands_over(b, &second)
            } else {
                waiting_move(b).is_none()
            }
        })
        .await;
        tokio::time::sleep(SETTLE).await;
        assert_eq!(hands_over(b, &second), kept);
    }
}

/// A replacement the recovery key signed, read while this device still
/// follows the one before it, is followed as soon as that ends, waiting for
/// no other read.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_replacement_read_while_following_another_is_followed_next() {
    let net = FakeNet::default();
    let tuned = Tunables {
        safety_tick: WAIT_LIMIT * 2,
        fleet_follow_deadline: WAIT_LIMIT,
        ..tunables()
    };
    let fleet = Fleet::of_tuned(&net, 3, &tuned).await;
    let (b, c) = (&fleet.peers[1], fleet.devices[2].author);
    // Time to hold back the first's new document before b learns of it, so
    // that b goes on following it.
    net.slow_fetches_by(c, SETTLE * 2);
    let first = replaced_once_read(&fleet, 2, &[1], &replaced(&fleet), false).await;
    let held_back = net.hashes_by(first.doc, c);
    for hash in &held_back {
        net.hang_fetch(*hash);
    }
    let node = b.node().expect("node");
    until("b to follow the first", || net.is_open(node, first.doc)).await;

    let second = lost_or_stolen_once_read(&fleet, 0, &[1], &replaced(&fleet)).await;
    until("b to read the second", || {
        b.service.account_status().read.is_some_and(|read| {
            read.view
                .replacing
                .as_ref()
                .is_some_and(|r| r.authority() == ReplacementAuthority::Recovery)
        })
    })
    .await;
    // The reads that brought it are over: only the follow is left.
    tokio::time::sleep(SETTLE).await;
    assert!(waiting_move(b).is_none());
    for hash in &held_back {
        net.unhang_fetch(*hash);
    }
    until("b to be handed the second", || hands_over(b, &second)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lost_or_stolen_cut_short_finishes_on_the_same_new_document_when_asked_again() {
    let net = FakeNet::default();
    let fleet = Fleet::of(&net, 3).await;
    let (a, b) = (&fleet.peers[0], &fleet.peers[1]);
    let new_account = replaced(&fleet);
    let made = net.docs_made();
    lock(&a.faults().fail_set_entry_in).insert(fleet.doc);
    assert!(matches!(
        fleet.lost_or_stolen(0, &[1], &new_account, true).await,
        Err(RemoveDeviceError::Verb(VerbError::Transport(_)))
    ));
    assert!(waiting_move(a).is_none());
    // A removal isn't the unfinished move, so it is refused meanwhile, and
    // so is Lost or Stolen with other new keys.
    assert!(matches!(
        fleet.remove(0, 2).await,
        Err(RemoveDeviceError::Verb(VerbError::MoveInFlight))
    ));
    assert!(matches!(
        fleet.lost_or_stolen(0, &[1], &replaced(&fleet), true).await,
        Err(RemoveDeviceError::Verb(VerbError::MoveInFlight))
    ));

    lock(&a.faults().fail_set_entry_in).clear();
    let deadline = tokio::time::Instant::now() + WAIT_LIMIT;
    let moved = loop {
        match fleet.lost_or_stolen(0, &[1], &new_account, true).await {
            Err(RemoveDeviceError::Verb(VerbError::FleetUnread))
                if tokio::time::Instant::now() < deadline =>
            {
                tokio::time::sleep(SETTLE).await;
            }
            result => break result.expect("replaced"),
        }
    };
    assert_eq!(net.docs_made(), made + 1);
    assert_eq!(
        moved.new_identity(),
        Some(new_account.public_keys().identity)
    );
    until("b to follow", || {
        waiting_move(b).is_some_and(|m| same_move(&m, &moved))
    })
    .await;
}

/// A replacement the account keys signed, leaving out the device whose own
/// was cut short, doesn't stop that one: the recovery code outranks it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lost_or_stolen_cut_short_finishes_over_one_it_outranks() {
    let net = FakeNet::default();
    let fleet = Fleet::of(&net, 3).await;
    let (a, b) = (&fleet.peers[0], &fleet.peers[1]);
    let new_account = replaced(&fleet);
    lock(&a.faults().fail_set_entry_in).insert(fleet.doc);
    assert!(matches!(
        fleet.lost_or_stolen(0, &[1], &new_account, true).await,
        Err(RemoveDeviceError::Verb(VerbError::Transport(_)))
    ));
    replaced_once_read(&fleet, 2, &[], &replaced(&fleet), false).await;
    until("a to read the other", || {
        a.service
            .account_status()
            .read
            .is_some_and(|r| r.view.replacing.is_some())
    })
    .await;

    lock(&a.faults().fail_set_entry_in).clear();
    let moved = replaced_once_read(&fleet, 0, &[1], &new_account, true).await;
    assert_eq!(
        moved.new_identity(),
        Some(new_account.public_keys().identity)
    );
    until("b to follow", || {
        waiting_move(b).is_some_and(|m| same_move(&m, &moved))
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_new_code_the_old_one_signed_is_followed_and_named_with_its_recovery_key() {
    let net = FakeNet::default();
    let fleet = Fleet::of(&net, 3).await;
    let (a, b, c) = (&fleet.peers[0], &fleet.peers[1], &fleet.peers[2]);
    let (keys, new_code) = AccountKeys::generate().expect("rng");
    let (keys, recovery) = (Arc::new(keys), new_code.public_key());
    let signed = KeysReplacedBy::NewCode {
        old: Some(fleet.account.recovery_secret()),
        new: Arc::new(new_code),
    };
    let moved = fleet
        .replace_keys(0, &[1], &keys, signed)
        .await
        .expect("replaced");

    until("b to follow without a question", || {
        waiting_move(b).is_some_and(|m| same_move(&m, &moved))
    })
    .await;
    assert!(waiting_move(c).is_none());
    let followed = waiting_move(b).expect("waits");
    for m in [&moved, &followed] {
        assert_eq!(m.new_recovery(), Some(recovery));
        let backup_key = m.new_backup_key.as_ref().expect("the new code's");
        assert_eq!(backup_key.identity(), keys.identity_public_key());
    }

    for peer in [a, b] {
        // Never on to the new document trusting the old code.
        let under_old_code = fleet.config_of(&moved);
        assert_eq!(
            peer.service.set_account(Some(under_old_code.clone())).await,
            Err(VerbError::MoveInFlight)
        );
        assert!(waiting_move(peer).is_some_and(|m| same_move(&m, &moved)));
        peer.service
            .set_account(Some(AccountConfig {
                recovery,
                ..under_old_code
            }))
            .await
            .expect("named");
        until("the new document to be read", || {
            waiting_move(peer).is_none()
                && peer.service.account_status().read.is_some_and(|r| {
                    r.view.doc_id == moved.doc.0
                        && r.view.epoch == Some(moved.epoch)
                        && r.view.devices.len() == 2
                })
        })
        .await;
    }
}

/// Device 0 changes the recovery code without the old one, keeping device 1:
/// the move, the new keys and the new code.
async fn changed_without_the_old_code(fleet: &Fleet) -> (FleetMove, Arc<RecoverySecret>) {
    let (keys, new_code) = AccountKeys::generate().expect("rng");
    let (keys, new_code) = (Arc::new(keys), Arc::new(new_code));
    let signed = KeysReplacedBy::NewCode {
        old: None,
        new: Arc::clone(&new_code),
    };
    let moved = fleet
        .replace_keys(0, &[1], &keys, signed)
        .await
        .expect("changed");
    (moved, new_code)
}

/// Waits until `peer`'s user is asked about a new recovery code, which
/// keeps this device if `keeps_me`.
async fn asked(peer: &Peer, keeps_me: bool) {
    until("the question", || {
        (peer.service.account_status().new_recovery_code)
            .is_some_and(|asks| asks.keeps_me == keeps_me)
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_new_code_the_old_one_didnt_sign_is_followed_on_a_yes() {
    let net = FakeNet::default();
    let fleet = Fleet::of(&net, 3).await;
    let (a, b, c) = (&fleet.peers[0], &fleet.peers[1], &fleet.peers[2]);
    let (moved, new_code) = changed_without_the_old_code(&fleet).await;
    asked(b, true).await;
    asked(c, false).await;
    // The device that made it has given its answer.
    assert_eq!(a.service.account_status().new_recovery_code, None);

    let (_, another) = AccountKeys::generate().expect("rng");
    for (peer, code) in [(b, &another), (c, &*new_code)] {
        assert_eq!(
            peer.service
                .follow_new_recovery_code(RecoveryChangeId::of(code.public_key()))
                .await,
            Err(RemovalRefused::MovedOn.into())
        );
        assert!(waiting_move(peer).is_none());
    }
    asked(b, true).await;

    let change = (b.service.account_status().new_recovery_code)
        .expect("asked")
        .change;
    assert_eq!(*change.as_bytes(), new_code.public_key());
    b.service
        .follow_new_recovery_code(change)
        .await
        .expect("the yes");
    assert_eq!(b.service.account_status().new_recovery_code, None);
    until("b to follow", || {
        waiting_move(b).is_some_and(|m| same_move(&m, &moved) && m.new_backup_key.is_some())
    })
    .await;
    b.service
        .set_account(Some(AccountConfig {
            recovery: new_code.public_key(),
            ..fleet.config_of(&moved)
        }))
        .await
        .expect("named");
    assert!(waiting_move(c).is_none());
}

/// A removal cut short can't finish once such a change waits, so it makes
/// way for the question and for Lost or Stolen as its answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_removal_cut_short_makes_way_for_a_new_code_the_old_one_didnt_sign() {
    let net = FakeNet::default();
    let fleet = Fleet::of(&net, 3).await;
    let b = &fleet.peers[1];
    lock(&b.faults().fail_set_entry_in).insert(fleet.doc);
    assert!(matches!(
        fleet.remove(1, 2).await,
        Err(RemoveDeviceError::Verb(VerbError::Transport(_)))
    ));
    changed_without_the_old_code(&fleet).await;
    asked(b, true).await;

    lock(&b.faults().fail_set_entry_in).clear();
    let new_account = replaced(&fleet);
    let moved = replaced_once_read(&fleet, 1, &[0], &new_account, false).await;
    assert_eq!(
        moved.new_identity(),
        Some(new_account.public_keys().identity)
    );
}

/// The answer that isn't a yes: Lost or Stolen run on the device asked. It
/// outranks the change, even where that waits to be named.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lost_or_stolen_without_the_code_answers_a_new_code_the_old_one_didnt_sign() {
    let net = FakeNet::default();
    let fleet = Fleet::of(&net, 3).await;
    let (a, b, c) = (&fleet.peers[0], &fleet.peers[1], &fleet.peers[2]);
    changed_without_the_old_code(&fleet).await;
    asked(b, true).await;
    asked(c, false).await;

    let moved = replaced_once_read(&fleet, 1, &[0, 2], &replaced(&fleet), false).await;
    assert_eq!(moved.new_recovery(), None);
    for peer in [a, c] {
        until("the others to follow it", || {
            waiting_move(peer).is_some_and(|m| same_move(&m, &moved))
        })
        .await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lost_or_stolen_under_another_devices_enrolment_is_refused() {
    let net = FakeNet::default();
    let fleet = Fleet::of(&net, 2).await;
    let made = net.docs_made();
    let result = fleet.peers[0]
        .service
        .lost_or_stolen(LostOrStolen {
            survivors: Vec::new(),
            account: fleet.account.keys(),
            new_account: replaced(&fleet),
            by: common::replaced_by(true, fleet.account.recovery_secret()),
            my_enrolment: fleet.devices[1].enrolment.clone(),
            rekeyed: Vec::new(),
        })
        .await;
    assert!(matches!(
        result,
        Err(RemoveDeviceError::Verb(VerbError::NotEnrolled))
    ));
    assert_eq!(net.docs_made(), made);
    assert!(waiting_move(&fleet.peers[0]).is_none());
}

/// Waits until `peer`'s latest read missed entries it couldn't fetch.
async fn read_incomplete(peer: &Peer) {
    until("a read that missed entries", || {
        peer.service
            .account_status()
            .problems
            .contains(&AccountProblem::Incomplete)
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_lone_survivor_removes_a_device_whose_last_write_it_never_fetched() {
    let net = FakeNet::default();
    let fleet = Fleet::of(&net, 2).await;
    let (a, c) = (&fleet.peers[0], &fleet.peers[1]);
    // The device to remove writes once more, and nobody but it serves
    // what it wrote.
    net.stall_fetches_by(fleet.devices[1].author);
    c.service
        .write_fleet(FleetRecord::DeviceInfo(info("linux")))
        .await
        .expect("info");
    read_incomplete(a).await;
    let moved = fleet.remove_once_read(0, 1).await;
    assert_eq!(moved.epoch, 1);
}

/// Device `by` runs Lost or Stolen as [`Fleet::lost_or_stolen`] does, asking
/// again while its reads aren't enough yet, as a client does.
async fn lost_or_stolen_once_read(
    fleet: &Fleet,
    by: usize,
    survivors: &[usize],
    new_account: &Arc<AccountKeys>,
) -> FleetMove {
    replaced_once_read(fleet, by, survivors, new_account, true).await
}

/// [`lost_or_stolen_once_read`], with the recovery code or without.
async fn replaced_once_read(
    fleet: &Fleet,
    by: usize,
    survivors: &[usize],
    new_account: &Arc<AccountKeys>,
    with_code: bool,
) -> FleetMove {
    let deadline = tokio::time::Instant::now() + WAIT_LIMIT;
    loop {
        match fleet
            .lost_or_stolen(by, survivors, new_account, with_code)
            .await
        {
            Err(RemoveDeviceError::Verb(VerbError::FleetUnread))
                if tokio::time::Instant::now() < deadline =>
            {
                tokio::time::sleep(SETTLE).await;
            }
            result => return result.expect("replaced"),
        }
    }
}

/// Device `index` writes once more, and nobody but it serves what it wrote.
async fn write_unserved(net: &FakeNet, fleet: &Fleet, index: usize) {
    net.stall_fetches_by(fleet.devices[index].author);
    fleet.peers[index]
        .service
        .write_fleet(FleetRecord::DeviceInfo(info("linux")))
        .await
        .expect("info");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lost_or_stolen_runs_past_the_write_of_the_one_device_it_removes() {
    let net = FakeNet::default();
    let fleet = Fleet::of(&net, 3).await;
    write_unserved(&net, &fleet, 2).await;
    read_incomplete(&fleet.peers[0]).await;
    let new_account = replaced(&fleet);
    let moved = lost_or_stolen_once_read(&fleet, 0, &[1], &new_account).await;
    assert_eq!(moved.epoch, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lost_or_stolen_runs_past_the_writes_of_every_device_it_removes() {
    let net = FakeNet::default();
    let fleet = Fleet::of(&net, 3).await;
    write_unserved(&net, &fleet, 1).await;
    write_unserved(&net, &fleet, 2).await;
    read_incomplete(&fleet.peers[0]).await;
    let new_account = replaced(&fleet);
    let moved = lost_or_stolen_once_read(&fleet, 0, &[], &new_account).await;
    assert_eq!(moved.epoch, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lost_or_stolen_waits_for_a_survivors_unfetched_write() {
    let net = FakeNet::default();
    let fleet = Fleet::of(&net, 3).await;
    write_unserved(&net, &fleet, 1).await;
    read_incomplete(&fleet.peers[0]).await;
    let new_account = replaced(&fleet);
    // Keeping the device whose write it never fetched, it waits.
    for _ in 0..3 {
        assert!(matches!(
            fleet.lost_or_stolen(0, &[1], &new_account, true).await,
            Err(RemoveDeviceError::Verb(VerbError::FleetUnread))
        ));
        tokio::time::sleep(SETTLE).await;
    }
    net.unstall_fetches_by(fleet.devices[1].author);
    let moved = lost_or_stolen_once_read(&fleet, 0, &[1], &new_account).await;
    assert_eq!(moved.epoch, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lost_or_stolen_keeps_a_survivor_the_old_identity_key_squatted_the_endpoint_of() {
    let net = FakeNet::default();
    let fleet = Fleet::of(&net, 3).await;
    let a = &fleet.peers[0];
    // Whoever has the lost device enrols a device of its own on a
    // survivor's endpoint id; the reader kept the honest one.
    let squatter = fleet.account.squatting_enrolment(&fleet.devices[1]);
    fleet.peers[2]
        .service
        .write_fleet(FleetRecord::Enrolment(squatter))
        .await
        .expect("enrolment");
    until("a to refuse the squatting enrolment", || {
        a.service.account_status().read.is_some_and(|r| {
            r.refused
                .iter()
                .any(|refusal| refusal.reason == FleetRefused::Clashing)
        })
    })
    .await;
    let read = a.service.account_status().read.expect("read");
    assert!(
        read.view
            .devices
            .iter()
            .any(|d| d.enrolment == fleet.devices[1].enrolment)
    );
    let new_account = replaced(&fleet);
    let moved = lost_or_stolen_once_read(&fleet, 0, &[1], &new_account).await;
    assert_eq!(moved.epoch, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lost_or_stolen_keeping_a_tombstoned_survivor_runs_past_a_flood() {
    let net = FakeNet::default();
    let fleet = Fleet::of(&net, 2).await;
    let (a, lost) = (&fleet.peers[0], &fleet.peers[1]);
    // A survivor that has written nothing under its own author: the lost
    // device enrolled it. Whoever has the lost device then tombstones it
    // with the old identity key, which leaves it no listing of its own, and
    // floods the listing of every other writer.
    let survivor = fleet.account.device();
    lost.service
        .write_fleet(FleetRecord::Enrolment(survivor.enrolment.clone()))
        .await
        .expect("enrolment");
    until("a to read the survivor", || {
        a.service
            .account_status()
            .read
            .is_some_and(|r| r.view.devices.len() == 3)
    })
    .await;
    lost.service
        .write_fleet(FleetRecord::Tombstone(Tombstone::sign(
            &fleet.account.keys(),
            &survivor.fleet_id(),
        )))
        .await
        .expect("tombstone");
    until("a to read the survivor removed", || {
        a.service
            .account_status()
            .read
            .is_some_and(|r| r.view.devices.len() == 2)
    })
    .await;
    net.flood(
        fleet.doc,
        keys_sync::AuthorId([9; 32]),
        MAX_FLEET_ENTRIES + 1,
    );
    until("a read past the cap", || {
        a.service
            .account_status()
            .problems
            .contains(&AccountProblem::TooManyEntries)
    })
    .await;
    let new_account = replaced(&fleet);
    let deadline = tokio::time::Instant::now() + WAIT_LIMIT;
    let moved = loop {
        let asked = a
            .service
            .lost_or_stolen(LostOrStolen {
                survivors: vec![survivor.fleet_id()],
                account: fleet.account.keys(),
                new_account: Arc::clone(&new_account),
                by: common::replaced_by(true, fleet.account.recovery_secret()),
                my_enrolment: fleet.devices[0].enrolment.clone(),
                rekeyed: Vec::new(),
            })
            .await;
        match asked {
            Err(RemoveDeviceError::Verb(VerbError::FleetUnread))
                if tokio::time::Instant::now() < deadline =>
            {
                tokio::time::sleep(SETTLE).await;
            }
            result => break result.expect("replaced"),
        }
    };
    assert_eq!(moved.epoch, 1);
}

/// Waits until `peer` has read a successor with device `removed` removed,
/// so whether it follows is decided.
async fn read_successor_removing(peer: &Peer, removed: &Device) {
    let removed = removed.fleet_id();
    until("a read naming a successor", || {
        peer.service
            .account_status()
            .read
            .is_some_and(|r| r.view.successor.is_some() && r.view.is_removed(&removed))
    })
    .await;
    tokio::time::sleep(SETTLE).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_follower_waits_for_a_removed_devices_write_under_a_plain_removal() {
    let net = FakeNet::default();
    let fleet = Fleet::of(&net, 3).await;
    let b = &fleet.peers[1];
    write_unserved(&net, &fleet, 2).await;
    read_incomplete(b).await;
    let moved = fleet.remove_once_read(0, 2).await;
    read_successor_removing(b, &fleet.devices[2]).await;
    assert!(
        waiting_move(b).is_none(),
        "b followed a read missing c's write"
    );
    net.unstall_fetches_by(fleet.devices[2].author);
    until("b to follow", || {
        waiting_move(b).is_some_and(|m| same_move(&m, &moved))
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_follower_follows_a_recovery_signed_replacement_past_a_removed_devices_write() {
    let net = FakeNet::default();
    let fleet = Fleet::of(&net, 3).await;
    let b = &fleet.peers[1];
    write_unserved(&net, &fleet, 2).await;
    read_incomplete(b).await;
    let new_account = replaced(&fleet);
    let moved = lost_or_stolen_once_read(&fleet, 0, &[1], &new_account).await;
    until("b to follow", || {
        waiting_move(b).is_some_and(|m| same_move(&m, &moved))
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_follower_is_not_taken_past_an_unfetched_replacement_by_an_old_key_successor() {
    let net = FakeNet::default();
    let fleet = Fleet::of(&net, 3).await;
    let (b, x) = (&fleet.peers[1], &fleet.peers[2]);
    // b and x read nothing while a runs Lost or Stolen with the recovery key.
    b.faults().hang_list_all.store(true, Ordering::SeqCst);
    x.faults().hang_list_all.store(true, Ordering::SeqCst);
    tokio::time::sleep(SETTLE).await;
    let new_account = replaced(&fleet);
    let honest = fleet
        .lost_or_stolen(0, &[1], &new_account, true)
        .await
        .expect("replaced");
    // a's writes are listed, but nobody serves their content.
    net.stall_fetches_by(fleet.devices[0].author);
    b.faults().hang_list_all.store(false, Ordering::SeqCst);
    x.faults().hang_list_all.store(false, Ordering::SeqCst);
    read_incomplete(b).await;
    // x, holding the old identity key, removes a, tombstoning it.
    let thief = fleet.remove_once_read(2, 0).await;
    assert!(!same_move(&thief, &honest));
    read_successor_removing(b, &fleet.devices[0]).await;
    assert!(
        waiting_move(b).is_none(),
        "b followed the old key's successor past a's unfetched replacement"
    );
    // Once a's replacement reaches b, it outranks the old key's successor.
    net.unstall_fetches_by(fleet.devices[0].author);
    until("b to follow the replacement", || {
        waiting_move(b).is_some_and(|m| same_move(&m, &honest))
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_removal_waits_for_a_remaining_devices_write_it_never_fetched() {
    let net = FakeNet::default();
    let fleet = Fleet::of(&net, 3).await;
    let (a, b) = (&fleet.peers[0], &fleet.peers[1]);
    // A device that remains writes, and its write can't be fetched.
    net.stall_fetches_by(fleet.devices[1].author);
    b.service
        .write_fleet(FleetRecord::DeviceInfo(info("linux")))
        .await
        .expect("info");
    read_incomplete(a).await;
    assert!(matches!(
        fleet.remove(0, 2).await,
        Err(RemoveDeviceError::Verb(VerbError::FleetUnread))
    ));
    // Nor does Lost or Stolen keeping that device run past it.
    assert!(matches!(
        fleet.lost_or_stolen(0, &[1], &replaced(&fleet), true).await,
        Err(RemoveDeviceError::Verb(VerbError::FleetUnread))
    ));
}

/// How this device's own store fails to give back a value it read before.
#[derive(Clone, Copy, Debug)]
enum StoreLoss {
    /// Gone, as evicted content is.
    Gone,
    /// There, but it can't be read.
    Unreadable,
    /// Read, but cut short.
    CutShort,
}

/// A read takes nothing over from the one before: a value this device read
/// once but its store can't give back now, and nobody serves, is missed,
/// never taken as no entry, so a removal still waits for it.
async fn a_value_the_store_cant_give_back_is_missed(loss: StoreLoss) {
    let net = FakeNet::default();
    let fleet = Fleet::of(&net, 3).await;
    let a = &fleet.peers[0];
    let author = fleet.devices[1].author;
    let read_before: BTreeSet<_> = net.hashes_by(fleet.doc, author).into_iter().collect();
    assert!(!read_before.is_empty());
    net.stall_fetches_by(author);
    let faults = a.faults();
    match loss {
        StoreLoss::Gone => *lock(&faults.gone_from_store) = read_before,
        StoreLoss::Unreadable => *lock(&faults.unreadable_in_store) = read_before,
        StoreLoss::CutShort => *lock(&faults.cut_short_in_store) = read_before,
    }
    // Another device's write, served as usual, makes for another read.
    fleet.peers[2]
        .service
        .write_fleet(FleetRecord::DeviceInfo(info("linux")))
        .await
        .expect("info");
    read_incomplete(a).await;
    assert!(
        matches!(
            fleet.remove(0, 2).await,
            Err(RemoveDeviceError::Verb(VerbError::FleetUnread))
        ),
        "{loss:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_value_gone_from_the_store_is_missed() {
    a_value_the_store_cant_give_back_is_missed(StoreLoss::Gone).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_value_the_store_cant_read_is_missed() {
    a_value_the_store_cant_give_back_is_missed(StoreLoss::Unreadable).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_value_the_store_gives_back_cut_short_is_missed() {
    a_value_the_store_cant_give_back_is_missed(StoreLoss::CutShort).await;
}

/// A store slow to answer leaves the read missing what it hadn't been asked
/// for by the deadline, and nothing it holds is fetched again for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_store_slow_to_answer_leaves_the_read_incomplete_and_fetches_nothing() {
    let net = FakeNet::default();
    let fleet = Fleet::of(&net, 3).await;
    let a = &fleet.peers[0];
    let held: BTreeSet<_> = fleet.devices[1..]
        .iter()
        .flat_map(|device| net.hashes_by(fleet.doc, device.author))
        .collect();
    assert!(!held.is_empty());
    let fetches = || -> usize { held.iter().map(|h| net.fetches_of(*h).len()).sum() };
    let fetched_before = fetches();
    a.faults().hang_held.store(true, Ordering::SeqCst);
    fleet.peers[2]
        .service
        .write_fleet(FleetRecord::DeviceInfo(info("linux")))
        .await
        .expect("info");
    read_incomplete(a).await;
    assert_eq!(fetches(), fetched_before);
    a.faults().hang_held.store(false, Ordering::SeqCst);
    until("the new info to be read", || {
        platform_of(&fleet, a, 2).as_deref() == Some("linux")
    })
    .await;
    assert_eq!(fetches(), fetched_before);
}

/// A value this device read once, gone from its store but served by its
/// writer, is fetched again and the read completes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_value_gone_from_the_store_is_fetched_again() {
    let net = FakeNet::default();
    let fleet = Fleet::of(&net, 3).await;
    let a = &fleet.peers[0];
    let author = fleet.devices[1].author;
    let read_before: BTreeSet<_> = net.hashes_by(fleet.doc, author).into_iter().collect();
    assert!(!read_before.is_empty());
    let fetched_before: usize = read_before.iter().map(|h| net.fetches_of(*h).len()).sum();
    *lock(&a.faults().gone_from_store) = read_before.clone();
    fleet.peers[2]
        .service
        .write_fleet(FleetRecord::DeviceInfo(info("linux")))
        .await
        .expect("info");
    until("every lost value to be fetched again", || {
        lock(&a.faults().gone_from_store).is_empty()
    })
    .await;
    let fetched: usize = read_before.iter().map(|h| net.fetches_of(*h).len()).sum();
    assert!(fetched > fetched_before);
    until("a read that missed nothing", || {
        let status = a.service.account_status();
        status.problems.is_empty() && platform_of(&fleet, a, 2).as_deref() == Some("linux")
    })
    .await;
    fleet.remove_once_read(0, 2).await;
}

/// An entry this device read and holds, listed though it has been replaced
/// since, is missed, not read as no entry.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_held_entry_replaced_since_it_was_listed_is_missed() {
    let net = FakeNet::default();
    let fleet = Fleet::of(&net, 3).await;
    let (a, b) = (&fleet.peers[0], &fleet.peers[1]);
    let author = fleet.devices[1].author;
    let before = net.written_by(fleet.doc, author);
    b.service
        .write_fleet(FleetRecord::DeviceInfo(info("linux")))
        .await
        .expect("info");
    until("the first write to be read", || {
        platform_of(&fleet, a, 1).as_deref() == Some("linux")
    })
    .await;
    let after = net.written_by(fleet.doc, author);
    let held = after.into_iter().find(|entry| !before.contains(entry));
    // Replaced, though a's reads still list it.
    *lock(&a.faults().listed_before_replaced) = vec![held.expect("written")];
    b.service
        .write_fleet(FleetRecord::DeviceInfo(info("windows")))
        .await
        .expect("info");
    read_incomplete(a).await;
    assert!(matches!(
        fleet.remove(0, 2).await,
        Err(RemoveDeviceError::Verb(VerbError::FleetUnread))
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lost_or_stolen_under_account_keys_already_replaced_is_refused() {
    let net = FakeNet::default();
    let fleet = Fleet::of(&net, 3).await;
    let b = &fleet.peers[1];
    let moved = fleet
        .lost_or_stolen(0, &[1], &replaced(&fleet), true)
        .await
        .expect("replaced");
    until("b to follow", || {
        waiting_move(b).is_some_and(|m| same_move(&m, &moved))
    })
    .await;
    b.service
        .set_account(Some(fleet.config_of(&moved)))
        .await
        .expect("named");
    let made = net.docs_made();
    // b names the new identity but still holds the old account keys and
    // the enrolment they signed.
    for with_recovery in [true, false] {
        let result = b
            .service
            .lost_or_stolen(LostOrStolen {
                survivors: vec![fleet.devices[0].fleet_id()],
                account: fleet.account.keys(),
                new_account: replaced(&fleet),
                by: common::replaced_by(with_recovery, fleet.account.recovery_secret()),
                my_enrolment: fleet.devices[1].enrolment.clone(),
                rekeyed: Vec::new(),
            })
            .await;
        assert!(matches!(
            result,
            Err(RemoveDeviceError::Refused(
                keys_account::fleet::RemovalRefused::NotTheAccount
            ))
        ));
    }
    assert_eq!(net.docs_made(), made);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cut_short_replacement_finishes_only_as_planned() {
    let net = FakeNet::default();
    let fleet = Fleet::of(&net, 3).await;
    let a = &fleet.peers[0];
    let new_account = replaced(&fleet);
    lock(&a.faults().fail_set_entry_in).insert(fleet.doc);
    assert!(matches!(
        fleet.lost_or_stolen(0, &[1, 2], &new_account, true).await,
        Err(RemoveDeviceError::Verb(VerbError::Transport(_)))
    ));
    lock(&a.faults().fail_set_entry_in).clear();
    // The same new keys keeping other devices, or under the other
    // authority, are another move.
    for (survivors, with_recovery) in [(&[][..], true), (&[1, 2][..], false)] {
        assert!(matches!(
            fleet
                .lost_or_stolen(0, survivors, &new_account, with_recovery)
                .await,
            Err(RemoveDeviceError::Verb(VerbError::MoveInFlight))
        ));
    }
    let deadline = tokio::time::Instant::now() + WAIT_LIMIT;
    let moved = loop {
        match fleet.lost_or_stolen(0, &[1, 2], &new_account, true).await {
            Err(RemoveDeviceError::Verb(VerbError::FleetUnread))
                if tokio::time::Instant::now() < deadline =>
            {
                tokio::time::sleep(SETTLE).await;
            }
            result => break result.expect("replaced"),
        }
    };
    a.service
        .set_account(Some(fleet.config_of(&moved)))
        .await
        .expect("named");
    until("the new document to keep both devices asked for", || {
        a.service.account_status().read.is_some_and(|r| {
            r.view.doc_id == moved.doc.0 && r.view.epoch == Some(1) && r.view.devices.len() == 3
        })
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cut_short_removal_writing_off_other_vaults_is_another_move() {
    let net = FakeNet::default();
    let fleet = Fleet::of(&net, 3).await;
    let a = &fleet.peers[0];
    lock(&a.faults().fail_set_entry_in).insert(fleet.doc);
    assert!(matches!(
        fleet.remove(0, 2).await,
        Err(RemoveDeviceError::Verb(VerbError::Transport(_)))
    ));
    lock(&a.faults().fail_set_entry_in).clear();
    let written_off: keys_account::fleet::VaultId = std::array::from_fn(|_| 7);
    let result = a
        .service
        .remove_device(RemoveDevice {
            removed: fleet.devices[2].fleet_id(),
            account: fleet.account.keys(),
            rekeyed: Vec::new(),
            written_off: vec![written_off],
        })
        .await;
    assert!(matches!(
        result,
        Err(RemoveDeviceError::Verb(VerbError::MoveInFlight))
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cut_short_removal_finishes_past_the_removed_devices_unfetched_write() {
    let net = FakeNet::default();
    let fleet = Fleet::of(&net, 3).await;
    let (a, c) = (&fleet.peers[0], &fleet.peers[2]);
    let made = net.docs_made();
    lock(&a.faults().fail_set_entry_in).insert(fleet.doc);
    assert!(matches!(
        fleet.remove(0, 2).await,
        Err(RemoveDeviceError::Verb(VerbError::Transport(_)))
    ));
    lock(&a.faults().fail_set_entry_in).clear();
    // The device being removed writes once more, and nobody but it serves
    // what it wrote.
    net.stall_fetches_by(fleet.devices[2].author);
    c.service
        .write_fleet(FleetRecord::DeviceInfo(info("linux")))
        .await
        .expect("info");
    read_incomplete(a).await;
    let moved = fleet.remove_once_read(0, 2).await;
    assert_eq!(moved.epoch, 1);
    assert_eq!(net.docs_made(), made + 1);
}

/// A writer no enrolment names, whose content nobody serves.
fn unbound_writer(net: &FakeNet, fleet: &Fleet) -> keys_sync::AuthorId {
    let unbound = keys_sync::AuthorId([9; 32]);
    net.stall_fetches_by(unbound);
    net.write(fleet.doc, unbound, &[7; 32], vec![1, 2, 3]);
    unbound
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unserved_entry_under_an_unbound_writer_holds_no_move_off() {
    let net = FakeNet::default();
    let fleet = Fleet::of(&net, 2).await;
    // A write-ticket holder (whoever has the device to remove among them)
    // writes under an author no enrolment names, and never serves it.
    unbound_writer(&net, &fleet);
    read_incomplete(&fleet.peers[0]).await;
    let new_account = replaced(&fleet);
    let moved = lost_or_stolen_once_read(&fleet, 0, &[], &new_account).await;
    assert_eq!(moved.epoch, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lost_or_stolen_runs_past_an_unbound_writers_flood_and_a_removal_waits() {
    let net = FakeNet::default();
    let fleet = Fleet::of(&net, 2).await;
    let a = &fleet.peers[0];
    net.flood(
        fleet.doc,
        keys_sync::AuthorId([9; 32]),
        MAX_FLEET_ENTRIES + 1,
    );
    until("a read past the cap", || {
        a.service
            .account_status()
            .problems
            .contains(&AccountProblem::TooManyEntries)
    })
    .await;
    // A removal doesn't stand against whoever can write: it waits, and
    // says why, pointing to Lost or Stolen.
    for _ in 0..3 {
        assert!(matches!(
            fleet.remove(0, 1).await,
            Err(RemoveDeviceError::Refused(
                RemovalRefused::UnknownWritersUnread
            ))
        ));
        tokio::time::sleep(SETTLE).await;
    }
    let new_account = replaced(&fleet);
    let moved = lost_or_stolen_once_read(&fleet, 0, &[], &new_account).await;
    assert_eq!(moved.epoch, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_removal_runs_past_the_removed_devices_flood_of_its_own() {
    let net = FakeNet::default();
    let fleet = Fleet::of(&net, 2).await;
    let a = &fleet.peers[0];
    net.flood(
        fleet.doc,
        fleet.devices[1].author,
        MAX_ENTRIES_PER_KNOWN_WRITER + 1,
    );
    until("a read past the cap", || {
        a.service
            .account_status()
            .problems
            .contains(&AccountProblem::TooManyEntries)
    })
    .await;
    let moved = fleet.remove_once_read(0, 1).await;
    assert_eq!(moved.epoch, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_remaining_devices_flood_of_its_own_holds_a_removal_off() {
    let net = FakeNet::default();
    let fleet = Fleet::of(&net, 3).await;
    let a = &fleet.peers[0];
    net.flood(
        fleet.doc,
        fleet.devices[1].author,
        MAX_ENTRIES_PER_KNOWN_WRITER + 1,
    );
    until("a read past the cap", || {
        a.service
            .account_status()
            .problems
            .contains(&AccountProblem::TooManyEntries)
    })
    .await;
    let made = net.docs_made();
    for _ in 0..3 {
        assert!(matches!(
            fleet.remove(0, 2).await,
            Err(RemoveDeviceError::Verb(VerbError::FleetUnread))
        ));
        tokio::time::sleep(SETTLE).await;
    }
    assert_eq!(net.docs_made(), made);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unserved_entry_under_an_unbound_writer_holds_a_removal_off() {
    let net = FakeNet::default();
    let fleet = Fleet::of(&net, 2).await;
    unbound_writer(&net, &fleet);
    read_incomplete(&fleet.peers[0]).await;
    let made = net.docs_made();
    // One entry is no flood: it may be a device joining.
    for _ in 0..3 {
        assert!(matches!(
            fleet.remove(0, 1).await,
            Err(RemoveDeviceError::Verb(VerbError::FleetUnread))
        ));
        tokio::time::sleep(SETTLE).await;
    }
    assert_eq!(net.docs_made(), made);
}

/// A device that joins the account's fleet document and writes its own
/// enrolment, which nobody but it serves: the others never read it.
async fn join_unread(net: &FakeNet, fleet: &Fleet) -> Arc<Device> {
    let device = fleet.account.device();
    let peer = Peer::start(net, &device);
    peer.service.set_desired(Vec::new()).await.expect("desired");
    let ticket = fleet.peers[0].service.share_fleet().await.expect("ticket");
    assert_eq!(peer.service.join_fleet(ticket).await, Ok(fleet.doc));
    peer.service
        .set_account(Some(config(&fleet.account, &fleet.key, fleet.doc)))
        .await
        .expect("account");
    net.stall_fetches_by(device.author);
    peer.service
        .write_fleet(FleetRecord::Enrolment(device.enrolment.clone()))
        .await
        .expect("enrolment");
    device
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_removal_waits_for_a_device_whose_enrolment_it_never_read() {
    let net = FakeNet::default();
    let fleet = Fleet::of(&net, 3).await;
    join_unread(&net, &fleet).await;
    read_incomplete(&fleet.peers[0]).await;
    let made = net.docs_made();
    for _ in 0..3 {
        assert!(matches!(
            fleet.remove(0, 2).await,
            Err(RemoveDeviceError::Verb(VerbError::FleetUnread))
        ));
        tokio::time::sleep(SETTLE).await;
    }
    assert_eq!(net.docs_made(), made);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lost_or_stolen_keeping_a_device_whose_enrolment_it_never_read_is_refused() {
    let net = FakeNet::default();
    let fleet = Fleet::of(&net, 2).await;
    let unread = join_unread(&net, &fleet).await;
    read_incomplete(&fleet.peers[0]).await;
    let new_account = replaced(&fleet);
    let result = fleet.peers[0]
        .service
        .lost_or_stolen(LostOrStolen {
            survivors: vec![unread.fleet_id()],
            account: fleet.account.keys(),
            new_account,
            by: common::replaced_by(true, fleet.account.recovery_secret()),
            my_enrolment: fleet.devices[0].enrolment.clone(),
            rekeyed: Vec::new(),
        })
        .await;
    assert!(
        matches!(
            result,
            Err(RemoveDeviceError::Refused(
                RemovalRefused::SurvivorNotEnrolled(_)
            ))
        ),
        "{result:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lost_or_stolen_runs_past_a_device_the_old_identity_key_enrolled() {
    let net = FakeNet::default();
    let fleet = Fleet::of(&net, 2).await;
    // Whoever has the lost device enrols one of its own with the account
    // key it holds, and never serves what it writes.
    let extra = fleet.account.device();
    fleet.peers[1]
        .service
        .write_fleet(FleetRecord::Enrolment(extra.enrolment.clone()))
        .await
        .expect("enrolment");
    until("a to read the extra device", || {
        fleet.peers[0]
            .service
            .account_status()
            .read
            .is_some_and(|r| r.view.devices.len() == 3)
    })
    .await;
    net.stall_fetches_by(extra.author);
    net.write(fleet.doc, extra.author, &[7; 32], vec![1, 2, 3]);
    read_incomplete(&fleet.peers[0]).await;
    // A removal of the lost device waits for the extra one, which it
    // leaves in place; Lost or Stolen keeping nobody doesn't.
    assert!(matches!(
        fleet.remove(0, 1).await,
        Err(RemoveDeviceError::Verb(VerbError::FleetUnread))
    ));
    let new_account = replaced(&fleet);
    let moved = lost_or_stolen_once_read(&fleet, 0, &[], &new_account).await;
    assert_eq!(moved.epoch, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_follower_of_a_recovery_signed_replacement_isnt_held_by_a_device_enrolled_after_it() {
    let net = FakeNet::default();
    let fleet = Fleet::of(&net, 3).await;
    let (b, c) = (&fleet.peers[1], &fleet.peers[2]);
    // c, the lost device, reads nothing of the move until it has written,
    // and b reads nothing until then either.
    c.faults().hang_list_all.store(true, Ordering::SeqCst);
    b.faults().hang_list_all.store(true, Ordering::SeqCst);
    let new_account = replaced(&fleet);
    let moved = lost_or_stolen_once_read(&fleet, 0, &[1], &new_account).await;
    // With the old identity key it enrols another device in the old
    // document, which the replacement doesn't name, and writes under that
    // device's author what nobody serves.
    let extra = fleet.account.device();
    c.service
        .write_fleet(FleetRecord::Enrolment(extra.enrolment.clone()))
        .await
        .expect("enrolment");
    net.stall_fetches_by(extra.author);
    net.write(fleet.doc, extra.author, &[7; 32], vec![1, 2, 3]);
    b.faults().hang_list_all.store(false, Ordering::SeqCst);
    until(
        "b to read the replacement with the extra device removed",
        || {
            b.service
                .account_status()
                .read
                .is_some_and(|r| r.view.replacing.is_some() && r.view.is_removed(&extra.fleet_id()))
        },
    )
    .await;
    until("b to follow the replacement", || {
        waiting_move(b).is_some_and(|m| same_move(&m, &moved))
    })
    .await;
}

/// More than all the slots a read fetches in, twice over.
const MANY_UNSERVED: usize = 17;

/// Three devices, 0 the user's, 1 kept, 2 lost, whose author sorts before
/// both others', so its entries are listed first.
async fn lost_sorts_first(net: &FakeNet) -> Fleet {
    loop {
        let fleet = Fleet::of(net, 3).await;
        let [me, kept, lost] = [0, 1, 2].map(|i| fleet.devices[i].author);
        if lost < me && lost < kept {
            return fleet;
        }
        for peer in &fleet.peers {
            peer.service.shutdown().await;
        }
    }
}

/// Writes `count` entries by `author` that nobody serves.
fn write_many_unserved(net: &FakeNet, fleet: &Fleet, author: keys_sync::AuthorId, count: usize) {
    net.stall_fetches_by(author);
    for i in 0..count {
        let (key, value) = (format!("key {i}"), format!("{author:?} {i}"));
        net.write(fleet.doc, author, key.as_bytes(), value.into_bytes());
    }
}

/// Stops device `index` and starts it again on what it stored.
async fn relaunch(fleet: &mut Fleet, index: usize) {
    fleet.peers[index].service.shutdown().await;
    let again = fleet.peers[index].relaunch();
    again
        .service
        .set_desired(Vec::new())
        .await
        .expect("desired");
    again
        .service
        .set_account(Some(config(&fleet.account, &fleet.key, fleet.doc)))
        .await
        .expect("account");
    fleet.peers[index] = again;
}

async fn follows(peer: &Peer, moved: &FleetMove) {
    until("the kept device to follow", || {
        waiting_move(peer).is_some_and(|m| same_move(&m, moved))
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_replacement_runs_and_is_followed_past_many_unserved_entries() {
    for relaunched in [false, true] {
        let net = FakeNet::default();
        let mut fleet = lost_sorts_first(&net).await;
        write_many_unserved(&net, &fleet, fleet.devices[2].author, MANY_UNSERVED);
        read_incomplete(&fleet.peers[0]).await;
        read_incomplete(&fleet.peers[1]).await;
        if relaunched {
            relaunch(&mut fleet, 0).await;
            relaunch(&mut fleet, 1).await;
        }
        let new_account = replaced(&fleet);
        let moved = lost_or_stolen_once_read(&fleet, 0, &[1], &new_account).await;
        follows(&fleet.peers[1], &moved).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_replacement_runs_and_is_followed_past_many_writers_unserved_entries() {
    const EXTRA_DEVICES: usize = 12;
    const EACH: usize = 3;
    let net = FakeNet::default();
    let mut fleet = lost_sorts_first(&net).await;
    let first_kept = fleet.devices[0].author.min(fleet.devices[1].author);
    let mut extras = Vec::new();
    while extras.len() < EXTRA_DEVICES {
        let extra = fleet.account.device();
        if extra.author < first_kept {
            extras.push(extra);
        }
    }
    // Each enrolled with the account's old keys, so each is a known writer.
    for extra in &extras {
        fleet.peers[2]
            .service
            .write_fleet(FleetRecord::Enrolment(extra.enrolment.clone()))
            .await
            .expect("enrolment");
    }
    for index in [0, 1] {
        until("the extra devices to be read", || {
            let read = fleet.peers[index].service.account_status().read;
            read.is_some_and(|r| r.view.devices.len() == fleet.devices.len() + EXTRA_DEVICES)
        })
        .await;
    }
    for extra in &extras {
        write_many_unserved(&net, &fleet, extra.author, EACH);
    }
    write_many_unserved(&net, &fleet, fleet.devices[2].author, MANY_UNSERVED);
    relaunch(&mut fleet, 0).await;
    relaunch(&mut fleet, 1).await;
    // The kept device has something new to say, which this one has yet to
    // fetch.
    fleet.peers[1]
        .service
        .write_fleet(FleetRecord::DeviceInfo(info("linux")))
        .await
        .expect("info");
    let new_account = replaced(&fleet);
    let moved = lost_or_stolen_once_read(&fleet, 0, &[1], &new_account).await;
    follows(&fleet.peers[1], &moved).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_slow_kept_device_is_waited_for_and_gets_through() {
    const ENTRIES: usize = 6;
    let net = FakeNet::default();
    let fleet = lost_sorts_first(&net).await;
    let kept = fleet.devices[1].author;
    // Each entry takes longer than a read goes on with nothing arriving,
    // and than a first try at one runs.
    net.slow_fetches_by(kept, tunables().fleet_fetch_patience * 3);
    for i in 0..ENTRIES {
        let key = format!("key {i}");
        net.write(fleet.doc, kept, key.as_bytes(), key.clone().into_bytes());
    }
    write_many_unserved(&net, &fleet, fleet.devices[2].author, MANY_UNSERVED);
    read_incomplete(&fleet.peers[0]).await;
    // Meanwhile nothing is made of what is missing.
    let made = net.docs_made();
    let new_account = replaced(&fleet);
    assert!(matches!(
        fleet.lost_or_stolen(0, &[1], &new_account, true).await,
        Err(RemoveDeviceError::Verb(VerbError::FleetUnread))
    ));
    assert_eq!(net.docs_made(), made);
    let read = fleet.peers[0].service.account_status().read.expect("read");
    assert_eq!(read.view.devices.len(), fleet.devices.len());
    let moved = lost_or_stolen_once_read(&fleet, 0, &[1], &new_account).await;
    follows(&fleet.peers[1], &moved).await;
}

/// A record replaced while it was being fetched isn't read, whether it
/// arrives within the read that began the fetch or in a later one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_record_replaced_while_it_is_fetched_counts_as_missed() {
    // Long enough that the record is replaced well within the shorter
    // fetch: one that arrives first is read, and rightly so.
    let patience = Duration::from_secs(1);
    let mut tuned = tunables();
    tuned.fleet_fetch_patience = patience;
    tuned.fleet_read_deadline = patience * 4;
    for each in [patience / 2, patience * 2] {
        let net = FakeNet::default();
        let fleet = Fleet::of_tuned(&net, 2, &tuned).await;
        let (reader, writer) = (&fleet.peers[0], &fleet.peers[1]);
        until("the reader to have read everything", || {
            let status = reader.service.account_status();
            status.last_read_ms.is_some() && status.problems.is_empty()
        })
        .await;
        let author = fleet.devices[1].author;
        net.slow_fetches_by(author, each);
        let before = net.written_by(fleet.doc, author);
        let write = async |platform| {
            let record = FleetRecord::DeviceInfo(info(platform));
            writer.service.write_fleet(record).await.expect("info");
        };
        write("linux").await;
        let after = net.written_by(fleet.doc, author);
        let older = after.into_iter().find(|entry| !before.contains(entry));
        let older = older.expect("written");
        until("its fetch to begin", || {
            !net.fetches_of(older.hash).is_empty()
        })
        .await;
        // Replaced, though the reads to come still list it.
        *lock(&reader.faults().listed_before_replaced) = vec![older];
        write("windows").await;
        read_incomplete(reader).await;
        let arrived = tokio::time::Instant::now() + each + SETTLE;
        while tokio::time::Instant::now() < arrived {
            assert_ne!(
                platform_of(&fleet, reader, 1).as_deref(),
                Some("linux"),
                "each {each:?}"
            );
            tokio::time::sleep(patience / 20).await;
        }
        lock(&reader.faults().listed_before_replaced).clear();
        until("the newer record to be read", || {
            platform_of(&fleet, reader, 1).as_deref() == Some("windows")
        })
        .await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_relaunched_device_reads_what_it_holds_with_nobody_to_serve_it() {
    let net = FakeNet::default();
    let mut fleet = Fleet::of(&net, 3).await;
    for device in &fleet.devices[1..] {
        net.stall_fetches_by(device.author);
    }
    relaunch(&mut fleet, 0).await;
    until("a read that missed nothing", || {
        let status = fleet.peers[0].service.account_status();
        status.last_read_ms.is_some() && status.problems.is_empty()
    })
    .await;
    let moved = fleet.remove_once_read(0, 2).await;
    assert_eq!(moved.epoch, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_new_device_is_read_past_failing_and_unknown_writers() {
    const UNKNOWN_WRITERS: u8 = 6;
    let net = FakeNet::default();
    let fleet = Fleet::of(&net, 3).await;
    for index in [1, 2] {
        write_many_unserved(&net, &fleet, fleet.devices[index].author, MANY_UNSERVED);
    }
    for i in 0..UNKNOWN_WRITERS {
        write_many_unserved(&net, &fleet, keys_sync::AuthorId([i; 32]), MANY_UNSERVED);
    }
    read_incomplete(&fleet.peers[0]).await;
    let new = join_unread(&net, &fleet).await;
    net.unstall_fetches_by(new.author);
    until("the new device to be read", || {
        let read = fleet.peers[0].service.account_status().read;
        read.is_some_and(|r| {
            let mut devices = r.view.devices.iter();
            devices.any(|d| d.enrolment.device_id() == new.fleet_id())
        })
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_read_ends_once_nothing_arrives_and_says_what_it_missed() {
    // Trying them all takes far longer than the wait below allows.
    const UNSERVED: usize = 1600;
    let net = FakeNet::default();
    let patient = Tunables {
        fleet_read_deadline: Duration::from_secs(600),
        ..tunables()
    };
    let fleet = Fleet::of_tuned(&net, 2, &patient).await;
    write_many_unserved(&net, &fleet, fleet.devices[1].author, UNSERVED);
    read_incomplete(&fleet.peers[0]).await;
    let read = fleet.peers[0].service.account_status().read.expect("read");
    assert_eq!(read.view.devices.len(), fleet.devices.len());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_slow_remover_is_followed() {
    let net = FakeNet::default();
    let fleet = Fleet::of(&net, 3).await;
    // Everything the new document holds is by the device that ran the
    // move, each entry slower than a read goes on with nothing arriving.
    net.slow_fetches_by(fleet.devices[0].author, tunables().fleet_fetch_patience * 2);
    let moved = fleet.remove_once_read(0, 2).await;
    follows(&fleet.peers[1], &moved).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn writers_that_keep_coming_dont_keep_out_a_kept_device() {
    let net = FakeNet::default();
    let fleet = lost_sorts_first(&net).await;
    let first_kept = fleet.devices[0].author.min(fleet.devices[1].author);
    let kept = fleet.devices[1].author;
    let coming = async {
        // More, in the time a fetch takes to be late, than are tried at once.
        let mut ticks = tokio::time::interval(tunables().fleet_fetch_patience / 10);
        loop {
            ticks.tick().await;
            let extra = fleet.account.device();
            if extra.author < first_kept {
                let enrolment = FleetRecord::Enrolment(extra.enrolment.clone());
                let written = fleet.peers[2].service.write_fleet(enrolment).await;
                written.expect("enrolment");
                write_many_unserved(&net, &fleet, extra.author, 2);
            }
        }
    };
    let shut_out = async {
        read_incomplete(&fleet.peers[0]).await;
        // Late by many times over, but within a fetch's time.
        net.slow_fetches_by(kept, tunables().fleet_fetch_patience * 10);
        fleet.peers[1]
            .service
            .write_fleet(FleetRecord::DeviceInfo(info("linux")))
            .await
            .expect("info");
        until("the kept device's word to be read", || {
            let read = fleet.peers[0].service.account_status().read;
            read.is_some_and(|r| {
                let mut devices = r.view.devices.iter();
                devices.any(|d| {
                    d.enrolment.device_id() == fleet.devices[1].fleet_id()
                        && d.info.as_ref().is_some_and(|i| i.platform == "linux")
                })
            })
        })
        .await;
        let new_account = replaced(&fleet);
        lost_or_stolen_once_read(&fleet, 0, &[1], &new_account).await
    };
    let moved = tokio::select! {
        moved = shut_out => moved,
        () = coming => unreachable!("it never ends"),
    };
    assert_eq!(moved.epoch, 1);
}

/// The lost device enrols as many more as there are places to fetch in, and
/// each keeps adding entries, all of them served, none of them late.
/// A freshly launched device still reads a kept one's word, and Lost or
/// Stolen runs.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn writers_whose_entries_keep_arriving_dont_keep_out_a_kept_device() {
    const BUSY: usize = 8;
    // More than are fetched before a read's deadline.
    const EACH: usize = 40;
    let net = FakeNet::default();
    // So that no fetch is late but one that should be.
    let patient = Tunables {
        fleet_fetch_patience: Duration::from_millis(500),
        ..tunables()
    };
    let mut fleet = Fleet::of_tuned(&net, 3, &patient).await;
    let mut busy = Vec::new();
    for _ in 0..BUSY {
        let extra = fleet.account.device();
        let enrolment = FleetRecord::Enrolment(extra.enrolment.clone());
        let written = fleet.peers[2].service.write_fleet(enrolment).await;
        written.expect("enrolment");
        busy.push(extra.author);
    }
    until("the busy writers to be read", || {
        let read = fleet.peers[0].service.account_status().read;
        read.is_some_and(|r| r.view.devices.len() == fleet.devices.len() + BUSY)
    })
    .await;
    let doc = fleet.doc;
    let add = |round: usize| {
        for &author in &busy {
            for i in 0..EACH {
                let (key, value) = (
                    format!("busy {round} {i}"),
                    format!("{author:?} {i} {round}"),
                );
                net.write(doc, author, key.as_bytes(), value.into_bytes());
            }
        }
    };
    for &author in &busy {
        net.slow_fetches_by(author, patient.fleet_fetch_patience / 5);
    }
    add(0);
    relaunch(&mut fleet, 0).await;
    let adding = async {
        let mut ticks = tokio::time::interval(tunables().fleet_read_deadline);
        let mut round = 0;
        loop {
            ticks.tick().await;
            round += 1;
            add(round);
        }
    };
    let shut_out = async {
        // The busy writers have their places before the kept device's word.
        tokio::time::sleep(patient.fleet_fetch_patience * 2).await;
        fleet.peers[1]
            .service
            .write_fleet(FleetRecord::DeviceInfo(info("linux")))
            .await
            .expect("info");
        until("the kept device's word to be read", || {
            platform_of(&fleet, &fleet.peers[0], 1).as_deref() == Some("linux")
        })
        .await;
        lost_or_stolen_once_read(&fleet, 0, &[1], &replaced(&fleet)).await
    };
    let moved = tokio::select! {
        moved = shut_out => moved,
        () = adding => unreachable!("it never ends"),
    };
    assert_eq!(moved.epoch, 1);
}

/// The lost device, 2, keeps replacing entries faster than either other
/// device, freshly launched, reads them: whatever they list of its has been
/// replaced by the time they ask for it. It also goes on writing, waking
/// them, while `work` runs.
async fn while_replacing<T>(
    net: &FakeNet,
    fleet: &mut Fleet,
    work: impl AsyncFnOnce(&Fleet) -> T,
) -> T {
    let (doc, lost) = (fleet.doc, fleet.devices[2].author);
    let replace_all = |round: u64| {
        for i in 0..MANY_UNSERVED {
            let (key, value) = (format!("replaced {i}"), format!("{i} {round}"));
            net.write(doc, lost, key.as_bytes(), value.into_bytes());
        }
    };
    replace_all(0);
    for index in [0, 1] {
        *lock(&fleet.peers[index].faults().listed_before_replaced) = net.written_by(doc, lost);
        relaunch(fleet, index).await;
    }
    replace_all(1);
    let replacing = async {
        let mut ticks = tokio::time::interval(tunables().fleet_read_interval);
        let mut round = 1;
        loop {
            ticks.tick().await;
            round += 1;
            replace_all(round);
        }
    };
    tokio::select! {
        done = work(fleet) => done,
        () = replacing => unreachable!("it never ends"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_replacement_runs_and_is_followed_past_entries_that_keep_being_replaced() {
    for unserved_too in [false, true] {
        let net = FakeNet::default();
        let mut fleet = lost_sorts_first(&net).await;
        if unserved_too {
            write_many_unserved(&net, &fleet, fleet.devices[2].author, MANY_UNSERVED);
        }
        let new_account = replaced(&fleet);
        while_replacing(&net, &mut fleet, async |fleet| {
            let moved = lost_or_stolen_once_read(fleet, 0, &[1], &new_account).await;
            follows(&fleet.peers[1], &moved).await;
        })
        .await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_removal_runs_past_the_removed_devices_entries_that_keep_being_replaced() {
    let net = FakeNet::default();
    let mut fleet = lost_sorts_first(&net).await;
    let remove = async |fleet: &Fleet| fleet.remove_once_read(0, 2).await;
    let moved = while_replacing(&net, &mut fleet, remove).await;
    assert_eq!(moved.epoch, 1);
}

/// Lost or Stolen doesn't list again to see whether its read has been
/// overtaken, as a removal does: from a read that missed nothing of the
/// devices it keeps, asked the once, it runs. (A read under way as a kept
/// device's entry is replaced can miss that entry, and Lost or Stolen then
/// answers `FleetUnread` until the next read: so the fault stands until it
/// has run.)
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_replacement_runs_from_a_read_that_newer_records_have_overtaken() {
    let net = FakeNet::default();
    let fleet = Fleet::of(&net, 3).await;
    let (a, kept) = (&fleet.peers[0], fleet.devices[1].author);
    *lock(&a.faults().read_before_replaced) = net.written_by(fleet.doc, kept);
    fleet.peers[1]
        .service
        .write_fleet(FleetRecord::DeviceInfo(info("linux")))
        .await
        .expect("info");
    tokio::time::sleep(SETTLE).await;
    let moved = fleet
        .lost_or_stolen(0, &[1], &replaced(&fleet), true)
        .await
        .expect("replaced at the first asking");
    lock(&a.faults().read_before_replaced).clear();
    follows(&fleet.peers[1], &moved).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_kept_devices_word_is_read_past_entries_that_keep_being_replaced() {
    let net = FakeNet::default();
    let mut fleet = lost_sorts_first(&net).await;
    while_replacing(&net, &mut fleet, async |fleet| {
        fleet.peers[1]
            .service
            .write_fleet(FleetRecord::DeviceInfo(info("linux")))
            .await
            .expect("info");
        until("the kept device's word to be read", || {
            platform_of(fleet, &fleet.peers[0], 1).as_deref() == Some("linux")
        })
        .await;
    })
    .await;
}

/// `count` entries of the longest a record can be, under `author`: junk
/// that costs a reader its whole size to fetch, and opens as nothing.
fn write_full_records(
    net: &FakeNet,
    doc: DocId,
    author: keys_sync::AuthorId,
    tag: u8,
    count: usize,
) {
    for index in 0..count {
        let key = format!("bulk-{tag}-{index}");
        let mut value = vec![tag; keys_account::fleet::MAX_SEALED_BYTES];
        value[..8].copy_from_slice(&index.to_le_bytes());
        net.write(doc, author, key.as_bytes(), value);
    }
}

/// Has the third device enrol, with the account key, enough devices each
/// writing a little less than the second to fill a read, so that smallest
/// first they would come before it every time; waits for the first device to
/// read past the bytes a read takes; `more` adds that many to the crowd.
/// Gives the crowd.
async fn crowd_out_survivor(net: &FakeNet, fleet: &Fleet, more: usize) -> Vec<Arc<Device>> {
    let (a, stolen) = (&fleet.peers[0], &fleet.peers[2]);
    let record = keys_account::fleet::MAX_SEALED_BYTES as u64;
    // The survivor has written a fair amount, as a device holding many
    // vaults would.
    let survivor_records = usize::try_from(MAX_BYTES_PER_KNOWN_WRITER / record / 8).expect("fits");
    write_full_records(net, fleet.doc, fleet.devices[1].author, 1, survivor_records);
    // Whoever has the stolen device enrols devices of its own with the
    // account key, each writing a little less than the survivor, and
    // enough of them to fill a read: smallest first, they would come
    // before it every time.
    let each = survivor_records - 1;
    let crowd =
        usize::try_from(MAX_BYTES_PER_READ / (each as u64 * record)).expect("fits") + 2 + more;
    let mut fakes = Vec::new();
    for _ in 0..crowd {
        let fake = fleet.account.device();
        stolen
            .service
            .write_fleet(FleetRecord::Enrolment(fake.enrolment.clone()))
            .await
            .expect("enrolment");
        fakes.push(fake);
    }
    until("a to read the crowd enrolled", || {
        a.service
            .account_status()
            .read
            .is_some_and(|r| r.view.devices.len() == 3 + crowd)
    })
    .await;
    for (index, fake) in fakes.iter().enumerate() {
        let tag = 2 + u8::try_from(index).expect("few");
        write_full_records(net, fleet.doc, fake.author, tag, each);
    }
    until("a read past the bytes a read takes", || {
        a.service
            .account_status()
            .problems
            .contains(&AccountProblem::TooManyEntries)
    })
    .await;
    fakes
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lost_or_stolen_finishes_while_a_stolen_device_crowds_out_a_survivor() {
    let net = FakeNet::default();
    let fleet = Fleet::of(&net, 3).await;
    let fakes = crowd_out_survivor(&net, &fleet, 0).await;
    // The flood goes on: the crowd keeps rewriting what it wrote.
    let flooding = {
        let (net, doc) = (net.clone(), fleet.doc);
        let authors: Vec<_> = fakes.iter().map(|fake| fake.author).collect();
        tokio::spawn(async move {
            let mut round = 0u8;
            loop {
                for author in &authors {
                    net.write(doc, *author, b"bulk-again", vec![round; 64]);
                }
                round = round.wrapping_add(1);
                tokio::time::sleep(SETTLE).await;
            }
        })
    };
    let new_account = replaced(&fleet);
    let deadline = tokio::time::Instant::now() + WAIT_LIMIT;
    let mut refused = 0;
    let moved = loop {
        match fleet.lost_or_stolen(0, &[1], &new_account, true).await {
            Err(RemoveDeviceError::Verb(VerbError::FleetUnread))
                if tokio::time::Instant::now() < deadline =>
            {
                refused += 1;
                tokio::time::sleep(SETTLE).await;
            }
            result => break result.expect("replaced"),
        }
    };
    flooding.abort();
    assert!(
        refused > 0,
        "the survivor was crowded out of the first read"
    );
    assert_eq!(moved.epoch, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_verb_that_may_miss_nothing_reads_a_device_crowded_out() {
    let net = FakeNet::default();
    let fleet = Fleet::of(&net, 3).await;
    crowd_out_survivor(&net, &fleet, 0).await;
    let a = &fleet.peers[0];
    let deadline = tokio::time::Instant::now() + WAIT_LIMIT;
    let mut refused = 0;
    loop {
        let request = TakePart {
            vault_key: fleet.devices[0].vault_key(),
        };
        match a.service.take_part(request).await {
            Err(VerbError::FleetUnread) if tokio::time::Instant::now() < deadline => {
                refused += 1;
                tokio::time::sleep(SETTLE).await;
            }
            result => {
                result.expect("taken part");
                break;
            }
        }
    }
    assert!(
        refused > 0,
        "the survivor was crowded out of the first read"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lost_or_stolen_keeps_its_devices_first_while_a_verb_waits_for_every_device() {
    let net = FakeNet::default();
    let fleet = Fleet::of(&net, 3).await;
    // More enrolled than a read takes first, as well as enough to fill
    // the read's own bytes.
    crowd_out_survivor(&net, &fleet, MAX_WRITERS_TAKEN_FIRST).await;
    let a = &fleet.peers[0];
    let new_account = replaced(&fleet);
    let deadline = tokio::time::Instant::now() + WAIT_LIMIT;
    let mut refused = 0;
    let moved = loop {
        match fleet.lost_or_stolen(0, &[1], &new_account, true).await {
            Err(RemoveDeviceError::Verb(VerbError::FleetUnread))
                if tokio::time::Instant::now() < deadline =>
            {
                refused += 1;
                // A verb that waits for every device, refused too, between
                // each ask and the read after it.
                let request = TakePart {
                    vault_key: fleet.devices[0].vault_key(),
                };
                assert!(matches!(
                    a.service.take_part(request).await,
                    Err(VerbError::FleetUnread)
                ));
                tokio::time::sleep(SETTLE).await;
            }
            result => break result.expect("replaced"),
        }
    };
    assert!(
        refused > 0,
        "the survivor was crowded out of the first read"
    );
    assert_eq!(moved.epoch, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_device_whose_first_read_found_nobody_still_reads_a_large_account() {
    let net = FakeNet::default();
    let account = Account::new();
    let (first, joiner) = (account.device(), account.device());
    let (a, j) = (Peer::start(&net, &first), Peer::start(&net, &joiner));
    for peer in [&a, &j] {
        peer.service.set_desired(Vec::new()).await.expect("desired");
    }
    let key = fleet_key();
    let doc = a.service.create_fleet().await.expect("fleet");
    a.service
        .set_account(Some(config(&account, &key, doc)))
        .await
        .expect("account");
    let deadline = tokio::time::Instant::now() + WAIT_LIMIT;
    let ticket = loop {
        match a.service.share_fleet().await {
            Err(VerbError::FleetUnread) if tokio::time::Instant::now() < deadline => {
                tokio::time::sleep(SETTLE / 10).await;
            }
            result => break result.expect("ticket"),
        }
    };
    assert_eq!(j.service.join_fleet(ticket).await, Ok(doc));
    j.service
        .set_account(Some(config(&account, &key, doc)))
        .await
        .expect("account");
    // Its first read finds the document empty.
    until("the joiner's first read", || {
        j.service.account_status().read.is_some()
    })
    .await;
    // Then the first device writes more than the writers a device doesn't
    // know may write together, and enrols.
    let record = keys_account::fleet::MAX_SEALED_BYTES as u64;
    let records = usize::try_from(MAX_BYTES_BY_OTHERS / record).expect("fits") + 8;
    write_full_records(&net, doc, first.author, 1, records);
    a.service
        .write_fleet(FleetRecord::Enrolment(first.enrolment.clone()))
        .await
        .expect("enrolment");
    until("the joiner to read the first device", || {
        j.service
            .account_status()
            .read
            .is_some_and(|r| r.view.devices.len() == 1)
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_removal_held_by_a_device_s_own_unread_write_is_not_put_down_to_a_flood() {
    let net = FakeNet::default();
    let fleet = Fleet::of(&net, 3).await;
    let a = &fleet.peers[0];
    // A device the account counts is unread, and unknown writers flood.
    write_unserved(&net, &fleet, 1).await;
    read_incomplete(a).await;
    net.flood(
        fleet.doc,
        keys_sync::AuthorId([9; 32]),
        MAX_FLEET_ENTRIES + 1,
    );
    until("a read past the cap", || {
        a.service
            .account_status()
            .problems
            .contains(&AccountProblem::TooManyEntries)
    })
    .await;
    assert!(matches!(
        fleet.remove(0, 2).await,
        Err(RemoveDeviceError::Verb(VerbError::FleetUnread))
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_writer_over_its_allowance_is_logged_once_and_strangers_together() {
    let net = FakeNet::default();
    let record = keys_account::fleet::MAX_SEALED_BYTES as u64;
    // An allowance of a few records, refilled far slower than the test.
    let few = 8;
    let tuned = Tunables {
        fleet_writer_allowance: keys_sync::Rate {
            burst: few * record / keys_sync::ALLOWANCE_UNIT_BYTES,
            refill: Duration::from_secs(3600),
        },
        ..tunables()
    };
    let tuned = Tunables {
        fleet_others_allowance: tuned.fleet_writer_allowance,
        ..tuned
    };
    let fleet = Fleet::of_tuned(&net, 2, &tuned).await;
    let a = &fleet.peers[0];
    let many = usize::try_from(few).expect("few") * 2;
    write_full_records(&net, fleet.doc, fleet.devices[1].author, 1, many);
    for stranger in 0..3u8 {
        write_full_records(
            &net,
            fleet.doc,
            keys_sync::AuthorId([0xe0 + stranger; 32]),
            2 + stranger,
            many,
        );
    }
    let over = |named: bool| {
        lock(&a.observer.lines)
            .iter()
            .filter(|line| line.kind == keys_sync::ActivityKind::FleetWriterOverAllowance)
            .filter(|line| line.peer_prefix.is_some() == named)
            .count()
    };
    until("both kinds of line", || over(true) > 0 && over(false) > 0).await;
    // Reads go on; nobody is logged again while still over.
    tokio::time::sleep(SETTLE * 4).await;
    assert_eq!(over(true), 1, "the device, by name, once");
    assert_eq!(over(false), 1, "every stranger, in one line");
}

/// An account of three whose first device removed the third, with a fourth
/// paired since: index 3, which took no move up.
async fn paired_after_a_move(net: &FakeNet) -> Fleet {
    let mut fleet = Fleet::of(net, 3).await;
    let moved = fleet.remove(0, 2).await.expect("removed");
    let named = fleet.config_of(&moved);
    for peer in &fleet.peers[..2] {
        until("the move to wait", || waiting_move(peer).is_some()).await;
        peer.service
            .set_account(Some(named.clone()))
            .await
            .expect("named");
    }
    until("the new document to be read", || {
        fleet.peers[0]
            .service
            .account_status()
            .read
            .is_some_and(|r| r.view.doc_id == moved.doc.0)
    })
    .await;
    let device = fleet.account.device();
    let peer = Peer::start(net, &device);
    peer.service.set_desired(Vec::new()).await.expect("desired");
    let ticket = fleet.peers[0].service.share_fleet().await.expect("ticket");
    assert_eq!(peer.service.join_fleet(ticket).await, Ok(moved.doc));
    peer.service.set_account(Some(named)).await.expect("named");
    peer.service
        .write_fleet(FleetRecord::Enrolment(device.enrolment.clone()))
        .await
        .expect("enrolment");
    fleet.devices.push(device);
    fleet.peers.push(peer);
    for index in [0, 1, 3] {
        until("the three devices to be read", || {
            fleet.peers[index]
                .service
                .account_status()
                .read
                .is_some_and(|r| r.view.devices.len() == 3)
        })
        .await;
    }
    fleet
}

/// A device paired after a move counts on from the document it joined, so
/// its own moves are ones the others follow.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_device_paired_after_a_move_makes_moves_the_others_follow() {
    let net = FakeNet::default();
    let fleet = paired_after_a_move(&net).await;
    let removal = fleet.remove_once_read(3, 1).await;
    assert_eq!(removal.epoch, 2);
    until("the first device to follow the removal", || {
        waiting_move(&fleet.peers[0]).is_some_and(|m| same_move(&m, &removal))
    })
    .await;

    let net = FakeNet::default();
    let fleet = paired_after_a_move(&net).await;
    let replacement = lost_or_stolen_once_read(&fleet, 3, &[0], &replaced(&fleet)).await;
    assert_eq!(replacement.epoch, REPLACEMENT_EPOCH);
    until("the first device to follow the replacement", || {
        waiting_move(&fleet.peers[0]).is_some_and(|m| same_move(&m, &replacement))
    })
    .await;
}

/// It follows the others' moves as any device does.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_device_paired_after_a_move_follows_the_next() {
    let net = FakeNet::default();
    let fleet = paired_after_a_move(&net).await;
    let removal = fleet.remove_once_read(0, 1).await;
    assert_eq!(removal.epoch, 2);
    until("the paired device to follow", || {
        waiting_move(&fleet.peers[3]).is_some_and(|m| same_move(&m, &removal))
    })
    .await;
}
