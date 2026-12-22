//! Tests of the fleet document: the records' byte forms, sealing, and the
//! reader's rules.

use std::collections::BTreeSet;

use keys_pairing::address::{MAX_DISPLAY_NAME_CHARS, MAX_RELAY_URL_BYTES};
use keys_pairing::hybrid::{KeyId, KeyRole};
use keys_pairing::invite::INVITE_ID_BYTES;
use keys_pairing::keys::SIGNATURE_BYTES;
use keys_pairing::vault_seal::{KEYFILE_KEY_BYTES, MoveKey};
use keys_pairing::{
    AccountKeys, DeviceKeys, DevicePublicKeys, FleetKey, FriendshipKey, Invite, PairingAddress,
    RecoverySecret,
};
use zeroize::Zeroizing;

use super::read::FleetRefused;
use super::record::MAX_PEER_HEADS;
use super::*;
use crate::enrolment::{DeviceEnrolment, EnrolmentRequest};
use crate::friendship::{FriendshipPlace, MAX_FRIENDSHIP_TICKET_BYTES};
use crate::statement::{FleetKind, Placement, Statement, StatementError, StatementKind};
use crate::test_support::{
    code_signs, commitment, kat_account, kat_device_sync, left, rekey_proof, stand_in_device_id,
    unhex, usable_ed25519,
};

const DOC: [u8; 32] = [0xf1; 32];
const VAULT: VaultId = [0x7a; 16];
const VAULT_DOC: [u8; 32] = [0xd2; 32];
/// The keyfile key the account commits to in the tests' vault epochs.
const KEYFILE_KEY: [u8; KEYFILE_KEY_BYTES] = [0x5a; KEYFILE_KEY_BYTES];
/// How many fleets a test runs where its random keys decide which entry
/// sorts first, so that a rule leaning on that order fails at least once
/// but for a chance of 2^-16.
const FLEETS_AGAINST_CHANCE_ORDER: usize = 16;
/// The Ed25519 identity point: a valid encoding that is no one's key.
const IDENTITY_POINT: [u8; 32] = {
    let mut point = [0; 32];
    point[0] = 1;
    point
};

struct Device {
    keys: DeviceKeys,
    author: [u8; 32],
    enrolment: DeviceEnrolment,
}

struct Fleet {
    account: AccountKeys,
    key: FleetKey,
    alice: Device,
    bob: Device,
}

impl Fleet {
    fn new() -> Self {
        let (account, _) = AccountKeys::generate().expect("rng");
        let alice = Self::device(&account);
        let bob = Self::device(&account);
        Self {
            account,
            key: FleetKey::generate().expect("rng"),
            alice,
            bob,
        }
    }

    fn device(account: &AccountKeys) -> Device {
        let keys = DeviceKeys::generate().expect("rng");
        let author = usable_ed25519();
        let enrolment = DeviceEnrolment::sign(
            account,
            &EnrolmentRequest::sign(&keys, usable_ed25519(), author),
        )
        .expect("usable keys");
        Device {
            keys,
            author,
            enrolment,
        }
    }

    fn identity(&self) -> [u8; keys_pairing::keys::SIGNING_PUBLIC_KEY_BYTES] {
        self.account.identity_public_key()
    }

    fn anchor(&self) -> AccountAnchor {
        AccountAnchor {
            identity: self.identity(),
            recovery: self.account.recovery_public_key(),
        }
    }

    /// `writer`'s record at `sequence`, as an entry under `author`.
    fn entry(
        &self,
        writer: &Device,
        author: [u8; 32],
        sequence: u64,
        record: &FleetRecord,
    ) -> FleetEntry {
        let sealed =
            seal_record(&self.key, &DOC, writer.keys.sync_keys(), sequence, record).expect("seals");
        FleetEntry {
            author,
            key: sealed.key.to_vec(),
            value: sealed.value,
        }
    }

    /// `writer`'s record under its own author.
    fn own(&self, writer: &Device, sequence: u64, record: &FleetRecord) -> FleetEntry {
        self.entry(writer, writer.author, sequence, record)
    }

    /// Both devices' enrolments, each written by its own device.
    fn enrolled(&self) -> Vec<FleetEntry> {
        vec![
            self.own(
                &self.alice,
                1,
                &FleetRecord::Enrolment(self.alice.enrolment.clone()),
            ),
            self.own(
                &self.bob,
                1,
                &FleetRecord::Enrolment(self.bob.enrolment.clone()),
            ),
        ]
    }

    fn read(&self, entries: impl IntoIterator<Item = FleetEntry>) -> FleetRead {
        read_fleet(&self.anchor(), &self.key, &DOC, Vec::new(), entries)
    }

    fn epoch(&self, epoch: u64, doc: [u8; 32]) -> FleetRecord {
        FleetRecord::VaultEpoch(VaultEpoch::sign(
            &self.account,
            &VAULT,
            &doc,
            epoch,
            &KEYFILE_KEY,
            &[],
        ))
    }
}

fn name(device: &Device, name: &str) -> FleetRecord {
    FleetRecord::DeviceName(DeviceName {
        device_id: device.enrolment.device_id(),
        name: name.to_owned(),
    })
}

fn info(last_seen: u64) -> FleetRecord {
    FleetRecord::DeviceInfo(DeviceInfo {
        platform: "macos".to_owned(),
        paired_at: 1,
        last_seen,
    })
}

/// The reasons entries were refused, in a fixed order (entries are read in
/// the order of their bytes, which the tests don't fix).
fn reasons(read: &FleetRead) -> Vec<FleetRefused> {
    let mut reasons: Vec<FleetRefused> = read.refused.iter().map(|r| r.reason).collect();
    reasons.sort_by_key(|reason| format!("{reason:?}"));
    reasons
}

fn device_ids(read: &FleetRead) -> Vec<DeviceId> {
    read.view
        .devices
        .iter()
        .map(|d| d.enrolment.device_id())
        .collect()
}

/// Everything a read shows, the roster included, to compare reads by.
type Seen = (
    Vec<FleetDevice>,
    Vec<DeviceId>,
    Vec<FleetVault>,
    Vec<FleetSetting>,
    Vec<DeviceEnrolment>,
);

fn seen(read: &FleetRead) -> Seen {
    let view = &read.view;
    (
        view.devices.clone(),
        view.removed.clone(),
        view.vaults.clone(),
        view.settings.clone(),
        view.roster.devices().to_vec(),
    )
}

fn sorted(mut ids: Vec<DeviceId>) -> Vec<DeviceId> {
    ids.sort_unstable();
    ids
}

#[test]
fn an_honest_fleet_reads_as_written() {
    let fleet = Fleet::new();
    let mut entries = fleet.enrolled();
    entries.push(fleet.own(&fleet.alice, 2, &name(&fleet.alice, "Alice's Mac")));
    entries.push(fleet.own(&fleet.alice, 3, &info(77)));
    entries.push(fleet.own(&fleet.alice, 4, &fleet.epoch(1, VAULT_DOC)));
    entries.push(fleet.own(
        &fleet.alice,
        5,
        &FleetRecord::VaultLook(VaultLook {
            vault_id: VAULT,
            name: "Family".to_owned(),
            icon: "house.fill".to_owned(),
            colour: [0x12, 0x34, 0x56],
        }),
    ));
    let holding = Holding {
        vault_id: VAULT,
        epoch: 1,
        doc_id: VAULT_DOC,
        has_secrets: true,
        own_head: Some([0xaa; 32]),
        peer_heads: vec![(fleet.bob.enrolment.device_id(), [0xbb; 32])],
        released: false,
    };
    entries.push(fleet.own(&fleet.alice, 6, &FleetRecord::Holding(holding.clone())));
    entries.push(fleet.own(
        &fleet.bob,
        7,
        &FleetRecord::Setting(Setting {
            name: "cellular-cap".to_owned(),
            value: b"on".to_vec(),
        }),
    ));
    let read = fleet.read(entries.clone());
    assert!(reasons(&read).is_empty(), "{:?}", read.refused);
    assert_eq!(read.kept.len(), entries.len());
    let view = &read.view;
    assert_eq!(
        device_ids(&read),
        sorted(vec![
            fleet.alice.enrolment.device_id(),
            fleet.bob.enrolment.device_id()
        ])
    );
    let alice = view
        .devices
        .iter()
        .find(|d| d.enrolment == fleet.alice.enrolment)
        .expect("alice");
    assert_eq!(alice.name.as_deref(), Some("Alice's Mac"));
    assert_eq!(alice.info.as_ref().map(|i| i.last_seen), Some(77));
    let [vault] = view.vaults.as_slice() else {
        panic!("one vault: {:?}", view.vaults)
    };
    assert_eq!((vault.epoch, vault.doc_id), (1, VAULT_DOC));
    assert_eq!(vault.look.as_ref().map(|l| l.name.as_str()), Some("Family"));
    assert_eq!(
        vault.holdings,
        vec![(fleet.alice.enrolment.device_id(), holding)]
    );
    assert_eq!(
        view.settings,
        vec![FleetSetting {
            name: "cellular-cap".to_owned(),
            value: b"on".to_vec()
        }]
    );
    assert_eq!(view.removed, Vec::<DeviceId>::new());
    assert!(
        view.roster
            .device_by_author(&fleet.bob.author)
            .is_some_and(|d| *d == fleet.bob.enrolment)
    );
}

#[test]
fn entries_not_sealed_for_their_place_under_this_fleet_key_are_refused() {
    let fleet = Fleet::new();
    let genuine = fleet.own(
        &fleet.alice,
        1,
        &FleetRecord::Enrolment(fleet.alice.enrolment.clone()),
    );
    // Under another fleet key (a stranger with the ticket, or another
    // account's fleet).
    let stranger = Fleet::new();
    let foreign = stranger.own(
        &stranger.alice,
        1,
        &FleetRecord::Enrolment(stranger.alice.enrolment.clone()),
    );
    // Moved to another entry key.
    let moved = FleetEntry {
        key: fleet.key.entry_key(b"elsewhere").to_vec(),
        ..genuine.clone()
    };
    // Plain bytes.
    let junk = FleetEntry {
        value: b"junk".to_vec(),
        ..genuine.clone()
    };
    let read = fleet.read([foreign, moved, junk]);
    assert_eq!(reasons(&read), [FleetRefused::NotSealed; 3]);
    assert!(read.view.devices.is_empty() && read.kept.is_empty());
    // The same entry read in another document doesn't open either.
    let other_doc = read_fleet(
        &fleet.anchor(),
        &fleet.key,
        &[0x0d; 32],
        Vec::new(),
        [genuine],
    );
    assert_eq!(reasons(&other_doc), [FleetRefused::NotSealed]);
}

#[test]
fn a_record_sealed_into_another_slot_is_misplaced() {
    let fleet = Fleet::new();
    // Signed and sealed honestly for an entry key, but not its own slot's.
    let key = fleet.key.entry_key(b"not the slot");
    let record = FleetRecord::Enrolment(fleet.alice.enrolment.clone());
    let statement = Statement::sign(
        fleet.alice.keys.sync_keys(),
        StatementKind::Fleet(FleetKind::Enrolment),
        1,
        Placement {
            doc_id: &DOC,
            entry_key: &key,
        },
        &record.encode().expect("encodes"),
    )
    .expect("signs");
    let entry = FleetEntry {
        author: fleet.alice.author,
        key: key.to_vec(),
        value: fleet.key.seal(&[&DOC, &key], &statement).expect("rng"),
    };
    let wrong_length = FleetEntry {
        key: vec![1, 2, 3],
        ..entry.clone()
    };
    let read = fleet.read([entry, wrong_length]);
    assert_eq!(
        reasons(&read),
        [FleetRefused::Misplaced, FleetRefused::Misplaced]
    );
}

#[test]
fn a_devices_word_counts_only_from_a_current_device_under_its_own_author() {
    let fleet = Fleet::new();
    let outsider = DeviceKeys::generate().expect("rng");
    let outsider = Device {
        author: usable_ed25519(),
        enrolment: fleet.alice.enrolment.clone(),
        keys: outsider,
    };
    let mut entries = fleet.enrolled();
    // Alice's statement written under Bob's author (a thief with Bob's
    // store and the fleet key).
    entries.push(fleet.entry(
        &fleet.alice,
        fleet.bob.author,
        2,
        &name(&fleet.alice, "Stolen"),
    ));
    // A key that is no device's, under Alice's author: no enrolment gives
    // its key, so its statement is undecided.
    entries.push(fleet.entry(&outsider, fleet.alice.author, 2, &info(1)));
    let read = fleet.read(entries);
    assert_eq!(
        reasons(&read),
        [
            FleetRefused::Statement(StatementError::UnknownSigner),
            FleetRefused::Unbound
        ]
    );
    assert!(
        read.view
            .devices
            .iter()
            .all(|d| d.name.is_none() && d.info.is_none())
    );
}

#[test]
fn the_accounts_records_count_whichever_enrolled_device_writes_them() {
    let fleet = Fleet::new();
    // Bob copies Alice's enrolment and the vault's epoch record, under his
    // own author.
    let copies = vec![
        fleet.own(
            &fleet.bob,
            2,
            &FleetRecord::Enrolment(fleet.alice.enrolment.clone()),
        ),
        fleet.own(&fleet.bob, 3, &fleet.epoch(1, VAULT_DOC)),
    ];
    // Until Bob's own enrolment is read, nothing gives his key: his
    // statements are undecided, whatever the account signed inside them.
    let read = fleet.read(copies.clone());
    assert_eq!(
        reasons(&read),
        [FleetRefused::Statement(StatementError::UnknownSigner); 2]
    );
    assert_eq!(read.view.devices, Vec::<FleetDevice>::new());
    let bob = fleet.own(
        &fleet.bob,
        1,
        &FleetRecord::Enrolment(fleet.bob.enrolment.clone()),
    );
    let read = fleet.read(copies.into_iter().chain([bob]));
    assert!(reasons(&read).is_empty(), "{:?}", read.refused);
    let mut both = [
        fleet.alice.enrolment.device_id(),
        fleet.bob.enrolment.device_id(),
    ];
    both.sort_unstable();
    let mut ids = device_ids(&read);
    ids.sort_unstable();
    assert_eq!(ids, both);
    assert_eq!(read.view.vaults.len(), 1);
}

#[test]
fn account_records_not_signed_by_this_account_are_refused() {
    let fleet = Fleet::new();
    let other = Fleet::new();
    let mut entries = fleet.enrolled();
    entries.extend([
        fleet.own(
            &fleet.alice,
            2,
            &FleetRecord::Enrolment(other.alice.enrolment.clone()),
        ),
        fleet.own(
            &fleet.alice,
            3,
            &FleetRecord::Tombstone(Tombstone::sign(
                &other.account,
                &fleet.alice.enrolment.device_id(),
            )),
        ),
        fleet.own(
            &fleet.alice,
            4,
            &FleetRecord::VaultEpoch(VaultEpoch::sign(
                &other.account,
                &VAULT,
                &VAULT_DOC,
                1,
                &KEYFILE_KEY,
                &[],
            )),
        ),
    ]);
    let read = fleet.read(entries);
    assert_eq!(
        reasons(&read),
        [
            FleetRefused::Record(RecordError::NotAccountSigned),
            FleetRefused::Record(RecordError::NotAccountSigned),
            FleetRefused::Record(RecordError::NotAccountSigned),
        ]
    );
}

#[test]
fn a_tombstone_outranks_every_enrolment_and_word_of_its_device() {
    let fleet = Fleet::new();
    let bob = fleet.bob.enrolment.device_id();
    let mut entries = fleet.enrolled();
    entries.push(fleet.own(
        &fleet.alice,
        5,
        &FleetRecord::Tombstone(Tombstone::sign(&fleet.account, &bob)),
    ));
    // Bob, removed, writes his enrolment back with a later sequence, and
    // goes on writing.
    entries.push(fleet.own(
        &fleet.bob,
        9,
        &FleetRecord::Enrolment(fleet.bob.enrolment.clone()),
    ));
    entries.push(fleet.own(&fleet.bob, 10, &name(&fleet.alice, "Bob was here")));
    entries.push(fleet.own(&fleet.bob, 11, &fleet.epoch(1, VAULT_DOC)));
    let read = fleet.read(entries);
    assert_eq!(device_ids(&read), [fleet.alice.enrolment.device_id()]);
    assert_eq!(read.view.removed, [bob]);
    assert!(read.view.devices[0].name.is_none());
    assert!(
        read.view
            .roster
            .device_by_author(&fleet.bob.author)
            .is_none()
    );
    // The account's epoch record still counts, whoever copied it.
    assert_eq!(read.view.vaults.len(), 1);
    assert_eq!(reasons(&read), [FleetRefused::Removed; 3]);
}

/// The old account identity key alone can't name a device's id with keys
/// of its own: an enrolment of Alice's id with a thief's relay and vault
/// keys, the account's signature on it and all, carries no request Alice
/// signed. It is refused for that, so it doesn't even clash with hers, and
/// she stays enrolled with her own keys.
#[test]
fn an_enrolment_its_device_didnt_sign_is_refused_and_clashes_with_nothing() {
    let fleet = Fleet::new();
    let thief = DeviceKeys::generate().expect("rng");
    let theirs = thief.public_keys();
    let forged = DeviceEnrolment::sign(
        &fleet.account,
        &EnrolmentRequest::signed_by(
            thief.sync_keys(),
            DevicePublicKeys {
                relay: theirs.relay,
                vault: theirs.vault,
                ..fleet.alice.keys.public_keys()
            },
            usable_ed25519(),
            usable_ed25519(),
        ),
    )
    .expect("usable keys");
    let mut entries = fleet.enrolled();
    entries.push(fleet.own(&fleet.bob, 2, &FleetRecord::Enrolment(forged)));
    let read = fleet.read(entries);
    assert_eq!(
        reasons(&read),
        [FleetRefused::Record(RecordError::NotDeviceSigned)]
    );
    let alice = read
        .view
        .devices
        .iter()
        .find(|d| d.enrolment.device_id() == fleet.alice.enrolment.device_id())
        .expect("Alice stays enrolled");
    assert_eq!(alice.enrolment, fleet.alice.enrolment);
}

#[test]
fn clashing_enrolments_of_two_devices_are_both_refused() {
    let fleet = Fleet::new();
    // Another enrolment of Bob's keys, binding a different author.
    let again = DeviceEnrolment::sign(
        &fleet.account,
        &EnrolmentRequest::sign(&fleet.bob.keys, usable_ed25519(), usable_ed25519()),
    )
    .expect("usable keys");
    // And a third device claiming Alice's author.
    let carol = DeviceKeys::generate().expect("rng");
    let squatter = DeviceEnrolment::sign(
        &fleet.account,
        &EnrolmentRequest::sign(&carol, usable_ed25519(), fleet.alice.author),
    )
    .expect("usable keys");
    let mut entries = fleet.enrolled();
    let bobs_again = fleet.own(&fleet.bob, 2, &FleetRecord::Enrolment(again.clone()));
    entries.push(bobs_again.clone());
    entries.push(fleet.own(&fleet.alice, 2, &FleetRecord::Enrolment(squatter)));
    let read = fleet.read(entries.clone());
    // Alice and the squatter clash for good; Bob's two enrolments share his
    // slot, and the read takes the least entry's, as it keeps, so Bob stays.
    assert_eq!(device_ids(&read), [fleet.bob.enrolment.device_id()]);
    assert_eq!(reasons(&read), [FleetRefused::Clashing; 3]);
    let bobs_first = &entries[1];
    let least = if *bobs_first < bobs_again {
        fleet.bob.enrolment.clone()
    } else {
        again
    };
    assert_eq!(read.view.devices[0].enrolment, least);
    assert_reads_back(&fleet, &read, &entries);
}

#[test]
fn a_removed_devices_several_enrolments_read_as_the_least_entry() {
    let fleet = Fleet::new();
    // A removed device enrolled twice, under two authors (only its own
    // signing key can make the second): `enrolled` names the one kept.
    let removed = device_on(&fleet, usable_ed25519(), usable_ed25519());
    let other_author = usable_ed25519();
    let again = DeviceEnrolment::sign(
        &fleet.account,
        &EnrolmentRequest::sign(&removed.keys, removed.enrolment.endpoint_id(), other_author),
    )
    .expect("usable keys");
    let first = fleet.own(
        &removed,
        1,
        &FleetRecord::Enrolment(removed.enrolment.clone()),
    );
    let second = fleet.entry(
        &removed,
        other_author,
        1,
        &FleetRecord::Enrolment(again.clone()),
    );
    let mut entries = fleet.enrolled();
    entries.extend([first.clone(), second.clone()]);
    entries.push(fleet.own(
        &fleet.bob,
        2,
        &FleetRecord::Tombstone(Tombstone::sign(
            &fleet.account,
            &removed.enrolment.device_id(),
        )),
    ));
    let read = fleet.read(entries.clone());
    let (least, its) = if first < second {
        (first, removed.enrolment.clone())
    } else {
        (second, again)
    };
    let enrolled: Vec<&DeviceEnrolment> = read
        .view
        .enrolled
        .iter()
        .filter(|e| e.device_id() == removed.enrolment.device_id())
        .collect();
    assert_eq!(enrolled, [&its]);
    assert!(read.kept.contains(&least));
    assert!(
        read.view
            .account_records
            .contains(&FleetRecord::Enrolment(its))
    );
    assert_reads_back(&fleet, &read, &entries);
}

#[test]
fn the_newest_statement_per_signer_and_slot_counts_and_is_kept() {
    let fleet = Fleet::new();
    let mut entries = fleet.enrolled();
    let older = fleet.own(&fleet.alice, 2, &info(10));
    let newer = fleet.own(&fleet.alice, 3, &info(20));
    entries.push(newer.clone());
    let first = fleet.read(entries);
    assert!(first.kept.contains(&newer));
    // The newer entry is overwritten with the older one (same slot, same
    // author): a reader that kept the newer one isn't moved back.
    let mut second_input = first.kept.clone();
    second_input.push(older.clone());
    let second = fleet.read(second_input);
    let alice = &second
        .view
        .devices
        .iter()
        .find(|d| d.enrolment == fleet.alice.enrolment);
    assert_eq!(
        alice.and_then(|d| d.info.as_ref()).map(|i| i.last_seen),
        Some(20)
    );
    assert!(second.kept.contains(&newer) && !second.kept.contains(&older));
    assert_eq!(reasons(&second), Vec::<FleetRefused>::new());
}

#[test]
fn a_vault_is_at_its_highest_epoch_and_the_entry_carrying_it_is_kept() {
    let fleet = Fleet::new();
    let mut entries = fleet.enrolled();
    let epoch_two = fleet.own(&fleet.alice, 5, &fleet.epoch(2, [0xe2; 32]));
    entries.push(epoch_two.clone());
    // Alice's slot then gets an older epoch at a later sequence (a thief
    // with her keys putting back an old record), and Bob writes epoch 1.
    entries.push(fleet.own(&fleet.alice, 6, &fleet.epoch(1, VAULT_DOC)));
    entries.push(fleet.own(&fleet.bob, 4, &fleet.epoch(1, VAULT_DOC)));
    let read = fleet.read(entries);
    assert_eq!(read.view.vaults[0].epoch, 2);
    assert_eq!(read.view.vaults[0].doc_id, [0xe2; 32]);
    assert!(read.kept.contains(&epoch_two));
    // And reading only what was kept, without the document, still says 2.
    let again = fleet.read(read.kept.clone());
    assert_eq!(again.view.vaults[0].epoch, 2);
}

#[test]
fn the_latest_name_wins_and_every_reader_agrees() {
    // Keys are random, so whether the higher signer's entry also sorts last
    // is chance: run enough fleets that a rule ignoring the signer fails.
    for _ in 0..FLEETS_AGAINST_CHANCE_ORDER {
        latest_name_wins_in(&Fleet::new());
    }
}

fn latest_name_wins_in(fleet: &Fleet) {
    let mut entries = fleet.enrolled();
    entries.push(fleet.own(&fleet.alice, 5, &name(&fleet.alice, "Older")));
    entries.push(fleet.own(&fleet.bob, 8, &name(&fleet.alice, "Newer")));
    let read = fleet.read(entries.clone());
    let alice = |read: &FleetRead| {
        read.view
            .devices
            .iter()
            .find(|d| d.enrolment == fleet.alice.enrolment)
            .and_then(|d| d.name.clone())
    };
    assert_eq!(alice(&read).as_deref(), Some("Newer"));
    // A tie in sequence goes to the higher signer id, in any order.
    let mut tied = fleet.enrolled();
    tied.push(fleet.own(&fleet.alice, 8, &name(&fleet.alice, "By Alice")));
    tied.push(fleet.own(&fleet.bob, 8, &name(&fleet.alice, "By Bob")));
    let higher = if fleet.alice.enrolment.device_id() > fleet.bob.enrolment.device_id() {
        "By Alice"
    } else {
        "By Bob"
    };
    let forwards = fleet.read(tied.clone());
    tied.reverse();
    let backwards = fleet.read(tied);
    assert_eq!(alice(&forwards).as_deref(), Some(higher));
    assert_eq!(alice(&backwards).as_deref(), Some(higher));
}

fn switch(device: &Device, on: bool) -> FleetRecord {
    FleetRecord::SwitchIntent(SwitchIntent {
        vault_id: VAULT,
        device_id: device.enrolment.device_id(),
        on,
    })
}

#[test]
fn a_devices_switch_for_a_vault_is_the_latest_any_device_set() {
    let fleet = Fleet::new();
    let (alice, bob) = (
        fleet.alice.enrolment.device_id(),
        fleet.bob.enrolment.device_id(),
    );
    let mut entries = fleet.enrolled();
    entries.push(fleet.own(&fleet.alice, 2, &fleet.epoch(1, VAULT_DOC)));
    // Alice switches it off for Bob; later, at Bob, it's switched on again.
    entries.push(fleet.own(&fleet.alice, 5, &switch(&fleet.bob, false)));
    entries.push(fleet.own(&fleet.bob, 8, &switch(&fleet.bob, true)));
    // Alice's own switch is a slot of its own.
    entries.push(fleet.own(&fleet.alice, 6, &switch(&fleet.alice, false)));
    // Neither a device the roster doesn't name nor a vault the account
    // doesn't index is listed.
    entries.push(fleet.own(
        &fleet.alice,
        7,
        &FleetRecord::SwitchIntent(SwitchIntent {
            vault_id: VAULT,
            device_id: stand_in_device_id(),
            on: true,
        }),
    ));
    entries.push(fleet.own(
        &fleet.alice,
        9,
        &FleetRecord::SwitchIntent(SwitchIntent {
            vault_id: [0x7b; 16],
            device_id: bob,
            on: false,
        }),
    ));
    let read = fleet.read(entries.clone());
    assert_eq!(reasons(&read), []);
    assert_eq!(read.view.vaults.len(), 1);
    assert_eq!(
        read.view.vaults[0]
            .switches
            .iter()
            .map(|s| (s.device_id, s.on, s.by))
            .collect::<Vec<_>>(),
        sorted(vec![alice, bob])
            .into_iter()
            .map(|device| (device, device == bob, device))
            .collect::<Vec<_>>()
    );
    // Switched off from Alice after it was switched on at Bob: off, by
    // Alice.
    entries.push(fleet.own(&fleet.alice, 10, &switch(&fleet.bob, false)));
    let read = fleet.read(entries);
    assert_eq!(
        read.view.vaults[0].switch_of(&bob),
        Some(&DeviceSwitch {
            device_id: bob,
            on: false,
            by: alice
        })
    );
    assert!(read.view.vaults[0].switched_off_for(&bob));
}

#[test]
fn a_switch_with_an_unknown_flag_is_malformed() {
    let identity = kat_account().identity_public_key();
    let fleet = Fleet::new();
    let mut bytes = switch(&fleet.bob, true).encode().expect("encodes");
    *bytes.last_mut().expect("a flag") |= 0x80;
    assert_eq!(
        FleetRecord::decode(FleetKind::SwitchIntent, &bytes, &identity),
        Err(RecordError::Malformed)
    );
}

#[test]
fn a_holding_counts_only_from_its_device_and_never_lists_itself() {
    let fleet = Fleet::new();
    let alice = fleet.alice.enrolment.device_id();
    let holding = |peers: Vec<(DeviceId, HeadHash)>| {
        FleetRecord::Holding(Holding {
            vault_id: VAULT,
            epoch: 1,
            doc_id: VAULT_DOC,
            has_secrets: false,
            own_head: None,
            peer_heads: peers,
            released: false,
        })
    };
    let mut entries = fleet.enrolled();
    entries.push(fleet.own(&fleet.alice, 2, &fleet.epoch(1, VAULT_DOC)));
    entries.push(fleet.own(&fleet.bob, 3, &holding(vec![])));
    let lists_itself = holding(vec![(alice, [1; 32])]);
    assert_eq!(
        seal_record(
            &fleet.key,
            &DOC,
            fleet.alice.keys.sync_keys(),
            3,
            &lists_itself
        ),
        Err(SealError::Record(RecordError::Invalid)),
        "the writer refuses a holding that lists itself"
    );
    // Signed and sealed in its own slot past the writer's check, as a
    // device not using this crate could.
    let key = fleet.key.entry_key(&lists_itself.slot());
    let statement = Statement::sign(
        fleet.alice.keys.sync_keys(),
        StatementKind::Fleet(FleetKind::Holding),
        3,
        Placement {
            doc_id: &DOC,
            entry_key: &key,
        },
        &lists_itself.encode().expect("encodes"),
    )
    .expect("signs");
    entries.push(FleetEntry {
        author: fleet.alice.author,
        key: key.to_vec(),
        value: fleet.key.seal(&[&DOC, &key], &statement).expect("rng"),
    });
    let read = fleet.read(entries);
    assert_eq!(reasons(&read), [FleetRefused::SelfPeer]);
    assert_eq!(
        read.view.vaults[0]
            .holdings
            .iter()
            .map(|(device, _)| *device)
            .collect::<Vec<_>>(),
        [fleet.bob.enrolment.device_id()]
    );
}

#[test]
fn every_record_round_trips_through_its_byte_form() {
    let account = kat_account();
    let identity = account.identity_public_key();
    let device = stand_in_device_id();
    let from_key = [0x6b; KEYFILE_KEY_BYTES];
    let from = left(&DOC, &from_key);
    let most = vec![from.clone(); MAX_MOVE_PROOFS];
    let epoch = |moved_from: &[LeftDocument]| {
        FleetRecord::VaultEpoch(VaultEpoch::sign(
            &account,
            &VAULT,
            &VAULT_DOC,
            3,
            &KEYFILE_KEY,
            moved_from,
        ))
    };
    let records = vec![
        FleetRecord::Enrolment(
            DeviceEnrolment::sign(
                &account,
                &EnrolmentRequest::sign(
                    &DeviceKeys::generate().expect("rng"),
                    usable_ed25519(),
                    usable_ed25519(),
                ),
            )
            .expect("usable keys"),
        ),
        FleetRecord::Tombstone(Tombstone::sign(&account, &device)),
        epoch(&[]),
        epoch(&[from]),
        epoch(&most),
        info(5),
        FleetRecord::DeviceName(DeviceName {
            device_id: device,
            name: "Jeff's iPad 🍎".to_owned(),
        }),
        FleetRecord::VaultLook(VaultLook {
            vault_id: VAULT,
            name: "Work".to_owned(),
            icon: "briefcase".to_owned(),
            colour: [1, 2, 3],
        }),
        FleetRecord::Holding(Holding {
            vault_id: VAULT,
            epoch: 3,
            doc_id: VAULT_DOC,
            has_secrets: true,
            own_head: Some([9; 32]),
            peer_heads: sorted((0..MAX_PEER_HEADS).map(|_| stand_in_device_id()).collect())
                .into_iter()
                .map(|peer| (peer, [7; 32]))
                .collect(),
            released: false,
        }),
        FleetRecord::Holding(Holding {
            vault_id: VAULT,
            epoch: 3,
            doc_id: VAULT_DOC,
            has_secrets: false,
            own_head: None,
            peer_heads: vec![],
            released: true,
        }),
        FleetRecord::Setting(Setting {
            name: "retention".to_owned(),
            value: vec![0; record::MAX_SETTING_VALUE_BYTES],
        }),
        FleetRecord::SwitchIntent(SwitchIntent {
            vault_id: VAULT,
            device_id: device,
            on: true,
        }),
        FleetRecord::SwitchIntent(SwitchIntent {
            vault_id: VAULT,
            device_id: device,
            on: false,
        }),
    ];
    for record in records {
        let bytes = record.encode().expect("encodes");
        assert!(bytes.len() <= crate::statement::MAX_PAYLOAD_BYTES);
        assert_eq!(
            FleetRecord::decode(record.kind(), &bytes, &identity),
            Ok(record.clone())
        );
        // Nothing may follow a record, and none reads as another kind's
        // with the same bytes.
        let mut longer = bytes.clone();
        longer.push(0);
        assert!(FleetRecord::decode(record.kind(), &longer, &identity).is_err());
        for kind in FleetKind::ALL {
            if kind != record.kind() {
                assert_ne!(
                    FleetRecord::decode(kind, &bytes, &identity).ok(),
                    Some(record.clone())
                );
            }
        }
    }
}

/// The longest real record of `kind`, made as a device makes it.
#[allow(clippy::too_many_lines)] // One arm per kind.
fn longest_record(fleet: &Fleet, recovery: &RecoverySecret, kind: FleetKind) -> FleetRecord {
    const PERSON: PersonId = [0x9e; 16];
    let alice = fleet.alice.enrolment.device_id();
    let bob = &fleet.bob.enrolment;
    // Every character at its widest in UTF-8.
    let name = "\u{1f34e}".repeat(MAX_DISPLAY_NAME_CHARS);
    let at = EpochBinding {
        vault_id: VAULT,
        doc_id: VAULT_DOC,
        epoch: u64::MAX,
    };
    let successor = || {
        FleetSuccessor::sign(&fleet.account, &DOC, u64::MAX, &fleet.key, &VAULT_DOC)
            .expect("a successor")
    };
    let invite = |identity_key: [u8; keys_pairing::keys::SIGNING_PUBLIC_KEY_BYTES], endpoint| {
        let host = "https://relay.example./";
        let relay = format!("{host}{}", "r".repeat(MAX_RELAY_URL_BYTES - host.len()));
        Invite {
            inviter_identity: KeyId::of_signing_key(KeyRole::AccountIdentity, &identity_key),
            address: PairingAddress::new(endpoint, Some(relay)).expect("the longest relay"),
            invite_id: [0x1d; INVITE_ID_BYTES],
            expires_at: u64::MAX,
            inviter_name: name.clone(),
        }
    };
    match kind {
        FleetKind::Enrolment => FleetRecord::Enrolment(bob.clone()),
        FleetKind::Tombstone => FleetRecord::Tombstone(Tombstone::sign(&fleet.account, &alice)),
        FleetKind::VaultEpoch => FleetRecord::VaultEpoch(VaultEpoch::sign(
            &fleet.account,
            &VAULT,
            &VAULT_DOC,
            u64::MAX,
            &KEYFILE_KEY,
            &vec![left(&DOC, &[0x6b; KEYFILE_KEY_BYTES]); MAX_MOVE_PROOFS],
        )),
        FleetKind::DeviceInfo => FleetRecord::DeviceInfo(DeviceInfo {
            platform: "p".repeat(record::MAX_PLATFORM_BYTES),
            paired_at: u64::MAX,
            last_seen: u64::MAX,
        }),
        FleetKind::DeviceName => FleetRecord::DeviceName(DeviceName {
            device_id: alice,
            name: name.clone(),
        }),
        FleetKind::VaultLook => FleetRecord::VaultLook(VaultLook {
            vault_id: VAULT,
            name: name.clone(),
            icon: "i".repeat(record::MAX_ICON_BYTES),
            colour: [1, 2, 3],
        }),
        FleetKind::Holding => FleetRecord::Holding(Holding {
            vault_id: VAULT,
            epoch: u64::MAX,
            doc_id: VAULT_DOC,
            has_secrets: true,
            own_head: Some([9; 32]),
            peer_heads: sorted((0..MAX_PEER_HEADS).map(|_| stand_in_device_id()).collect())
                .into_iter()
                .map(|peer| (peer, [7; 32]))
                .collect(),
            released: false,
        }),
        FleetKind::Setting => FleetRecord::Setting(Setting {
            name: "s".repeat(record::MAX_SETTING_NAME_BYTES),
            value: vec![0; record::MAX_SETTING_VALUE_BYTES],
        }),
        FleetKind::PersonPin => {
            let (theirs, _) = AccountKeys::generate().expect("rng");
            let keys = theirs.public_keys();
            FleetRecord::PersonPin(
                PersonPin::sign(&fleet.account, &PERSON, &keys, &alice, u64::MAX)
                    .expect("usable keys"),
            )
        }
        FleetKind::PersonRetired => {
            FleetRecord::PersonRetired(PersonRetired::sign(&fleet.account, &PERSON))
        }
        FleetKind::PersonName => FleetRecord::PersonName(PersonName {
            person_id: PERSON,
            name: name.clone(),
        }),
        FleetKind::IssuedInvite => FleetRecord::IssuedInvite(IssuedInvite {
            person_id: PERSON,
            invite: invite(fleet.identity(), fleet.alice.enrolment.endpoint_id()),
            opened_by: Some(usable_ed25519()),
        }),
        FleetKind::ReceivedInvite => FleetRecord::ReceivedInvite(ReceivedInvite {
            person_id: PERSON,
            invite: invite(usable_ed25519(), usable_ed25519()),
            knock: InviteKnock::Opened,
        }),
        FleetKind::VaultSecrets => FleetRecord::VaultSecrets(
            VaultSecrets::seal(
                &alice,
                &at,
                &commitment(&KEYFILE_KEY, &VAULT, &VAULT_DOC, u64::MAX),
                bob,
                &[b't'; MAX_VAULT_TICKET_BYTES],
                &KEYFILE_KEY,
                &vec![MoveKey::of(&KEYFILE_KEY); MAX_MOVE_PROOFS],
            )
            .expect("seals"),
        ),
        FleetKind::FleetSuccessor => FleetRecord::FleetSuccessor(successor()),
        FleetKind::SuccessorSecrets => FleetRecord::SuccessorSecrets(
            SuccessorSecrets::seal(
                &DOC,
                &successor(),
                &alice,
                bob,
                &fleet.key,
                &[b't'; MAX_FLEET_TICKET_BYTES],
            )
            .expect("seals"),
        ),
        FleetKind::CarriedMembers => FleetRecord::CarriedMembers(
            CarriedMembers::sign(
                &fleet.account,
                &at,
                (0..carried::MAX_CARRIED_MEMBERS).map(|_| stand_in_device_id()),
            )
            .expect("signs"),
        ),
        FleetKind::SealedAccountKeys => FleetRecord::SealedAccountKeys(
            SealedAccountKeys::seal(&DOC, &fleet.account, &alice, bob).expect("seals"),
        ),
        FleetKind::AccountReplacement => FleetRecord::AccountReplacement(Box::new(
            AccountReplacement::sign(
                code_signs(recovery, u32::MAX),
                &fleet.identity(),
                &fleet.account.recovery_public_key(),
                &fleet.account.replaced().expect("rng"),
                &DOC,
                u64::MAX,
                &fleet.key,
                &VAULT_DOC,
                &fleet.alice.enrolment,
                std::iter::once(alice).chain((1..MAX_SURVIVORS).map(|_| stand_in_device_id())),
            )
            .expect("signs"),
        )),
        FleetKind::SwitchIntent => FleetRecord::SwitchIntent(SwitchIntent {
            vault_id: VAULT,
            device_id: alice,
            on: true,
        }),
        FleetKind::PersonRemoved => {
            FleetRecord::PersonRemoved(PersonRemoved::sign(&fleet.account, &PERSON))
        }
        FleetKind::FriendshipLink => friendship_link(
            &fleet.account,
            PERSON,
            u64::MAX,
            &[b't'; MAX_FRIENDSHIP_TICKET_BYTES],
        ),
    }
}

/// The account's link from `person` to a friendship at `epoch`.
fn friendship_link(
    account: &AccountKeys,
    person: PersonId,
    epoch: u64,
    ticket: &[u8],
) -> FleetRecord {
    let place = FriendshipPlace {
        friendship_id: [0x1d; 16],
        epoch,
        doc_id: DOC,
        key: FriendshipKey::generate().expect("rng"),
        ticket: Zeroizing::new(ticket.to_vec()),
    };
    FleetRecord::FriendshipLink(FriendshipLink::sign(account, &person, place).expect("a ticket"))
}

/// Each kind's cap is exactly its longest real record: every record a
/// device can make is signed and read, and a statement one byte longer than
/// its kind's longest is neither, though another kind's may be longer.
#[test]
fn every_kinds_cap_is_its_longest_real_record() {
    let mut fleet = Fleet::new();
    let (account, recovery) = AccountKeys::generate().expect("rng");
    fleet.alice = Fleet::device(&account);
    fleet.bob = Fleet::device(&account);
    fleet.account = account;
    let place = Placement {
        doc_id: &DOC,
        entry_key: b"slot",
    };
    let keys = fleet.alice.keys.sync_keys();
    for kind in FleetKind::ALL {
        let record = longest_record(&fleet, &recovery, kind);
        assert_eq!(record.kind(), kind);
        let payload = record.encode().expect("encodes");
        let statement = StatementKind::Fleet(kind);
        assert_eq!(payload.len(), statement.max_payload_bytes(), "{kind:?}");
        assert_eq!(
            FleetRecord::decode(kind, &payload, &fleet.identity()),
            Ok(record)
        );
        let bytes = Statement::sign(keys, statement, 1, place, &payload).expect("fits");
        assert_eq!(
            Statement::open(&bytes, place, |_| Some(keys.signing_public_key()))
                .expect("reads")
                .payload(),
            payload
        );
        let mut over = payload;
        over.push(0);
        assert_eq!(
            Statement::sign(keys, statement, 1, place, &over),
            Err(StatementError::TooLarge),
            "{kind:?}"
        );
        let mut longer = bytes;
        longer.insert(longer.len() - SIGNATURE_BYTES, 0);
        assert_eq!(
            Statement::open(&longer, place, |_| Some(keys.signing_public_key())).err(),
            Some(StatementError::Malformed),
            "{kind:?}"
        );
    }
}

#[test]
fn the_accounts_records_signed_again_count_only_under_the_new_key() {
    let account = kat_account();
    let replaced = account.replaced().expect("rng");
    let (old, new) = (
        account.identity_public_key(),
        replaced.identity_public_key(),
    );
    let device = stand_in_device_id();
    let person = [0x5a; PERSON_ID_BYTES];
    let other = AccountKeys::generate().expect("rng").0.public_keys();
    let binding = EpochBinding {
        vault_id: VAULT,
        doc_id: VAULT_DOC,
        epoch: 3,
    };
    let account_records = [
        FleetRecord::Enrolment(
            DeviceEnrolment::sign(
                &account,
                &EnrolmentRequest::sign(
                    &DeviceKeys::generate().expect("rng"),
                    usable_ed25519(),
                    usable_ed25519(),
                ),
            )
            .expect("usable keys"),
        ),
        FleetRecord::Tombstone(Tombstone::sign(&account, &device)),
        FleetRecord::VaultEpoch(VaultEpoch::sign(
            &account,
            &VAULT,
            &VAULT_DOC,
            3,
            &KEYFILE_KEY,
            &[],
        )),
        FleetRecord::PersonPin(
            PersonPin::sign(&account, &person, &other, &device, 7).expect("usable keys"),
        ),
        FleetRecord::PersonRetired(PersonRetired::sign(&account, &person)),
        FleetRecord::PersonRemoved(PersonRemoved::sign(&account, &person)),
        friendship_link(&account, person, 2, b"ticket"),
        FleetRecord::CarriedMembers(
            CarriedMembers::sign(&account, &binding, [device]).expect("usable member"),
        ),
    ];
    for record in account_records {
        let again = record
            .signed_again(&replaced)
            .expect("signs")
            .expect("an account record");
        let bytes = again.encode().expect("encodes");
        let read = FleetRecord::decode(again.kind(), &bytes, &new).expect("the new key's");
        assert_eq!(read.slot(), record.slot());
        assert!(FleetRecord::decode(again.kind(), &bytes, &old).is_err());
    }
    // A device's own word, and a successor, aren't the account's to re-sign.
    assert_eq!(info(5).signed_again(&replaced), Ok(None));
    let successor = FleetSuccessor::sign(
        &account,
        &[1; 32],
        2,
        &FleetKey::generate().expect("rng"),
        &[3; 32],
    )
    .expect("signs");
    assert_eq!(
        FleetRecord::FleetSuccessor(successor).signed_again(&replaced),
        Ok(None)
    );
}

/// An epoch signed again by a replacement account carries the old one's
/// commitment and move proof byte for byte: the signer holds neither the
/// keyfile key nor the key the vault moved from, so it can only copy them,
/// and its holders still find the key they were sealed committed to, and
/// the move still proven.
#[test]
fn an_epoch_signed_again_keeps_its_commitment_and_proof_exactly() {
    let account = kat_account();
    let replaced = account.replaced().expect("rng");
    let from_key = [0x6b; KEYFILE_KEY_BYTES];
    let from = [left(&DOC, &from_key), left(&KAT_FROM_DOC, &[0x6c; 32])];
    for moved_from in [&from[..0], &from[..1], &from[..]] {
        let epoch = VaultEpoch::sign(&account, &VAULT, &VAULT_DOC, 3, &KEYFILE_KEY, moved_from);
        assert_eq!(epoch.moved_from().len(), moved_from.len());
        let again = epoch.signed_again(&replaced);
        assert_eq!(again.keyfile_commitment(), epoch.keyfile_commitment());
        assert_eq!(again.moved_from(), epoch.moved_from());
        assert!(again.commits_to(&KEYFILE_KEY));
        assert!(!again.commits_to(&from_key));
        let FleetRecord::VaultEpoch(read) = FleetRecord::decode(
            FleetKind::VaultEpoch,
            &FleetRecord::VaultEpoch(again).encode().expect("encodes"),
            &replaced.identity_public_key(),
        )
        .expect("the new key's") else {
            panic!("an epoch");
        };
        assert_eq!(read.keyfile_commitment(), epoch.keyfile_commitment());
        assert_eq!(read.moved_from(), epoch.moved_from());
        // The signed fields but the signature are the old epoch's, byte
        // for byte.
        let old_bytes = FleetRecord::VaultEpoch(epoch).encode().expect("encodes");
        let new_bytes = FleetRecord::VaultEpoch(read).encode().expect("encodes");
        let signed = old_bytes.len() - SIGNATURE_BYTES;
        assert_eq!(old_bytes.len(), new_bytes.len());
        assert_eq!(old_bytes[..signed], new_bytes[..signed]);
        assert_ne!(old_bytes[signed..], new_bytes[signed..]);
    }
}

#[test]
fn only_canonical_records_are_written_or_read() {
    let identity = kat_account().identity_public_key();
    let invalid = [
        info(0).clone_with_platform("MacOS"),
        info(0).clone_with_platform(""),
        info(0).clone_with_platform(&"a".repeat(record::MAX_PLATFORM_BYTES + 1)),
        FleetRecord::DeviceName(DeviceName {
            device_id: DeviceId::from_bytes([1; 32]),
            name: " padded ".to_owned(),
        }),
        FleetRecord::DeviceName(DeviceName {
            device_id: DeviceId::from_bytes([1; 32]),
            name: "\u{202e}reversed".to_owned(),
        }),
        FleetRecord::DeviceName(DeviceName {
            device_id: DeviceId::from_bytes([1; 32]),
            name: String::new(),
        }),
        FleetRecord::Holding(Holding {
            vault_id: VAULT,
            epoch: 1,
            doc_id: VAULT_DOC,
            has_secrets: false,
            own_head: None,
            peer_heads: vec![
                (DeviceId::from_bytes([2; 32]), [0; 32]),
                (DeviceId::from_bytes([1; 32]), [0; 32]),
            ],
            released: false,
        }),
        FleetRecord::Holding(Holding {
            vault_id: VAULT,
            epoch: 1,
            doc_id: VAULT_DOC,
            has_secrets: false,
            own_head: None,
            peer_heads: (0..=MAX_PEER_HEADS)
                .map(|i| {
                    (
                        DeviceId::from_bytes([u8::try_from(i).expect("small"); 32]),
                        [0; 32],
                    )
                })
                .collect(),
            released: false,
        }),
        FleetRecord::Setting(Setting {
            name: "x".to_owned(),
            value: vec![0; record::MAX_SETTING_VALUE_BYTES + 1],
        }),
    ];
    for record in invalid {
        assert_eq!(record.encode(), Err(RecordError::Invalid), "{record:?}");
    }
    // Read side: an unknown holding flag, a name that isn't as the
    // sanitiser leaves it, and peers out of order.
    let mut holding = FleetRecord::Holding(released_holding(false))
        .encode()
        .expect("encodes");
    holding[HOLDING_FLAGS] |= 0x80;
    assert_eq!(
        FleetRecord::decode(FleetKind::Holding, &holding, &identity),
        Err(RecordError::Malformed)
    );
    let mut padded = vec![1; 32];
    padded.extend_from_slice(&3u16.to_be_bytes());
    padded.extend_from_slice(b" a ");
    assert_eq!(
        FleetRecord::decode(FleetKind::DeviceName, &padded, &identity),
        Err(RecordError::Malformed)
    );
    let mut unordered = vec![0x7a; 16];
    unordered.extend_from_slice(&1u64.to_be_bytes());
    unordered.extend_from_slice(&VAULT_DOC);
    unordered.push(0);
    unordered.push(2);
    unordered.extend_from_slice(&[[2u8; 32], [0; 32], [1; 32], [0; 32]].concat());
    assert_eq!(
        FleetRecord::decode(FleetKind::Holding, &unordered, &identity),
        Err(RecordError::Malformed)
    );
}

/// Where a holding's flags byte sits: after the vault id, epoch and
/// document id.
const HOLDING_FLAGS: usize = 16 + 8 + 32;

/// A holding of the vault at epoch 1 that names nothing, `released` or not.
fn released_holding(released: bool) -> Holding {
    Holding {
        vault_id: VAULT,
        epoch: 1,
        doc_id: VAULT_DOC,
        has_secrets: false,
        own_head: None,
        peer_heads: vec![],
        released,
    }
}

#[test]
fn a_released_holding_names_nothing() {
    let identity = kat_account().identity_public_key();
    let released = FleetRecord::Holding(released_holding(true));
    let bytes = released.encode().expect("a released holding encodes");
    assert_eq!(
        FleetRecord::decode(FleetKind::Holding, &bytes, &identity),
        Ok(released)
    );
    // Written: one that still names its secrets, its own copy or a peer's.
    let naming = [
        Holding {
            has_secrets: true,
            ..released_holding(true)
        },
        Holding {
            own_head: Some([9; 32]),
            ..released_holding(true)
        },
        Holding {
            peer_heads: vec![(stand_in_device_id(), [0; 32])],
            ..released_holding(true)
        },
    ];
    for holding in naming {
        assert_eq!(
            FleetRecord::Holding(holding.clone()).encode(),
            Err(RecordError::Invalid),
            "{holding:?}"
        );
    }
    // Read: released (4) and holding secrets (1).
    let mut bytes = bytes;
    bytes[HOLDING_FLAGS] = 4 | 1;
    assert_eq!(
        FleetRecord::decode(FleetKind::Holding, &bytes, &identity),
        Err(RecordError::Malformed)
    );
}

trait WithPlatform {
    fn clone_with_platform(&self, platform: &str) -> FleetRecord;
}

impl WithPlatform for FleetRecord {
    fn clone_with_platform(&self, platform: &str) -> FleetRecord {
        let FleetRecord::DeviceInfo(info) = self else {
            unreachable!("only device info has a platform")
        };
        FleetRecord::DeviceInfo(DeviceInfo {
            platform: platform.to_owned(),
            ..info.clone()
        })
    }
}

#[test]
fn last_seen_is_due_hourly() {
    let hour = LAST_SEEN_INTERVAL_MICROS;
    assert!(last_seen_due(None, 0));
    assert!(!last_seen_due(Some(10), 10 + hour - 1));
    assert!(last_seen_due(Some(10), 10 + hour));
    assert!(last_seen_due(Some(10), 9));
}

#[test]
fn only_entries_small_enough_to_be_records_are_fetched() {
    assert!(fleet_entry_to_fetch(MAX_SEALED_BYTES as u64));
    assert!(!fleet_entry_to_fetch(MAX_SEALED_BYTES as u64 + 1));
}

/// The account-signed records' byte forms, recomputed independently from
/// the formats (Ed25519 signatures are deterministic).
#[test]
fn account_records_known_answer() {
    let account = kat_account();
    let device = kat_device_sync().device_id();
    let tombstone = FleetRecord::Tombstone(Tombstone::sign(&account, &device))
        .encode()
        .expect("encodes");
    assert_eq!(tombstone, unhex(KAT_TOMBSTONE));
    let epoch = FleetRecord::VaultEpoch(VaultEpoch::sign(
        &account,
        &VAULT,
        &VAULT_DOC,
        3,
        &KEYFILE_KEY,
        &[],
    ))
    .encode()
    .expect("encodes");
    assert_eq!(epoch, unhex(KAT_VAULT_EPOCH));
    let from = left(&KAT_FROM_DOC, &KAT_FROM_KEYFILE_KEY);
    let moved = VaultEpoch::sign(&account, &VAULT, &VAULT_DOC, 3, &KEYFILE_KEY, &[from]);
    let proof = moved.moved_from()[0];
    let committed = commitment(&KEYFILE_KEY, &VAULT, &VAULT_DOC, 3);
    let bytes = FleetRecord::VaultEpoch(moved).encode().expect("encodes");
    assert_eq!(bytes, unhex(KAT_MOVED_VAULT_EPOCH));
    let identity = account.public_keys().identity;
    let opened = VaultEpoch::open(&bytes, &identity).expect("opens");
    assert_eq!(opened.moved_from(), [proof]);
    assert!(opened.commits_to(&KEYFILE_KEY));
    assert!(!opened.commits_to(&KAT_FROM_KEYFILE_KEY));
    assert!(proof.proves(
        &MoveKey::of(&KAT_FROM_KEYFILE_KEY),
        &VAULT,
        &VAULT_DOC,
        3,
        &committed
    ));
    assert!(!proof.proves(
        &MoveKey::of(&KAT_FROM_KEYFILE_KEY),
        &VAULT,
        &[0xd3; 32],
        3,
        &committed
    ));
    // The account signs the commitment and the proof with the rest: a
    // different one fails it.
    for at in [VAULT_EPOCH_FLAG - 1, bytes.len() - SIGNATURE_BYTES - 1] {
        let mut forged = bytes.clone();
        forged[at] ^= 1;
        assert_eq!(
            VaultEpoch::open(&forged, &identity),
            Err(RecordError::NotAccountSigned),
            "byte {at}"
        );
    }
}

/// A move proof proves exactly its move, and only under the keyfile key of
/// the epoch the vault moved from: not under any other key (the account
/// identity key's holder has none of the vault's), and not for another
/// vault, new document or new epoch; and a proof claiming another document
/// to move from proves nothing either.
#[test]
fn a_rekey_proof_proves_only_its_move_under_the_old_epochs_key() {
    let from_key = KAT_FROM_KEYFILE_KEY;
    let proof = rekey_proof(
        &from_key,
        &VAULT,
        &KAT_FROM_DOC,
        &VAULT_DOC,
        3,
        &KEYFILE_KEY,
    );
    let committed = commitment(&KEYFILE_KEY, &VAULT, &VAULT_DOC, 3);
    assert!(proof.proves(&MoveKey::of(&from_key), &VAULT, &VAULT_DOC, 3, &committed));
    assert!(proof.claims_from(&KAT_FROM_DOC));
    assert!(!proof.claims_from(&VAULT_DOC));
    // The new epoch's own key, or any other, proves nothing.
    for key in [
        KEYFILE_KEY,
        [0; KEYFILE_KEY_BYTES],
        [0x6c; KEYFILE_KEY_BYTES],
    ] {
        assert!(!proof.proves(&MoveKey::of(&key), &VAULT, &VAULT_DOC, 3, &committed));
    }
    // Another vault, new document, new epoch or new keyfile.
    assert!(!proof.proves(
        &MoveKey::of(&from_key),
        &[0x7b; 16],
        &VAULT_DOC,
        3,
        &committed
    ));
    assert!(!proof.proves(&MoveKey::of(&from_key), &VAULT, &[0xd3; 32], 3, &committed));
    assert!(!proof.proves(&MoveKey::of(&from_key), &VAULT, &VAULT_DOC, 4, &committed));
    assert!(!proof.proves(&MoveKey::of(&from_key), &VAULT, &VAULT_DOC, 2, &committed));
    let other_key = commitment(&[0x6c; KEYFILE_KEY_BYTES], &VAULT, &VAULT_DOC, 3);
    assert!(!proof.proves(&MoveKey::of(&from_key), &VAULT, &VAULT_DOC, 3, &other_key));
    // The same MAC, claiming another document moved from.
    let other_doc = RekeyProof {
        from_doc: [0x98; 32],
        ..proof
    };
    assert!(!other_doc.proves(&MoveKey::of(&from_key), &VAULT, &VAULT_DOC, 3, &committed));
    // Made under another key, for the same move: proves only under that
    // key.
    let planted = rekey_proof(
        &KEYFILE_KEY,
        &VAULT,
        &KAT_FROM_DOC,
        &VAULT_DOC,
        3,
        &KEYFILE_KEY,
    );
    assert_ne!(planted.mac, proof.mac);
    assert!(!planted.proves(&MoveKey::of(&from_key), &VAULT, &VAULT_DOC, 3, &committed));
}

/// Whoever holds the account identity key can re-sign a moved epoch, but
/// not swap its commitment under the holder's proof: the proof vouches for
/// the keyfile the holder committed to, so an epoch committing to another
/// key, carrying the same proof, isn't proven to the vault's holders.
#[test]
fn a_moved_epoch_resigned_with_another_commitment_is_unproven() {
    let fleet = Fleet::new();
    let from = left(&KAT_FROM_DOC, &KAT_FROM_KEYFILE_KEY);
    let honest = VaultEpoch::sign(&fleet.account, &VAULT, &VAULT_DOC, 3, &KEYFILE_KEY, &[from]);
    let planted_key = [0x6c; KEYFILE_KEY_BYTES];
    let swapped = VaultEpoch::sign_committed(
        &fleet.account,
        &VAULT,
        &VAULT_DOC,
        3,
        &commitment(&planted_key, &VAULT, &VAULT_DOC, 3),
        honest.moved_from().to_vec(),
    );
    let read = |epoch: VaultEpoch| {
        let mut entries = fleet.enrolled();
        entries.push(fleet.own(&fleet.alice, 2, &FleetRecord::VaultEpoch(epoch)));
        fleet.read(entries).view.vaults.remove(0)
    };
    let (honest, swapped) = (read(honest), read(swapped));
    assert!(honest.move_proven_from(&KAT_FROM_DOC, &KAT_FROM_KEYFILE_KEY));
    assert!(swapped.claims_moved_from(&KAT_FROM_DOC));
    assert!(swapped.commits_to(&planted_key));
    assert!(!swapped.move_proven_from(&KAT_FROM_DOC, &KAT_FROM_KEYFILE_KEY));
}

/// A vault epoch's byte form is exact: a count of proofs that aren't there
/// or are too many, a moved epoch cut
/// short or padded, and the form from before epochs carried the count are
/// each refused unread.
#[test]
fn a_vault_epoch_not_in_its_exact_form_is_malformed() {
    let identity = kat_account().public_keys().identity;
    let first = unhex(KAT_VAULT_EPOCH);
    let moved = unhex(KAT_MOVED_VAULT_EPOCH);
    let mut unknown = first.clone();
    unknown[VAULT_EPOCH_FLAG] = 2;
    // More proofs than an epoch may carry, though all are there.
    let proof = &moved[VAULT_EPOCH_FLAG + 1..moved.len() - SIGNATURE_BYTES];
    let mut too_many = first[..=VAULT_EPOCH_FLAG].to_vec();
    too_many[VAULT_EPOCH_FLAG] = u8::try_from(MAX_MOVE_PROOFS + 1).expect("a small count");
    too_many.extend(proof.repeat(MAX_MOVE_PROOFS + 1));
    too_many.extend_from_slice(&first[VAULT_EPOCH_FLAG + 1..]);
    let mut padded = moved.clone();
    padded.push(0);
    let mut flagless = first.clone();
    flagless.remove(VAULT_EPOCH_FLAG);
    let cut = moved[..moved.len() - 1].to_vec();
    for bytes in [unknown, too_many, cut, padded, flagless] {
        assert_eq!(
            VaultEpoch::open(&bytes, &identity),
            Err(RecordError::Malformed)
        );
    }
}

/// Where a vault epoch's count of proofs sits: after the vault id, document,
/// epoch and keyfile commitment.
const VAULT_EPOCH_FLAG: usize = 16 + 32 + 8 + 32;

/// The document [`KAT_MOVED_VAULT_EPOCH`] moves from, at epoch 2, and that
/// epoch's keyfile key.
const KAT_FROM_DOC: [u8; 32] = [0x99; 32];
const KAT_FROM_KEYFILE_KEY: [u8; KEYFILE_KEY_BYTES] = [0x6b; KEYFILE_KEY_BYTES];
const KAT_MOVED_VAULT_EPOCH: &str = "7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7ad2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2000000000000000389148b4dc9e78983eb5d8857870df09663341b49de1fbf5811ec15b99c250b81019999999999999999999999999999999999999999999999999999999999999999197c8cc626066a3cbf255327f38e4bed987df259db3b09b75674370377c9c0381067137947bfe5341d5820f53fc14e9d19ac4397bd37c540abf2f402a06438bd8fada5bf789eccd4ee0db00c599b9a21087be4a269a1a83de8eb565415691303";

const KAT_TOMBSTONE: &str = "111bfd3a60882a68b35d9c58db91bfb30528639ae2fb6e757d703a470c1cb8f370681ca39f2b63a20151cd694305108f683d6ed67c9ede44a8f6a5573ce082cfc3f950b526d742dd03db8814021913c71664fbf7d33fc0388aaadcb3e8ea4908";
const KAT_VAULT_EPOCH: &str = "7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7ad2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2000000000000000389148b4dc9e78983eb5d8857870df09663341b49de1fbf5811ec15b99c250b810098b95e76c379c097ee3ed0ba440442e4bf58c9be9a60435910ba883f526bb609849481f59c6750e31b95ac193fbc77128d0dc8c6be9d7ef8655d8b9e12b09306";

#[test]
fn copies_of_the_accounts_records_are_kept_once_whoever_copies_them() {
    let fleet = Fleet::new();
    let tombstone = FleetRecord::Tombstone(Tombstone::sign(
        &fleet.account,
        &fleet.bob.enrolment.device_id(),
    ));
    let mut entries = fleet.enrolled();
    entries.push(fleet.own(&fleet.alice, 2, &tombstone));
    entries.push(fleet.own(&fleet.alice, 3, &fleet.epoch(1, VAULT_DOC)));
    let honest = fleet.read(entries.clone());
    // Anyone with the fleet key wraps the same records in statements of
    // throwaway keys, under authors of their own.
    for _ in 0..8 {
        let stranger = Fleet::device(&fleet.account);
        entries.push(fleet.entry(&stranger, usable_ed25519(), 1, &tombstone));
        entries.push(fleet.entry(&stranger, usable_ed25519(), 1, &fleet.epoch(1, VAULT_DOC)));
        entries.push(fleet.entry(
            &stranger,
            usable_ed25519(),
            1,
            &FleetRecord::Enrolment(fleet.alice.enrolment.clone()),
        ));
    }
    let copied = fleet.read(entries);
    assert_eq!(seen(&copied), seen(&honest));
    assert_eq!(copied.kept.len(), honest.kept.len());
    // A throwaway key's statement is no enrolled device's: undecided, so
    // it changes nothing.
    let mut expected = reasons(&honest);
    expected.extend([FleetRefused::Statement(StatementError::UnknownSigner); 24]);
    assert_eq!(reasons(&copied), expected);
}

#[test]
fn a_read_is_the_same_in_any_order_and_its_kept_entries_read_back_as_it() {
    let fleet = Fleet::new();
    let mut entries = fleet.enrolled();
    entries.push(fleet.own(&fleet.alice, 2, &info(5)));
    entries.push(fleet.own(&fleet.bob, 2, &name(&fleet.alice, "Kitchen")));
    entries.push(fleet.own(&fleet.alice, 3, &fleet.epoch(1, VAULT_DOC)));
    entries.push(fleet.own(&fleet.alice, 4, &fleet.epoch(2, [0xe2; 32])));
    entries.push(fleet.own(
        &fleet.bob,
        3,
        &FleetRecord::Setting(Setting {
            name: "retention".to_owned(),
            value: b"30d".to_vec(),
        }),
    ));
    let forwards = fleet.read(entries.clone());
    entries.reverse();
    let mut twice = entries.clone();
    twice.extend(entries.iter().cloned());
    let backwards = fleet.read(twice);
    assert_eq!(seen(&forwards), seen(&backwards));
    assert_eq!(forwards.kept, backwards.kept);
    let again = fleet.read(forwards.kept.clone());
    assert_eq!(seen(&again), seen(&forwards));
    assert_eq!(again.kept, forwards.kept);
}

#[test]
fn what_a_read_keeps_reads_back_on_its_own() {
    let fleet = Fleet::new();
    let keys = DeviceKeys::generate().expect("rng");
    let squatter = DeviceEnrolment::sign(
        &fleet.account,
        &EnrolmentRequest::sign(&keys, fleet.alice.enrolment.endpoint_id(), usable_ed25519()),
    )
    .expect("usable keys");
    let carol = Device {
        author: usable_ed25519(),
        enrolment: squatter.clone(),
        keys,
    };
    let mut entries = fleet.enrolled();
    entries.push(fleet.own(&carol, 1, &FleetRecord::Enrolment(squatter)));
    // Carol wraps the only copy of the vault's epoch. Her enrolment clashes
    // with alice's and nothing pinned wins, so both count for nothing but are
    // kept: her key is hers whatever her enrolment's standing, so her copy
    // counts, and opens again when the kept entries are read.
    entries.push(fleet.own(&carol, 2, &fleet.epoch(1, VAULT_DOC)));
    let read = fleet.read(entries.clone());
    assert_eq!(read.view.vaults.len(), 1);
    assert!(!reasons(&read).contains(&FleetRefused::Statement(StatementError::UnknownSigner)));
    // Neither clashing device is on the roster: carol is a key, not a member.
    assert_eq!(
        reasons(&read),
        [FleetRefused::Clashing, FleetRefused::Clashing]
    );
    assert_eq!(device_ids(&read), [fleet.bob.enrolment.device_id()]);
    assert_reads_back(&fleet, &read, &entries);

    // A reader that kept alice first: she wins, carol is beaten and isn't
    // kept, and nor is what only carol wrapped.
    let pinned = fleet.read(fleet.enrolled()).kept;
    let read = read_fleet(&fleet.anchor(), &fleet.key, &DOC, pinned, entries.clone());
    assert_eq!(read.view.vaults.len(), 0);
    let mut got = device_ids(&read);
    got.sort();
    let mut want = vec![
        fleet.alice.enrolment.device_id(),
        fleet.bob.enrolment.device_id(),
    ];
    want.sort();
    assert_eq!(got, want);
    assert!(read.kept.iter().all(|kept| kept.author != carol.author));
    assert_reads_back(&fleet, &read, &entries);
}

/// What `read` keeps, read back as its reader reads it (every kept enrolment
/// pinned), alone and with what it was read from fetched again, gives the
/// same view and keeps the same entries.
fn assert_reads_back(fleet: &Fleet, read: &FleetRead, fetched: &[FleetEntry]) {
    for again in [
        read_fleet(
            &fleet.anchor(),
            &fleet.key,
            &DOC,
            read.kept.clone(),
            Vec::new(),
        ),
        read_fleet(
            &fleet.anchor(),
            &fleet.key,
            &DOC,
            read.kept.clone(),
            fetched.to_vec(),
        ),
    ] {
        assert_eq!(seen(&again), seen(read));
        assert_eq!(again.kept, read.kept);
    }
}

/// A device enrolled under the account on `endpoint` and `author`.
fn device_on(fleet: &Fleet, endpoint: [u8; 32], author: [u8; 32]) -> Device {
    let keys = DeviceKeys::generate().expect("rng");
    let enrolment = DeviceEnrolment::sign(
        &fleet.account,
        &EnrolmentRequest::sign(&keys, endpoint, author),
    )
    .expect("usable keys");
    Device {
        keys,
        author,
        enrolment,
    }
}

#[test]
fn a_removed_devices_enrolment_doesnt_knock_out_a_current_one() {
    let fleet = Fleet::new();
    // A throwaway on alice's endpoint, removed, and an epoch only alice
    // wrapped. Nothing was kept: alice stays, and so does what she wrapped.
    let throwaway = device_on(
        &fleet,
        fleet.alice.enrolment.endpoint_id(),
        usable_ed25519(),
    );
    let mut entries = fleet.enrolled();
    entries.push(fleet.own(
        &throwaway,
        1,
        &FleetRecord::Enrolment(throwaway.enrolment.clone()),
    ));
    entries.push(fleet.own(
        &fleet.bob,
        2,
        &FleetRecord::Tombstone(Tombstone::sign(
            &fleet.account,
            &throwaway.enrolment.device_id(),
        )),
    ));
    entries.push(fleet.own(&fleet.alice, 2, &fleet.epoch(1, VAULT_DOC)));
    let read = fleet.read(entries.clone());
    let mut got = device_ids(&read);
    got.sort();
    let mut want = vec![
        fleet.alice.enrolment.device_id(),
        fleet.bob.enrolment.device_id(),
    ];
    want.sort();
    assert_eq!(got, want);
    assert_eq!(read.view.vaults.len(), 1);
    assert_eq!(read.view.removed, [throwaway.enrolment.device_id()]);
    assert_reads_back(&fleet, &read, &entries);
}

#[test]
fn a_device_on_a_removed_devices_ids_isnt_given_what_it_wrote() {
    let fleet = Fleet::new();
    // A device writes its word, then is removed; the account enrols another
    // on its endpoint and author, which writes its own.
    let removed = device_on(&fleet, usable_ed25519(), usable_ed25519());
    let after = device_on(&fleet, removed.enrolment.endpoint_id(), removed.author);
    let mut entries = fleet.enrolled();
    entries.push(fleet.own(
        &removed,
        1,
        &FleetRecord::Enrolment(removed.enrolment.clone()),
    ));
    entries.push(fleet.own(&removed, 2, &info(10)));
    entries.push(fleet.own(
        &fleet.bob,
        2,
        &FleetRecord::Tombstone(Tombstone::sign(
            &fleet.account,
            &removed.enrolment.device_id(),
        )),
    ));
    let read = fleet.read(entries.clone());
    assert!(
        read.refused
            .iter()
            .any(|r| r.reason == FleetRefused::Removed)
    );
    entries.push(fleet.own(&after, 1, &FleetRecord::Enrolment(after.enrolment.clone())));
    let read = fleet.read(entries.clone());
    let device = |id| {
        read.view
            .devices
            .iter()
            .find(|d| d.enrolment.device_id() == id)
    };
    assert!(device(removed.enrolment.device_id()).is_none());
    // The removed device's word, under the author they share, is still
    // the removed device's, and counts for nothing.
    assert_eq!(
        device(after.enrolment.device_id()).map(|d| d.info.clone()),
        Some(None)
    );
    entries.push(fleet.own(&after, 2, &info(20)));
    let read = fleet.read(entries.clone());
    assert_eq!(
        read.view
            .devices
            .iter()
            .find(|d| d.enrolment.device_id() == after.enrolment.device_id())
            .and_then(|d| d.info.as_ref())
            .map(|info| info.last_seen),
        Some(20)
    );
    assert_reads_back(&fleet, &read, &entries);
}

#[test]
fn one_beaten_elsewhere_settles_its_other_clash_in_the_same_read() {
    let fleet = Fleet::new();
    let pinned = fleet.read(fleet.enrolled()).kept;
    // `beaten` shares alice's endpoint (alice is pinned, so it loses) and
    // `other`'s author (nothing pinned there). What this read keeps of the
    // two is `other` alone, so `other` wins now, not on the next read.
    let shared_author = usable_ed25519();
    let beaten = device_on(&fleet, fleet.alice.enrolment.endpoint_id(), shared_author);
    let other = device_on(&fleet, usable_ed25519(), shared_author);
    let mut entries = fleet.enrolled();
    for device in [&beaten, &other] {
        entries.push(fleet.own(device, 1, &FleetRecord::Enrolment(device.enrolment.clone())));
    }
    let read = read_fleet(&fleet.anchor(), &fleet.key, &DOC, pinned, entries.clone());
    let mut got = device_ids(&read);
    got.sort();
    let mut want = vec![
        fleet.alice.enrolment.device_id(),
        fleet.bob.enrolment.device_id(),
        other.enrolment.device_id(),
    ];
    want.sort();
    assert_eq!(got, want);
    assert_reads_back(&fleet, &read, &entries);
}

/// A device on alice's endpoint, removed by a tombstone that a device on
/// bob's author id wraps, then wrapping an epoch. Both clash with the pinned
/// honest devices, so their enrolments give keys that nothing counting does.
fn squatter_removed_by_a_stranger(fleet: &Fleet) -> Vec<FleetEntry> {
    let device = |endpoint, author| {
        let keys = DeviceKeys::generate().expect("rng");
        let enrolment = DeviceEnrolment::sign(
            &fleet.account,
            &EnrolmentRequest::sign(&keys, endpoint, author),
        )
        .expect("usable keys");
        Device {
            keys,
            author,
            enrolment,
        }
    };
    let squatter = device(fleet.alice.enrolment.endpoint_id(), usable_ed25519());
    let stranger = device(usable_ed25519(), fleet.bob.author);
    let mut entries = fleet.enrolled();
    entries.push(fleet.own(
        &squatter,
        1,
        &FleetRecord::Enrolment(squatter.enrolment.clone()),
    ));
    entries.push(fleet.own(
        &stranger,
        1,
        &FleetRecord::Enrolment(stranger.enrolment.clone()),
    ));
    entries.push(fleet.own(
        &stranger,
        2,
        &FleetRecord::Tombstone(Tombstone::sign(
            &fleet.account,
            &squatter.enrolment.device_id(),
        )),
    ));
    entries.push(fleet.own(&squatter, 2, &fleet.epoch(1, VAULT_DOC)));
    entries
}

#[test]
fn a_record_nothing_counting_signed_for_takes_no_effect() {
    let fleet = Fleet::new();
    let pinned = fleet.read(fleet.enrolled()).kept;
    let read = read_fleet(
        &fleet.anchor(),
        &fleet.key,
        &DOC,
        pinned,
        squatter_removed_by_a_stranger(&fleet),
    );
    // The stranger's tombstone opens but nothing counting gives its key, so
    // it removes no one: the squatter only clashes, and the epoch it wrapped
    // doesn't count.
    assert!(read.view.removed.is_empty(), "{:?}", read.view.removed);
    assert_eq!(read.view.vaults.len(), 0);
    let mut got = reasons(&read);
    got.sort_by_key(|r| format!("{r:?}"));
    assert_eq!(
        got,
        [
            FleetRefused::Clashing,
            FleetRefused::Clashing,
            FleetRefused::Statement(StatementError::UnknownSigner),
            FleetRefused::Statement(StatementError::UnknownSigner),
        ]
    );
    let again = fleet.read(read.kept.clone());
    assert!(
        again
            .refused
            .iter()
            .all(|r| matches!(r.reason, FleetRefused::Removed | FleetRefused::Clashing)),
        "{:?}",
        again.refused
    );
    assert_eq!(device_ids(&again), device_ids(&read));
}

#[test]
fn an_enrolment_sharing_an_endpoint_clashes() {
    let fleet = Fleet::new();
    let carol = DeviceKeys::generate().expect("rng");
    let squatter = DeviceEnrolment::sign(
        &fleet.account,
        &EnrolmentRequest::sign(
            &carol,
            fleet.alice.enrolment.endpoint_id(),
            usable_ed25519(),
        ),
    )
    .expect("usable keys");
    let mut entries = fleet.enrolled();
    entries.push(fleet.own(&fleet.alice, 2, &FleetRecord::Enrolment(squatter)));
    let read = fleet.read(entries);
    assert_eq!(device_ids(&read), [fleet.bob.enrolment.device_id()]);
    assert_eq!(reasons(&read), [FleetRefused::Clashing; 2]);
}

#[test]
fn an_enrolment_on_a_removed_devices_author_counts_for_its_own_device() {
    let fleet = Fleet::new();
    let bob_removed = FleetRecord::Tombstone(Tombstone::sign(
        &fleet.account,
        &fleet.bob.enrolment.device_id(),
    ));
    // Carol, enrolled with the author Bob had: a removed device's enrolment
    // takes no part in clashes, so she counts; what Bob wrote stays his.
    let carol = DeviceKeys::generate().expect("rng");
    let on_bobs_author = DeviceEnrolment::sign(
        &fleet.account,
        &EnrolmentRequest::sign(&carol, usable_ed25519(), fleet.bob.author),
    )
    .expect("usable keys");
    let mut entries = fleet.enrolled();
    entries.push(fleet.own(&fleet.alice, 2, &bob_removed));
    entries.push(fleet.own(
        &fleet.alice,
        3,
        &FleetRecord::Enrolment(on_bobs_author.clone()),
    ));
    let read = fleet.read(entries.clone());
    assert_eq!(
        device_ids(&read),
        sorted(vec![
            fleet.alice.enrolment.device_id(),
            on_bobs_author.device_id()
        ])
    );
    assert_eq!(reasons(&read), [FleetRefused::Removed]);
    assert_reads_back(&fleet, &read, &entries);
}

#[test]
fn what_a_device_says_about_itself_is_only_its_own() {
    let fleet = Fleet::new();
    let mut entries = fleet.enrolled();
    entries.push(fleet.own(&fleet.alice, 2, &info(5)));
    let read = fleet.read(entries);
    for device in &read.view.devices {
        let expected = (device.enrolment == fleet.alice.enrolment).then_some(5);
        assert_eq!(device.info.as_ref().map(|i| i.last_seen), expected);
    }
}

#[test]
fn of_two_statements_at_one_sequence_the_greater_entry_is_kept() {
    let fleet = Fleet::new();
    // Two sealings of one statement differ only in their salts.
    let one = fleet.own(&fleet.alice, 2, &info(5));
    let other = fleet.own(&fleet.alice, 2, &info(5));
    assert_ne!(one, other);
    let greater = one.clone().max(other.clone());
    for order in [[one.clone(), other.clone()], [other, one]] {
        let mut entries = fleet.enrolled();
        entries.extend(order);
        let read = fleet.read(entries);
        assert!(read.kept.contains(&greater));
        assert_eq!(read.kept.len(), 3);
    }
}

#[test]
fn of_two_records_at_one_epoch_the_higher_document_counts() {
    // Which entry sorts first is chance: run enough fleets that a rule
    // ignoring the document fails.
    for _ in 0..FLEETS_AGAINST_CHANCE_ORDER {
        higher_document_counts_in(&Fleet::new());
    }
}

fn higher_document_counts_in(fleet: &Fleet) {
    let mut entries = fleet.enrolled();
    let higher = fleet.own(&fleet.alice, 2, &fleet.epoch(4, [0xe9; 32]));
    entries.push(fleet.own(&fleet.bob, 2, &fleet.epoch(4, [0xe1; 32])));
    entries.push(higher.clone());
    let read = fleet.read(entries);
    assert_eq!(read.view.vaults[0].doc_id, [0xe9; 32]);
    assert!(read.kept.contains(&higher));
    assert_eq!(read.kept.len(), 3);
}

#[test]
fn an_entry_too_large_to_be_a_record_is_refused_unopened() {
    let fleet = Fleet::new();
    let mut big = fleet.own(&fleet.alice, 2, &info(5));
    big.value.resize(MAX_SEALED_BYTES + 1, 0);
    let mut entries = fleet.enrolled();
    entries.push(big);
    assert_eq!(reasons(&fleet.read(entries)), [FleetRefused::TooLarge]);
}

#[test]
fn only_current_devices_are_shown_as_peers() {
    let fleet = Fleet::new();
    let bob = fleet.bob.enrolment.device_id();
    let stranger = stand_in_device_id();
    let holding = |peers: Vec<(DeviceId, HeadHash)>| {
        FleetRecord::Holding(Holding {
            vault_id: VAULT,
            epoch: 1,
            doc_id: VAULT_DOC,
            has_secrets: true,
            own_head: None,
            peer_heads: peers,
            released: false,
        })
    };
    let mut peers = vec![(bob, [1; 32]), (stranger, [2; 32])];
    peers.sort_unstable();
    let mut entries = fleet.enrolled();
    entries.push(fleet.own(&fleet.alice, 2, &fleet.epoch(1, VAULT_DOC)));
    entries.push(fleet.own(&fleet.alice, 3, &holding(peers)));
    let read = fleet.read(entries);
    let (_, shown) = &read.view.vaults[0].holdings[0];
    assert_eq!(shown.peer_heads, [(bob, [1; 32])]);
}

/// The People index: its records and the reader's rules for them.
mod people {
    use keys_pairing::hybrid::KEM_PUBLIC_BYTES;
    use keys_pairing::invite::INVITE_ID_BYTES;
    use keys_pairing::{AccountPublicKeys, DeviceSyncKeys, Invite, PairingAddress};

    use super::*;
    use crate::test_support::stored;

    const MUM: PersonId = [0x9e; 16];
    const TOMAS: PersonId = [0x7b; 16];
    const INVITE_ID: [u8; INVITE_ID_BYTES] = [0x1d; INVITE_ID_BYTES];
    const EXPIRES: u64 = 1_800_000_000;
    const RELAY: &str = "https://relay.example./";
    const VERIFIED_AT: u64 = 1_800_000_000_000_000;

    /// Another account's public keys, as a verification would give them.
    fn their_keys() -> AccountPublicKeys {
        let (theirs, _) = AccountKeys::generate().expect("rng");
        theirs.public_keys()
    }

    /// An invite from the account whose identity key is `identity_key`.
    fn invite(
        identity_key: [u8; keys_pairing::keys::SIGNING_PUBLIC_KEY_BYTES],
        endpoint: [u8; 32],
        invite_id: [u8; 16],
    ) -> Invite {
        Invite {
            inviter_identity: KeyId::of_signing_key(KeyRole::AccountIdentity, &identity_key),
            address: PairingAddress::new(endpoint, Some(RELAY.to_owned())).expect("relay"),
            invite_id,
            expires_at: EXPIRES,
            inviter_name: "Alice".to_owned(),
        }
    }

    /// `device`'s invite to `person`, as its book issued it.
    fn issued(fleet: &Fleet, device: &Device, person: PersonId) -> FleetRecord {
        FleetRecord::IssuedInvite(IssuedInvite {
            person_id: person,
            invite: invite(fleet.identity(), device.enrolment.endpoint_id(), INVITE_ID),
            opened_by: None,
        })
    }

    fn opened(record: FleetRecord, opener: [u8; 32]) -> FleetRecord {
        let FleetRecord::IssuedInvite(mut issued) = record else {
            panic!("an issued invite");
        };
        issued.opened_by = Some(opener);
        FleetRecord::IssuedInvite(issued)
    }

    fn received(person: PersonId, inviter: [u8; 32], knock: InviteKnock) -> FleetRecord {
        FleetRecord::ReceivedInvite(ReceivedInvite {
            person_id: person,
            invite: invite(inviter, usable_ed25519(), [0x2e; 16]),
            knock,
        })
    }

    fn pin(fleet: &Fleet, person: PersonId, keys: &AccountPublicKeys, at: u64) -> FleetRecord {
        FleetRecord::PersonPin(
            PersonPin::sign(
                &fleet.account,
                &person,
                keys,
                &fleet.alice.enrolment.device_id(),
                at,
            )
            .expect("usable keys"),
        )
    }

    fn retired(fleet: &Fleet, person: PersonId) -> FleetRecord {
        FleetRecord::PersonRetired(PersonRetired::sign(&fleet.account, &person))
    }

    fn removed(fleet: &Fleet, person: PersonId) -> FleetRecord {
        FleetRecord::PersonRemoved(PersonRemoved::sign(&fleet.account, &person))
    }

    fn person_name(person: PersonId, name: &str) -> FleetRecord {
        FleetRecord::PersonName(PersonName {
            person_id: person,
            name: name.to_owned(),
        })
    }

    fn state(read: &FleetRead, person: &PersonId) -> Option<PersonState> {
        read.view.people.person(person).map(|p| p.state.clone())
    }

    #[test]
    fn every_people_record_has_one_byte_form() {
        let fleet = Fleet::new();
        let identity = fleet.identity();
        let records = [
            pin(&fleet, MUM, &their_keys(), VERIFIED_AT),
            retired(&fleet, MUM),
            removed(&fleet, MUM),
            friendship_link(&fleet.account, MUM, 1, b"ticket"),
            person_name(MUM, "Mum"),
            issued(&fleet, &fleet.alice, MUM),
            opened(issued(&fleet, &fleet.alice, MUM), usable_ed25519()),
            received(MUM, their_keys().identity, InviteKnock::Unanswered),
            received(MUM, their_keys().identity, InviteKnock::Opened),
            received(MUM, their_keys().identity, InviteKnock::NotOutstanding),
        ];
        for record in records {
            let bytes = record.encode().expect("encodes");
            assert_eq!(
                FleetRecord::decode(record.kind(), &bytes, &identity),
                Ok(record.clone())
            );
            // Nothing left over, and nothing missing.
            let mut longer = bytes.clone();
            longer.push(0);
            assert_eq!(
                FleetRecord::decode(record.kind(), &longer, &identity),
                Err(RecordError::Malformed)
            );
            assert!(
                FleetRecord::decode(record.kind(), &bytes[..bytes.len() - 1], &identity).is_err()
            );
        }
    }

    #[test]
    fn an_invite_with_no_relay_and_no_name_has_its_own_form() {
        let fleet = Fleet::new();
        let mut record = issued(&fleet, &fleet.alice, MUM);
        if let FleetRecord::IssuedInvite(issued) = &mut record {
            issued.invite.address =
                PairingAddress::new(fleet.alice.enrolment.endpoint_id(), None).expect("address");
            issued.invite.inviter_name = String::new();
        }
        let bytes = record.encode().expect("encodes");
        assert_eq!(
            FleetRecord::decode(FleetKind::IssuedInvite, &bytes, &fleet.identity()),
            Ok(record)
        );
    }

    #[test]
    fn names_and_invites_are_written_only_in_their_canonical_form() {
        let fleet = Fleet::new();
        assert_eq!(person_name(MUM, "").encode(), Err(RecordError::Invalid));
        assert_eq!(
            person_name(MUM, " Mum\n").encode(),
            Err(RecordError::Invalid)
        );
        let mut record = issued(&fleet, &fleet.alice, MUM);
        if let FleetRecord::IssuedInvite(issued) = &mut record {
            issued.invite.inviter_name = "Alice\u{202e}".to_owned();
        }
        assert_eq!(record.encode(), Err(RecordError::Invalid));
    }

    #[test]
    fn a_pin_names_another_accounts_usable_keys() {
        let fleet = Fleet::new();
        let device = fleet.alice.enrolment.device_id();
        let mut cases = vec![(fleet.account.public_keys(), device)];
        let good = their_keys();
        for bad in [[0; 32], IDENTITY_POINT] {
            cases.push((
                AccountPublicKeys {
                    identity: bad,
                    ..good.clone()
                },
                device,
            ));
        }
        for (keys, verified_by) in cases {
            assert_eq!(
                PersonPin::sign(&fleet.account, &MUM, &keys, &verified_by, VERIFIED_AT),
                Err(RecordError::Invalid)
            );
        }
        // Any 32 bytes are an SLH-DSA recovery key, so none is refused as
        // unusable.
        for recovery in [[0; 32], IDENTITY_POINT] {
            let keys = AccountPublicKeys {
                recovery,
                ..good.clone()
            };
            assert!(PersonPin::sign(&fleet.account, &MUM, &keys, &device, VERIFIED_AT).is_ok());
        }
        // An encryption key that isn't a usable X-Wing key can't be held as
        // a key, so can't be pinned; one in a pin's bytes (here an ML-KEM
        // coefficient not reduced mod q, or a small-order X25519 half) is
        // refused as it is read.
        let bytes = pin(&fleet, MUM, &good, VERIFIED_AT)
            .encode()
            .expect("encodes");
        let encryption_at = PERSON_ID_BYTES + 2 * 32;
        let x25519_at = encryption_at + KEM_PUBLIC_BYTES - 32;
        let mut unreduced = bytes.clone();
        unreduced[encryption_at..encryption_at + 2].copy_from_slice(&[0xff, 0xff]);
        let mut small_order = bytes.clone();
        small_order[x25519_at..x25519_at + 32].fill(0);
        for bytes in [unreduced, small_order] {
            assert_eq!(
                FleetRecord::decode(FleetKind::PersonPin, &bytes, &fleet.identity()),
                Err(RecordError::Malformed)
            );
        }
    }

    #[test]
    fn people_records_signed_by_another_account_are_refused() {
        let fleet = Fleet::new();
        let other = Fleet::new();
        for record in [
            pin(&other, MUM, &their_keys(), VERIFIED_AT),
            retired(&other, MUM),
        ] {
            let bytes = record.encode().expect("encodes");
            assert_eq!(
                FleetRecord::decode(record.kind(), &bytes, &fleet.identity()),
                Err(RecordError::NotAccountSigned)
            );
        }
        // A pin of the account's own keys is no pin, whoever signed it.
        let mine = pin(&other, MUM, &fleet.account.public_keys(), VERIFIED_AT);
        let bytes = mine.encode().expect("encodes");
        assert_eq!(
            FleetRecord::decode(FleetKind::PersonPin, &bytes, &fleet.identity()),
            Err(RecordError::Malformed)
        );
    }

    #[test]
    fn an_invite_belongs_to_one_side_of_the_account() {
        let fleet = Fleet::new();
        // An issued invite naming another account isn't this account's.
        let theirs = FleetRecord::IssuedInvite(IssuedInvite {
            person_id: MUM,
            invite: invite(
                their_keys().identity,
                fleet.alice.enrolment.endpoint_id(),
                INVITE_ID,
            ),
            opened_by: None,
        });
        let bytes = theirs.encode().expect("encodes");
        assert_eq!(
            FleetRecord::decode(FleetKind::IssuedInvite, &bytes, &fleet.identity()),
            Err(RecordError::Malformed)
        );
        // A received invite from this account itself isn't one it receives.
        let bytes = received(MUM, fleet.identity(), InviteKnock::Opened)
            .encode()
            .expect("encodes");
        assert_eq!(
            FleetRecord::decode(FleetKind::ReceivedInvite, &bytes, &fleet.identity()),
            Err(RecordError::Malformed)
        );
    }

    #[test]
    fn people_records_known_answer() {
        let account = kat_account();
        let person = DeviceSyncKeys::from_stored(&stored(b'S', &[[0x66; 32], [0x88; 32]]))
            .expect("sync form");
        let recovery = DeviceSyncKeys::from_stored(&stored(b'S', &[[0x77; 32], [0x99; 32]]))
            .expect("sync form");
        let keys = AccountPublicKeys {
            identity: person.signing_public_key(),
            recovery: recovery.signing_public_key(),
            encryption: person.relay_public_key(),
        };
        let verifier = kat_device_sync().device_id();
        let pin = FleetRecord::PersonPin(
            PersonPin::sign(&account, &MUM, &keys, &verifier, VERIFIED_AT).expect("usable keys"),
        );
        assert_eq!(pin.encode().expect("encodes"), unhex(KAT_PERSON_PIN));
        let retired = FleetRecord::PersonRetired(PersonRetired::sign(&account, &MUM));
        assert_eq!(
            retired.encode().expect("encodes"),
            unhex(KAT_PERSON_RETIRED)
        );
    }

    const KAT_PERSON_PIN: &str = concat!(
        "9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e34b4d9043156cb6dcf0beb0a2949b755",
        "9c940d2bcb6dbe8c53a9b30278e3a746c853ad0f0cd2b619aea92ceec4fd56a2",
        "4d6499d584ce79257e45cfd8139b60a72da33b5de3c6399752125b67a820afa8",
        "682d518865eb1ac69cc4a35806711e86c1be942f046c09cca64fe97468a6614e",
        "7a651febf9776aa37a5c5a9e3bc721c4f6311ae5c21b82a86b9b792626950251",
        "6612f84549371b8fd0aa5eb0c512c730f440a4f3865e0109a7f68809f7470498",
        "b0b4cf63502a9c5e05348ebfc59604eb1f2ffca033dc6587380aef15a1469b30",
        "b90b467ce7b97c467e2b3c068f72bac99bb8acd802b898a342d7806e3b1d2f54",
        "3478c289c7255a5ebb34431b3324815463bb9b97bb0e27a63164e9451db93b6f",
        "a294aabc6cace68c1f3741c35061dab3c587b355f1c5426a783cfd54c23a1358",
        "be92a272e78d5f1ccf7050abb2b1a9d6e305f063b871f1a80c61432c1c07a83b",
        "beef14a2742105fad53141da4c043266fd39986928233445c26f0c8574b46caa",
        "721b686919a8636b6a29c63e8753e9d14584e7215d365bfc6538015958023372",
        "f7f5638e254175a5ac74b0682f2a4ff7a451b8172fed36505d5786c7c7835849",
        "cc7ef3c687693239a4a61086678e17ad0fdb86527a6d9fa0850139927ad17874",
        "9702e772398d6535e4542d3f695503fb58d6a11b28f16295fc46bd958733329f",
        "d5db9c45c28f8f56bd6f892e0c9122be305b3ed52f6c7324dd046cb4f76bf603",
        "0fe123bc9789cd0a201e12265c8bf59925d67573e95a799aa5858269187142af",
        "631fc4f62d752b0366d07012d620a1861d839050f643c2868251406c59cae68e",
        "1609436f068f5e7b8924fb929e6a5d2c655ebe7b196156684a25b1b267218a20",
        "89fc319af02441aeb2a6c99ac049011620b4b6030613a9704447ba7748674cb4",
        "daa751e217d2f70a2501ad927807026494864968b79b7162979458b26d979747",
        "d5d30fc6d58fb0481ac40191c105913abb4108020829803045b29264706c7710",
        "3889594749556bc1f130f097a9fa3654de27aa2e2c76e7f30424c1637cc3916b",
        "42218a98b1bc543f9a224fb45ccdd4e050e1c901bff24a2ae8854be669c1d93c",
        "253c3e88189eb0411206f00a7dba6e22a967acb58bc2b36d98145565024fb276",
        "3e4b93465483bea814ac2401070c6bc166927898e76ae92023838370e35b5e70",
        "f9b935d95e865cb95754871e0124caf386480739617a43c056c38dea73446478",
        "82093a28cc2d2e157bf685ad7534bd7aaa084f6cb900fca5a1a3c8ba65834c23",
        "75cc42c9cc59b0c5db31c6f07321d90379e4a24a35435f298c378a8721724699",
        "d3c4add9028b2a99f61bc386450aacb1c1587077a782a33ffa62e6596c57b713",
        "e58529900bcd6915a973149bbda78be363347c354f6e29721029292ae10b0de4",
        "57c77ba1ccd58f908cc9c3e330922146229493415a6dde9ca44c9cc2f7772c43",
        "381c0cd5a11fd1000642973399c1af09c2773c6cef243ee7a52627868def169c",
        "0507b9881b9862c59b69fa59044a812ab51e4856a5d085ce51aba3193426146c",
        "3558122ad1131fac54c835352096d06a4df292dbf2194597756b50bea8218a32",
        "b81555fab74a925916b2099d791338232913db48410965cd4c0615757c0338a0",
        "11f15ecd05bf35253b07d7371b5a82fbf37e0ef697256146e8f649a44aabc1e8",
        "1adbfa304e119e37d8b5aeb04091615f7d6bd2d4e8eee83c32ea0c90f5cae1ca",
        "214b967b7b4fcca8d38b50884d94e2309ffae0a083a5c943c2504a7836402960",
        "69f347166b66c510133d22cfa963ea76111bfd3a60882a68b35d9c58db91bfb3",
        "0528639ae2fb6e757d703a470c1cb8f30006651728988000474d36f29b5ca5f4",
        "19b89cd418898ef742c340f1ee23af18d0a8358ab22742fb4efd04c7224c296a",
        "48493e7aeed1df59a219e4b4915060908b6fcd256e33860b",
    );
    const KAT_PERSON_RETIRED: &str = "9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e2d14c0c62bc2b3ffe6e810e1bb0be15b9c03f38de29227f9e1325b6f67a934642429a83ed15a705e4cc9012e3d458c73885ac0944a3a9fb78833a5aa7ff92204";

    #[test]
    fn an_issued_invite_is_invited_until_opened_and_restores_only_on_its_issuer() {
        let fleet = Fleet::new();
        let mut entries = fleet.enrolled();
        entries.push(fleet.own(&fleet.alice, 2, &issued(&fleet, &fleet.alice, MUM)));
        entries.push(fleet.own(&fleet.bob, 2, &person_name(MUM, "Mum")));
        let read = fleet.read(entries.clone());
        assert_eq!(reasons(&read), []);
        let person = read.view.people.person(&MUM).expect("Mum is a Person");
        assert_eq!(person.name.as_deref(), Some("Mum"));
        let PersonState::Invited(invites) = &person.state else {
            panic!("invited, got {:?}", person.state);
        };
        assert_eq!(invites.len(), 1);
        assert_eq!(invites[0].0, fleet.alice.enrolment.device_id());
        let alice = fleet.alice.enrolment.device_id();
        assert_eq!(
            read.view.people.invites_to_restore(&alice),
            [keys_pairing::InviteRecord {
                invite_id: INVITE_ID,
                expires_at: EXPIRES,
                opened_by: None,
            }]
        );
        assert_eq!(
            read.view
                .people
                .invites_to_restore(&fleet.bob.enrolment.device_id()),
            []
        );

        // The knock opens it, and the issuer records the opener over its
        // own record.
        let opener = usable_ed25519();
        entries.push(fleet.own(
            &fleet.alice,
            3,
            &opened(issued(&fleet, &fleet.alice, MUM), opener),
        ));
        let read = fleet.read(entries);
        assert!(matches!(
            state(&read, &MUM),
            Some(PersonState::AwaitingVerification(_))
        ));
        assert_eq!(
            read.view.people.invites_to_restore(&alice)[0].opened_by,
            Some(opener)
        );
        let (person, invite) = read
            .view
            .people
            .issued_invite(&alice, &INVITE_ID)
            .expect("Alice's live invite");
        assert_eq!((person.person_id, invite.opened_by), (MUM, Some(opener)));
        assert!(
            read.view
                .people
                .issued_invite(&fleet.bob.enrolment.device_id(), &INVITE_ID)
                .is_none()
        );
        // Read back from what was kept alone, it is the same.
        let again = fleet.read(read.kept.clone());
        assert_eq!(again.view.people, read.view.people);
    }

    #[test]
    fn a_second_invite_to_a_person_leaves_the_first_outstanding() {
        let fleet = Fleet::new();
        let alice = fleet.alice.enrolment.device_id();
        let second_id = [0x2f; INVITE_ID_BYTES];
        let FleetRecord::IssuedInvite(mut second) = issued(&fleet, &fleet.alice, MUM) else {
            panic!("an issued invite");
        };
        second.invite.invite_id = second_id;
        let mut entries = fleet.enrolled();
        entries.push(fleet.own(&fleet.alice, 2, &issued(&fleet, &fleet.alice, MUM)));
        entries.push(fleet.own(&fleet.alice, 3, &FleetRecord::IssuedInvite(second)));
        let read = fleet.read(entries);
        assert_eq!(reasons(&read), []);
        let restored: Vec<_> = read
            .view
            .people
            .invites_to_restore(&alice)
            .into_iter()
            .map(|record| record.invite_id)
            .collect();
        assert_eq!(restored, [INVITE_ID, second_id]);
        // An opening of the first is still the Person's.
        let (person, _) = read
            .view
            .people
            .issued_invite(&alice, &INVITE_ID)
            .expect("the first invite is still live");
        assert_eq!(person.person_id, MUM);
    }

    #[test]
    fn an_opener_that_is_no_usable_key_is_refused() {
        let fleet = Fleet::new();
        let unusable = [0; 32];
        assert_eq!(
            opened(issued(&fleet, &fleet.alice, MUM), unusable).encode(),
            Err(RecordError::Invalid)
        );
        let mut bytes = opened(issued(&fleet, &fleet.alice, MUM), usable_ed25519())
            .encode()
            .expect("a usable opener encodes");
        // The opener follows the Person id and the flags.
        bytes[PERSON_ID_BYTES + 1..PERSON_ID_BYTES + 1 + 32].copy_from_slice(&unusable);
        assert_eq!(
            FleetRecord::decode(FleetKind::IssuedInvite, &bytes, &fleet.identity()),
            Err(RecordError::Malformed)
        );
    }

    #[test]
    fn an_invite_endpoint_that_is_no_usable_key_is_refused() {
        let fleet = Fleet::new();
        let unusable = [0; 32];
        let junk = FleetRecord::ReceivedInvite(ReceivedInvite {
            person_id: MUM,
            invite: invite(usable_ed25519(), unusable, [0x2e; 16]),
            knock: InviteKnock::Opened,
        });
        assert_eq!(junk.encode(), Err(RecordError::Invalid));
        let mut bytes = received(MUM, usable_ed25519(), InviteKnock::Opened)
            .encode()
            .expect("a usable endpoint encodes");
        // The endpoint follows the Person id, the knock and the inviter.
        let endpoint = PERSON_ID_BYTES + 1 + 32;
        bytes[endpoint..endpoint + 32].copy_from_slice(&unusable);
        assert_eq!(
            FleetRecord::decode(FleetKind::ReceivedInvite, &bytes, &fleet.identity()),
            Err(RecordError::Malformed)
        );
    }

    #[test]
    fn an_invite_counts_only_from_its_issuer_and_its_issuers_endpoint() {
        let fleet = Fleet::new();
        let mut entries = fleet.enrolled();
        // Bob's record of an invite that names Alice's endpoint: Bob's book
        // doesn't hear that knock.
        entries.push(fleet.own(&fleet.bob, 2, &issued(&fleet, &fleet.alice, MUM)));
        // Alice's invite written under Bob's author.
        entries.push(fleet.entry(
            &fleet.alice,
            fleet.bob.author,
            2,
            &issued(&fleet, &fleet.alice, TOMAS),
        ));
        let read = fleet.read(entries);
        assert_eq!(
            reasons(&read),
            [FleetRefused::ForeignInvite, FleetRefused::Unbound]
        );
        assert_eq!(read.view.people.people, []);
    }

    #[test]
    fn a_removed_issuers_invites_go_with_it() {
        let fleet = Fleet::new();
        let mut entries = fleet.enrolled();
        entries.push(fleet.own(&fleet.bob, 2, &issued(&fleet, &fleet.bob, MUM)));
        entries.push(fleet.own(&fleet.alice, 2, &person_name(MUM, "Mum")));
        assert!(state(&fleet.read(entries.clone()), &MUM).is_some());
        let tombstone = FleetRecord::Tombstone(Tombstone::sign(
            &fleet.account,
            &fleet.bob.enrolment.device_id(),
        ));
        entries.push(fleet.own(&fleet.alice, 3, &tombstone));
        let read = fleet.read(entries);
        assert_eq!(read.view.people.people, [], "a name alone is no Person");
    }

    #[test]
    fn a_received_invite_is_they_invited_on_the_device_that_knocked() {
        let fleet = Fleet::new();
        let tomas = their_keys().identity;
        let mut entries = fleet.enrolled();
        entries.push(fleet.own(
            &fleet.bob,
            2,
            &received(TOMAS, tomas, InviteKnock::Unanswered),
        ));
        let read = fleet.read(entries.clone());
        let Some(PersonState::TheyInvited(invites)) = state(&read, &TOMAS) else {
            panic!("they invited");
        };
        assert_eq!(invites[0].0, fleet.bob.enrolment.device_id());
        assert_eq!(invites[0].1.knock, InviteKnock::Unanswered);
        entries.push(fleet.own(&fleet.bob, 3, &received(TOMAS, tomas, InviteKnock::Opened)));
        let read = fleet.read(entries);
        let Some(PersonState::TheyInvited(invites)) = state(&read, &TOMAS) else {
            panic!("they invited");
        };
        assert_eq!(invites[0].1.knock, InviteKnock::Opened);
        // An inbound invite issues nothing to restore.
        assert_eq!(
            read.view
                .people
                .invites_to_restore(&fleet.bob.enrolment.device_id()),
            []
        );
    }

    #[test]
    fn an_issued_invite_outranks_a_received_one_for_the_same_person() {
        let fleet = Fleet::new();
        let mut entries = fleet.enrolled();
        entries.push(fleet.own(
            &fleet.bob,
            2,
            &received(MUM, their_keys().identity, InviteKnock::Opened),
        ));
        entries.push(fleet.own(&fleet.alice, 2, &issued(&fleet, &fleet.alice, MUM)));
        assert!(matches!(
            state(&fleet.read(entries), &MUM),
            Some(PersonState::Invited(_))
        ));
    }

    #[test]
    fn a_pin_connects_and_leaves_the_invites_moot() {
        let fleet = Fleet::new();
        let keys = their_keys();
        let mut entries = fleet.enrolled();
        let invite = fleet.own(
            &fleet.alice,
            2,
            &opened(issued(&fleet, &fleet.alice, MUM), usable_ed25519()),
        );
        entries.push(invite.clone());
        entries.push(fleet.own(&fleet.bob, 2, &person_name(MUM, "Mum")));
        let before = fleet.read(entries.clone());
        // Verified from Bob, who pins her.
        entries.push(fleet.own(&fleet.bob, 3, &pin(&fleet, MUM, &keys, VERIFIED_AT)));
        let read = fleet.read(entries);
        let Some(PersonState::Connected(pinned)) = state(&read, &MUM) else {
            panic!("connected");
        };
        assert_eq!(*pinned.keys(), keys);
        assert_eq!(
            read.view
                .people
                .person(&MUM)
                .and_then(|p| p.name.clone())
                .as_deref(),
            Some("Mum")
        );
        assert_eq!(
            read.view.people.spent_invites,
            [SpentInvite {
                issued_by: fleet.alice.enrolment.device_id(),
                invite_id: INVITE_ID,
            }]
        );
        assert_eq!(
            read.view
                .people
                .invites_to_restore(&fleet.alice.enrolment.device_id()),
            []
        );
        assert_eq!(
            read.view
                .people
                .invites_to_retire(&fleet.alice.enrolment.device_id()),
            [INVITE_ID]
        );
        assert_eq!(
            read.view
                .people
                .invites_to_retire(&fleet.bob.enrolment.device_id()),
            [] as [[u8; INVITE_ID_BYTES]; 0]
        );
        // The invite is no longer kept; the pin and the name are.
        assert!(!read.kept.contains(&invite));
        assert_eq!(read.kept.len(), before.kept.len());
        // Read back from what was kept alone, Mum is the same; the spent
        // invite isn't listed, since it isn't kept (its issuer reads it from
        // its own entry in the document).
        let again = fleet.read(read.kept.clone());
        assert_eq!(again.view.people.people, read.view.people.people);
        assert_eq!(again.view.people.spent_invites, []);
    }

    #[test]
    fn a_retired_person_is_gone_and_leaves_the_retirement_and_the_name() {
        let fleet = Fleet::new();
        let mut entries = fleet.enrolled();
        let enrolled_kept = fleet.read(entries.clone()).kept.len();
        entries.push(fleet.own(&fleet.alice, 2, &issued(&fleet, &fleet.alice, MUM)));
        entries.push(fleet.own(&fleet.bob, 2, &person_name(MUM, "Mum")));
        // Cancelled from Bob.
        entries.push(fleet.own(&fleet.bob, 3, &retired(&fleet, MUM)));
        let read = fleet.read(entries.clone());
        assert_eq!(read.view.people.people, []);
        assert_eq!(read.view.people.spent_invites.len(), 1);
        assert_eq!(
            read.kept.len(),
            enrolled_kept + 2,
            "the invite is moot; the retirement and the name are kept"
        );
        // Final: Alice writing the invite again doesn't bring Mum back.
        entries.push(fleet.own(
            &fleet.alice,
            4,
            &opened(issued(&fleet, &fleet.alice, MUM), usable_ed25519()),
        ));
        entries.push(fleet.own(&fleet.alice, 5, &person_name(MUM, "Mum again")));
        let read = fleet.read(entries.into_iter().chain(read.kept));
        assert_eq!(read.view.people.people, []);
    }

    #[test]
    fn a_pin_after_a_retirement_keeps_the_name_kept_before_it() {
        let fleet = Fleet::new();
        let mut entries = fleet.enrolled();
        entries.push(fleet.own(&fleet.bob, 2, &person_name(MUM, "Mum")));
        entries.push(fleet.own(&fleet.bob, 3, &retired(&fleet, MUM)));
        // A reader sees the cancel first, and keeps what still counts.
        let first = fleet.read(entries);
        assert_eq!(first.view.people.people, []);
        // Then the pin from a verification racing the cancel arrives.
        let pinned = fleet.own(
            &fleet.alice,
            2,
            &pin(&fleet, MUM, &their_keys(), VERIFIED_AT),
        );
        let read = fleet.read(first.kept.into_iter().chain([pinned]));
        let [mum] = read.view.people.people.as_slice() else {
            panic!("Mum is connected: {:?}", read.view.people.people);
        };
        assert_eq!(mum.name.as_deref(), Some("Mum"));
        assert!(matches!(mum.state, PersonState::Connected(_)));
    }

    #[test]
    fn a_pin_outranks_a_retirement_whichever_came_first() {
        for retire_first in [true, false] {
            let fleet = Fleet::new();
            let mut entries = fleet.enrolled();
            let (retire_at, pin_at) = if retire_first { (2, 3) } else { (3, 2) };
            entries.push(fleet.own(&fleet.bob, retire_at, &retired(&fleet, MUM)));
            entries.push(fleet.own(
                &fleet.alice,
                pin_at,
                &pin(&fleet, MUM, &their_keys(), VERIFIED_AT),
            ));
            entries.push(fleet.own(&fleet.alice, 4, &person_name(MUM, "Mum")));
            let read = fleet.read(entries);
            assert!(matches!(
                state(&read, &MUM),
                Some(PersonState::Connected(_))
            ));
            assert_eq!(
                read.view
                    .people
                    .person(&MUM)
                    .and_then(|p| p.name.clone())
                    .as_deref(),
                Some("Mum"),
                "a retirement doesn't take a connected Person's name"
            );
        }
    }

    /// Ending a verified Person is for good: no pin of theirs, however late,
    /// brings them back, and nothing else of them is kept, their
    /// friendship's key least of all.
    #[test]
    fn a_removal_outranks_every_pin_and_leaves_only_itself() {
        let fleet = Fleet::new();
        let keys = their_keys();
        let mut entries = fleet.enrolled();
        entries.push(fleet.own(&fleet.alice, 2, &issued(&fleet, &fleet.alice, MUM)));
        entries.push(fleet.own(&fleet.alice, 3, &pin(&fleet, MUM, &keys, VERIFIED_AT)));
        entries.push(fleet.own(&fleet.alice, 4, &person_name(MUM, "Mum")));
        let link = friendship_link(&fleet.account, MUM, 0, b"ticket");
        entries.push(fleet.own(&fleet.alice, 5, &link));
        let before = fleet.read(entries.clone());
        assert!(matches!(
            state(&before, &MUM),
            Some(PersonState::Connected(_))
        ));

        let removal = fleet.own(&fleet.bob, 2, &removed(&fleet, MUM));
        entries.push(removal.clone());
        let read = fleet.read(entries.clone());
        assert_eq!(reasons(&read), []);
        assert_eq!(state(&read, &MUM), None);
        assert_eq!(read.view.people.people, []);
        assert_eq!(
            read.view
                .people
                .invites_to_retire(&fleet.alice.enrolment.device_id()),
            [INVITE_ID]
        );
        let kept_of_mum = |read: &FleetRead| {
            let slots = [
                pin(&fleet, MUM, &keys, VERIFIED_AT),
                person_name(MUM, "Mum"),
                link.clone(),
                issued(&fleet, &fleet.alice, MUM),
                removed(&fleet, MUM),
            ]
            .map(|record| fleet.key.entry_key(&record.slot()));
            slots.map(|key| read.kept.iter().any(|entry| entry.key == key))
        };
        assert_eq!(kept_of_mum(&before), [true, true, true, false, false]);
        assert_eq!(kept_of_mum(&read), [false, false, false, false, true]);

        // A device that hadn't seen it verifies her again, later.
        let late = fleet.own(&fleet.alice, 9, &pin(&fleet, MUM, &keys, u64::MAX));
        let again = fleet.read(read.kept.into_iter().chain([late]));
        assert_eq!(state(&again, &MUM), None);
        assert_eq!(
            again
                .view
                .account_records
                .iter()
                .filter(|record| matches!(record.kind(), FleetKind::PersonPin))
                .count(),
            0,
            "a device that moves the fleet document carries no pin of hers"
        );
        assert!(again.view.account_records.contains(&removed(&fleet, MUM)));
    }

    #[test]
    fn a_removal_names_the_current_devices_that_wrote_it() {
        let fleet = Fleet::new();
        let record = removed(&fleet, MUM);
        let mut entries = fleet.enrolled();
        assert_eq!(fleet.read(entries.clone()).view.people.removed, []);

        let mut writers = BTreeSet::new();
        for device in [&fleet.alice, &fleet.bob] {
            entries.push(fleet.own(device, 9, &record));
            writers.insert(device.enrolment.device_id());
            let read = fleet.read(entries.clone());
            let [mum] = &read.view.people.removed[..] else {
                panic!("one removal");
            };
            assert_eq!(FleetRecord::PersonRemoved(mum.removal), record);
            assert_eq!(mum.written_by, writers);
            assert!(read.view.people.is_removed(&MUM));
            // One copy is kept, which still says she is removed, and names
            // its own writer.
            let kept = fleet.read(read.kept).view.people.removed;
            assert_eq!(kept.len(), 1);
            assert_eq!(kept[0].removal, mum.removal);
            assert!(kept[0].written_by.is_subset(&writers));
            assert_eq!(kept[0].written_by.len(), 1);
        }
    }

    #[test]
    fn the_highest_epochs_link_counts_once_the_person_is_pinned() {
        for _ in 0..FLEETS_AGAINST_CHANCE_ORDER {
            let fleet = Fleet::new();
            let [first, second] =
                [0, 1].map(|epoch| friendship_link(&fleet.account, MUM, epoch, b"ticket"));
            let mut entries = fleet.enrolled();
            // The older link is written later, by a device that hadn't seen
            // the newer.
            entries.push(fleet.own(&fleet.alice, 2, &second));
            entries.push(fleet.own(&fleet.bob, 9, &first));
            let read = fleet.read(entries.clone());
            assert_eq!(read.view.people.people, [], "a link alone is no Person");

            let pinned = fleet.own(
                &fleet.alice,
                3,
                &pin(&fleet, MUM, &their_keys(), VERIFIED_AT),
            );
            let read = fleet.read(read.kept.into_iter().chain([pinned]));
            let mum = read.view.people.person(&MUM).expect("pinned");
            assert_eq!(
                mum.friendship.clone().map(FleetRecord::FriendshipLink),
                Some(second.clone())
            );
            let again = fleet.read(
                read.kept
                    .iter()
                    .cloned()
                    .chain([fleet.own(&fleet.bob, 9, &first)]),
            );
            assert_eq!(again.view.people, read.view.people);
            assert_eq!(again.kept, read.kept);
            let carried: Vec<_> = again
                .view
                .account_records
                .iter()
                .filter(|record| record.kind() == FleetKind::FriendshipLink)
                .collect();
            assert_eq!(carried, [&second], "a new fleet document carries it");
        }
    }

    #[test]
    fn of_two_pins_the_later_counts_and_a_reader_never_goes_back() {
        for _ in 0..FLEETS_AGAINST_CHANCE_ORDER {
            let fleet = Fleet::new();
            let (old, new) = (their_keys(), their_keys());
            let mut entries = fleet.enrolled();
            let first = fleet.own(&fleet.alice, 2, &pin(&fleet, MUM, &old, VERIFIED_AT));
            entries.push(first.clone());
            entries.push(fleet.own(&fleet.bob, 2, &pin(&fleet, MUM, &new, VERIFIED_AT + 1)));
            let read = fleet.read(entries.clone());
            let Some(PersonState::Connected(pinned)) = state(&read, &MUM) else {
                panic!("connected");
            };
            assert_eq!(*pinned.keys(), new);
            assert_eq!(
                read.kept.len(),
                fleet.read(fleet.enrolled()).kept.len() + 1,
                "one pin per Person is kept"
            );
            // The newer pin's entry is gone from the document; the older is
            // put back. The reader keeps the newer.
            let read = fleet.read(read.kept.into_iter().chain([first]));
            let Some(PersonState::Connected(pinned)) = state(&read, &MUM) else {
                panic!("connected");
            };
            assert_eq!(*pinned.keys(), new);
        }
    }

    #[test]
    fn copies_of_a_pin_and_a_retirement_are_kept_once() {
        let fleet = Fleet::new();
        let records = [
            pin(&fleet, MUM, &their_keys(), VERIFIED_AT),
            retired(&fleet, TOMAS),
        ];
        let mut entries = fleet.enrolled();
        for record in &records {
            entries.push(fleet.own(&fleet.alice, 2, record));
        }
        let honest = fleet.read(entries.clone());
        for _ in 0..4 {
            let copier = Fleet::device(&fleet.account);
            for record in &records {
                entries.push(fleet.entry(&copier, usable_ed25519(), 7, record));
            }
        }
        let copied = fleet.read(entries);
        assert_eq!(copied.view.people, honest.view.people);
        assert_eq!(copied.kept.len(), honest.kept.len());
    }

    #[test]
    fn the_latest_name_for_a_person_counts() {
        let fleet = Fleet::new();
        let mut entries = fleet.enrolled();
        entries.push(fleet.own(&fleet.alice, 2, &issued(&fleet, &fleet.alice, MUM)));
        entries.push(fleet.own(&fleet.alice, 3, &person_name(MUM, "Mum")));
        entries.push(fleet.own(&fleet.bob, 4, &person_name(MUM, "Mother")));
        let read = fleet.read(entries);
        assert_eq!(
            read.view
                .people
                .person(&MUM)
                .and_then(|p| p.name.clone())
                .as_deref(),
            Some("Mother")
        );
    }
}

mod vault_secrets {
    use keys_pairing::vault_seal::{SEALED_KEYFILE_KEY_BYTES, SEALED_OVERHEAD_BYTES};

    use super::*;
    use crate::fleet::secrets::layout::SEALED_TICKET_LENGTH_AT;

    /// A ticket's length for the tests that don't care.
    const TICKET_BYTES: usize = 200;
    /// The document the vault's second epoch syncs through.
    const NEXT_DOC: [u8; 32] = [0xd3; 32];

    /// The document each epoch of these tests syncs through.
    fn doc_at(epoch: u64) -> [u8; 32] {
        if epoch == 1 { VAULT_DOC } else { NEXT_DOC }
    }

    /// `member`'s secrets at `epoch`, with stand-in envelopes: the reader
    /// never opens them.
    fn secrets_for(member: &Device, epoch: u64) -> FleetRecord {
        secrets_of_ticket(member.enrolment.device_id(), epoch, TICKET_BYTES)
    }

    fn secrets_of_ticket(member: DeviceId, epoch: u64, ticket_bytes: usize) -> FleetRecord {
        FleetRecord::VaultSecrets(VaultSecrets::from_parts(
            VAULT,
            doc_at(epoch),
            member,
            epoch,
            &[0xab; SEALED_KEYFILE_KEY_BYTES],
            vec![0xcd; SEALED_OVERHEAD_BYTES + ticket_bytes],
        ))
    }

    fn holding(epoch: u64, has_secrets: bool) -> FleetRecord {
        holding_of(epoch, doc_at(epoch), has_secrets)
    }

    fn holding_of(epoch: u64, doc_id: [u8; 32], has_secrets: bool) -> FleetRecord {
        FleetRecord::Holding(Holding {
            vault_id: VAULT,
            epoch,
            doc_id,
            has_secrets,
            own_head: None,
            peer_heads: vec![],
            released: false,
        })
    }

    fn member_ids(read: &FleetRead) -> Vec<DeviceId> {
        read.view.vaults[0]
            .members
            .iter()
            .map(|member| member.device_id)
            .collect()
    }

    fn sealers(read: &FleetRead, member: &Device) -> Vec<DeviceId> {
        read.view.vaults[0]
            .members
            .iter()
            .find(|m| m.device_id == member.enrolment.device_id())
            .map(|m| m.sealed.iter().map(|(sealer, _)| *sealer).collect())
            .unwrap_or_default()
    }

    #[test]
    fn a_vault_secrets_record_round_trips_at_both_ticket_bounds() {
        let identity = kat_account().identity_public_key();
        for ticket in [1, MAX_VAULT_TICKET_BYTES] {
            let record = secrets_of_ticket(stand_in_device_id(), 4, ticket);
            let bytes = record.encode().expect("encodes");
            assert!(bytes.len() <= crate::statement::MAX_PAYLOAD_BYTES);
            assert_eq!(
                FleetRecord::decode(FleetKind::VaultSecrets, &bytes, &identity),
                Ok(record)
            );
        }
    }

    #[test]
    fn a_vault_secrets_record_is_written_and_read_only_in_its_canonical_form() {
        let identity = kat_account().identity_public_key();
        for ticket in [0, MAX_VAULT_TICKET_BYTES + 1] {
            assert_eq!(
                secrets_of_ticket(stand_in_device_id(), 1, ticket).encode(),
                Err(RecordError::Invalid),
                "a ticket of {ticket} bytes"
            );
        }
        // An empty ticket's envelope, written past the writer's check.
        let fixed = SEALED_TICKET_LENGTH_AT;
        let honest = secrets_of_ticket(stand_in_device_id(), 1, 1)
            .encode()
            .expect("encodes");
        assert!(FleetRecord::decode(FleetKind::VaultSecrets, &honest, &identity).is_ok());
        let mut empty = honest[..fixed].to_vec();
        empty.extend_from_slice(
            &u16::try_from(SEALED_OVERHEAD_BYTES)
                .expect("small")
                .to_be_bytes(),
        );
        empty.extend_from_slice(&[0xcd; SEALED_OVERHEAD_BYTES]);
        assert_eq!(
            FleetRecord::decode(FleetKind::VaultSecrets, &empty, &identity),
            Err(RecordError::Malformed)
        );
    }

    #[test]
    fn a_member_is_a_device_with_secrets_at_the_vaults_epoch() {
        let fleet = Fleet::new();
        let carol = Fleet::device(&fleet.account);
        let mut entries = fleet.enrolled();
        entries.push(fleet.own(&carol, 1, &FleetRecord::Enrolment(carol.enrolment.clone())));
        entries.push(fleet.own(&fleet.alice, 2, &fleet.epoch(1, VAULT_DOC)));
        entries.push(fleet.own(&fleet.alice, 3, &secrets_for(&fleet.alice, 1)));
        entries.push(fleet.own(&fleet.alice, 4, &secrets_for(&fleet.bob, 1)));
        let read = fleet.read(entries);
        assert!(read.refused.is_empty(), "{:?}", read.refused);
        assert_eq!(
            member_ids(&read),
            sorted(vec![
                fleet.alice.enrolment.device_id(),
                fleet.bob.enrolment.device_id()
            ])
        );
        let vault = &read.view.vaults[0];
        assert_eq!(
            vault.member_state(&carol.enrolment.device_id()),
            None,
            "a device written nothing is no member"
        );
        assert_eq!(
            vault.member_state(&fleet.bob.enrolment.device_id()),
            Some(MemberState::WaitingToSync)
        );
        assert_eq!(
            sealers(&read, &fleet.bob),
            [fleet.alice.enrolment.device_id()]
        );
    }

    #[test]
    fn a_members_state_follows_its_holding_at_the_current_epoch() {
        let fleet = Fleet::new();
        let bob = fleet.bob.enrolment.device_id();
        let base = {
            let mut entries = fleet.enrolled();
            entries.push(fleet.own(&fleet.alice, 2, &fleet.epoch(2, NEXT_DOC)));
            entries.push(fleet.own(&fleet.alice, 3, &secrets_for(&fleet.bob, 2)));
            entries
        };
        let state = |extra: Option<FleetRecord>| {
            let mut entries = base.clone();
            if let Some(record) = extra {
                entries.push(fleet.own(&fleet.bob, 5, &record));
            }
            fleet.read(entries).view.vaults[0].member_state(&bob)
        };
        assert_eq!(state(None), Some(MemberState::WaitingToSync));
        assert_eq!(
            state(Some(holding(1, true))),
            Some(MemberState::WaitingToSync),
            "a holding of an older epoch is a re-key not yet synced"
        );
        assert_eq!(
            state(Some(holding(2, false))),
            Some(MemberState::NeedsUnlock)
        );
        assert_eq!(state(Some(holding(2, true))), Some(MemberState::Ready));
        assert_eq!(
            state(Some(holding_of(2, VAULT_DOC, true))),
            Some(MemberState::WaitingToSync),
            "a holding of the epoch's number on another document is of another epoch"
        );
    }

    #[test]
    fn a_rekey_leaves_out_whoever_it_seals_nothing_for_and_older_secrets_are_not_kept() {
        let fleet = Fleet::new();
        let mut entries = fleet.enrolled();
        entries.push(fleet.own(&fleet.alice, 2, &fleet.epoch(1, VAULT_DOC)));
        entries.push(fleet.own(&fleet.alice, 3, &secrets_for(&fleet.alice, 1)));
        entries.push(fleet.own(&fleet.alice, 4, &secrets_for(&fleet.bob, 1)));
        let before = fleet.read(entries.clone());
        assert_eq!(member_ids(&before).len(), 2);

        // The re-key: a new epoch, and secrets for alice alone. Bob's old
        // secrets stay in the document (only their writer can replace them)
        // but open the old document, so they make nobody a member.
        entries.push(fleet.own(&fleet.alice, 5, &fleet.epoch(2, NEXT_DOC)));
        entries.push(fleet.own(&fleet.alice, 6, &secrets_for(&fleet.alice, 2)));
        let after = fleet.read(entries);
        assert_eq!(member_ids(&after), [fleet.alice.enrolment.device_id()]);
        let kept_secrets: Vec<FleetRecord> = after
            .kept
            .iter()
            .filter_map(|entry| record_of(&fleet, entry))
            .filter(|record| matches!(record, FleetRecord::VaultSecrets(_)))
            .collect();
        assert_eq!(kept_secrets, [secrets_for(&fleet.alice, 2)]);
        // And reading back what was kept gives the same members.
        assert_eq!(
            member_ids(&fleet.read(after.kept.clone())),
            member_ids(&after)
        );
    }

    /// The record an entry carries, opened as a reader would.
    fn record_of(fleet: &Fleet, entry: &FleetEntry) -> Option<FleetRecord> {
        let plaintext = fleet.key.open(&[&DOC, &entry.key], &entry.value)?;
        // These tests read back only their own devices' entries: the
        // signature isn't what is under test here.
        let statement = Statement::read(
            &plaintext,
            Placement {
                doc_id: &DOC,
                entry_key: &entry.key,
            },
        )
        .ok()?;
        let StatementKind::Fleet(kind) = statement.kind() else {
            return None;
        };
        FleetRecord::decode(kind, statement.claimed_payload(), &fleet.identity()).ok()
    }

    #[test]
    fn a_removed_devices_secrets_are_moot_and_a_removed_sealers_dont_count() {
        let fleet = Fleet::new();
        let bob = fleet.bob.enrolment.device_id();
        let mut entries = fleet.enrolled();
        entries.push(fleet.own(&fleet.alice, 2, &fleet.epoch(1, VAULT_DOC)));
        entries.push(fleet.own(&fleet.alice, 3, &secrets_for(&fleet.bob, 1)));
        entries.push(fleet.own(&fleet.bob, 4, &secrets_for(&fleet.alice, 1)));
        let tombstone = FleetRecord::Tombstone(Tombstone::sign(&fleet.account, &bob));
        entries.push(fleet.own(&fleet.alice, 5, &tombstone));
        let read = fleet.read(entries);
        assert!(member_ids(&read).is_empty(), "{:?}", member_ids(&read));
        assert_eq!(
            reasons(&read),
            [FleetRefused::Removed, FleetRefused::Removed]
        );
        assert!(
            read.kept
                .iter()
                .filter_map(|entry| record_of(&fleet, entry))
                .all(|record| !matches!(record, FleetRecord::VaultSecrets(_))),
            "secrets for a removed device are not kept"
        );
    }

    #[test]
    fn secrets_count_only_from_a_current_device_under_its_own_author() {
        let fleet = Fleet::new();
        let stranger = Fleet::new();
        let mut entries = fleet.enrolled();
        entries.push(fleet.own(&fleet.alice, 2, &fleet.epoch(1, VAULT_DOC)));
        entries.push(fleet.entry(
            &fleet.alice,
            fleet.bob.author,
            3,
            &secrets_for(&fleet.bob, 1),
        ));
        // Another account's device: no enrolment here gives its key.
        entries.push(fleet.own(&stranger.alice, 3, &secrets_for(&fleet.bob, 1)));
        let read = fleet.read(entries);
        assert_eq!(member_ids(&read), Vec::<DeviceId>::new());
        assert_eq!(
            reasons(&read),
            [
                FleetRefused::Statement(StatementError::UnknownSigner),
                FleetRefused::Unbound
            ]
        );
    }

    #[test]
    fn every_writers_secrets_for_a_member_are_listed() {
        let fleet = Fleet::new();
        let carol = Fleet::device(&fleet.account);
        let mut entries = fleet.enrolled();
        entries.push(fleet.own(&carol, 1, &FleetRecord::Enrolment(carol.enrolment.clone())));
        entries.push(fleet.own(&fleet.alice, 2, &fleet.epoch(1, VAULT_DOC)));
        entries.push(fleet.own(&fleet.alice, 3, &secrets_for(&carol, 1)));
        entries.push(fleet.own(&fleet.bob, 4, &secrets_for(&carol, 1)));
        let read = fleet.read(entries);
        assert_eq!(
            sealers(&read, &carol),
            sorted(vec![
                fleet.alice.enrolment.device_id(),
                fleet.bob.enrolment.device_id()
            ])
        );
    }

    #[test]
    fn secrets_ahead_of_the_epoch_a_reader_has_are_kept_until_it_arrives() {
        let fleet = Fleet::new();
        let mut entries = fleet.enrolled();
        entries.push(fleet.own(&fleet.alice, 2, &fleet.epoch(1, VAULT_DOC)));
        entries.push(fleet.own(&fleet.alice, 3, &secrets_for(&fleet.bob, 2)));
        let early = fleet.read(entries);
        assert_eq!(member_ids(&early), Vec::<DeviceId>::new());
        let mut later = early.kept.clone();
        later.push(fleet.own(&fleet.alice, 4, &fleet.epoch(2, NEXT_DOC)));
        assert_eq!(
            member_ids(&fleet.read(later)),
            [fleet.bob.enrolment.device_id()]
        );
    }

    mod sealed {
        use keys_pairing::vault_seal::{EpochPlace, SEALED_KEYFILE_KEY_BYTES, keyfile_commitment};

        use super::*;
        use crate::fleet::record::VAULT_ID_BYTES;
        use crate::fleet::secrets::layout::{
            DOC_ID_AT, EPOCH_AT, MEMBER_AT, SEALED_KEYFILE_KEY_AT as KEYFILE_AT,
            SEALED_TICKET_AT as TICKET_AT,
        };
        use crate::fleet::{EpochBinding, KeyfileKeyRefused, SealSecretsError};

        const TICKET: &[u8] = b"docaaaaticketforavaultdocument";
        /// A ticket that opens as well, but for another document.
        const OTHER_DOCUMENT_TICKET: &[u8] = b"docaaaaticketforanotherdocument";

        fn epoch(fleet: &Fleet, vault: &VaultId, doc: &[u8; 32], number: u64) -> VaultEpoch {
            VaultEpoch::sign(&fleet.account, vault, doc, number, &KEYFILE_KEY, &[])
        }

        fn sealed_for(fleet: &Fleet, member: &Device, ticket: &[u8]) -> VaultSecrets {
            sealed_by(fleet, &fleet.alice, member, ticket, &KEYFILE_KEY)
        }

        /// `sealer`'s record of `ticket` and `keyfile_key` for `member` at
        /// the vault's epoch 1, whether or not the account committed to
        /// that key there. Sealing checks the key only against the
        /// commitment it is handed, and anyone with a member's public keys
        /// can seal to it (base mode names no sender), so a device that
        /// hands it a commitment of its own, as a thief with a device's
        /// sync keys could, seals any key it likes.
        fn sealed_by(
            fleet: &Fleet,
            sealer: &Device,
            member: &Device,
            ticket: &[u8],
            keyfile_key: &[u8; KEYFILE_KEY_BYTES],
        ) -> VaultSecrets {
            let at = EpochBinding::from(&epoch(fleet, &VAULT, &VAULT_DOC, 1));
            let commitment = keyfile_commitment(
                keyfile_key,
                &EpochPlace {
                    vault_id: &at.vault_id,
                    epoch: at.epoch,
                    doc_id: &at.doc_id,
                },
            );
            VaultSecrets::seal(
                &sealer.enrolment.device_id(),
                &at,
                &commitment,
                &member.enrolment,
                ticket,
                keyfile_key,
                &[],
            )
            .expect("seals")
        }

        /// The document a ticket gives write access to, as the document
        /// layer would read these stand-ins.
        fn write_document(ticket: &[u8]) -> Option<[u8; 32]> {
            match ticket {
                TICKET => Some(VAULT_DOC),
                OTHER_DOCUMENT_TICKET => Some([0xd9; 32]),
                _ => None,
            }
        }

        /// What `member` opens of `secrets` at `at`, as sealed by `sealer`.
        fn opened(
            secrets: &VaultSecrets,
            member: &Device,
            sealer: &Device,
            at: &VaultEpoch,
        ) -> (Option<Vec<u8>>, Option<[u8; KEYFILE_KEY_BYTES]>) {
            let commitment = at.keyfile_commitment();
            let at = &EpochBinding::from(at);
            let sealer = sealer.enrolment.device_id();
            (
                secrets
                    .open_ticket(member.keys.sync_keys(), &sealer, at)
                    .map(|ticket| ticket.to_vec()),
                secrets
                    .open_keyfile_key(
                        &member.enrolment.device_id(),
                        member.keys.vault_key(),
                        &sealer,
                        at,
                        &commitment,
                    )
                    .map(|key| *key),
            )
        }

        fn bytes_of(secrets: &VaultSecrets) -> Vec<u8> {
            FleetRecord::VaultSecrets(secrets.clone())
                .encode()
                .expect("encodes")
        }

        fn record_of(fleet: &Fleet, bytes: &[u8]) -> VaultSecrets {
            match FleetRecord::decode(FleetKind::VaultSecrets, bytes, &fleet.identity()) {
                Ok(FleetRecord::VaultSecrets(secrets)) => secrets,
                other => panic!("not a vault secrets record: {other:?}"),
            }
        }

        /// The envelopes bind the sealer's device id, the only sealer
        /// binding base mode leaves: another enrolment naming Alice's relay
        /// and vault keys under a signing key of its own can write Alice's
        /// envelopes into a record of its own, but they don't open as from
        /// it.
        #[test]
        fn secrets_open_only_under_the_sealer_id_they_were_sealed_for() {
            let fleet = Fleet::new();
            let at = epoch(&fleet, &VAULT, &VAULT_DOC, 1);
            let secrets = sealed_for(&fleet, &fleet.bob, TICKET);
            let alice = fleet.alice.keys.public_keys();
            let copier_keys = DeviceKeys::generate().expect("rng");
            let copier = DeviceEnrolment::sign(
                &fleet.account,
                &EnrolmentRequest::signed_by(
                    copier_keys.sync_keys(),
                    DevicePublicKeys {
                        signing: copier_keys.public_keys().signing,
                        relay: alice.relay,
                        vault: alice.vault,
                    },
                    usable_ed25519(),
                    usable_ed25519(),
                ),
            )
            .expect("usable keys")
            .device_id();
            let binding = EpochBinding::from(&at);
            assert!(
                secrets
                    .open_ticket(fleet.bob.keys.sync_keys(), &copier, &binding)
                    .is_none()
            );
            assert!(
                secrets
                    .open_keyfile_key(
                        &fleet.bob.enrolment.device_id(),
                        fleet.bob.keys.vault_key(),
                        &copier,
                        &binding,
                        &at.keyfile_commitment(),
                    )
                    .is_none()
            );
            assert_eq!(
                opened(&secrets, &fleet.bob, &fleet.alice, &at),
                (Some(TICKET.to_vec()), Some(KEYFILE_KEY))
            );
        }

        /// A keyfile key the epoch doesn't commit to is never sealed: not
        /// another key, and not this key against another epoch's
        /// commitment. And one sealed anyway, under a commitment the
        /// sealer made up, is dropped as it is opened, though its ticket
        /// still opens.
        #[test]
        fn a_keyfile_key_the_epoch_doesnt_commit_to_is_refused_at_seal_and_dropped_at_open() {
            const OTHER_KEY: [u8; KEYFILE_KEY_BYTES] = [0x6b; KEYFILE_KEY_BYTES];
            let fleet = Fleet::new();
            let at = epoch(&fleet, &VAULT, &VAULT_DOC, 1);
            let later = epoch(&fleet, &VAULT, &VAULT_DOC, 2);
            for (key, commitment) in [
                (OTHER_KEY, at.keyfile_commitment()),
                (KEYFILE_KEY, later.keyfile_commitment()),
            ] {
                assert_eq!(
                    VaultSecrets::seal(
                        &fleet.alice.enrolment.device_id(),
                        &(&at).into(),
                        &commitment,
                        &fleet.bob.enrolment,
                        TICKET,
                        &key,
                        &[],
                    ),
                    Err(SealSecretsError::NotCommitted)
                );
            }
            let planted = sealed_by(&fleet, &fleet.alice, &fleet.bob, TICKET, &OTHER_KEY);
            assert_eq!(
                opened(&planted, &fleet.bob, &fleet.alice, &at),
                (Some(TICKET.to_vec()), None)
            );
            assert!(
                planted
                    .open_keyfile_key(
                        &fleet.bob.enrolment.device_id(),
                        fleet.bob.keys.vault_key(),
                        &fleet.alice.enrolment.device_id(),
                        &(&at).into(),
                        &later.keyfile_commitment(),
                    )
                    .is_none()
            );
        }

        #[test]
        fn a_member_opens_its_secrets_after_a_write_and_a_read() {
            let fleet = Fleet::new();
            let at = epoch(&fleet, &VAULT, &VAULT_DOC, 1);
            let secrets = record_of(&fleet, &bytes_of(&sealed_for(&fleet, &fleet.bob, TICKET)));
            assert_eq!(secrets.member(), fleet.bob.enrolment.device_id());
            assert_eq!(
                opened(&secrets, &fleet.bob, &fleet.alice, &at),
                (Some(TICKET.to_vec()), Some(KEYFILE_KEY))
            );
        }

        #[test]
        fn another_device_opens_nothing_of_a_members_record() {
            let fleet = Fleet::new();
            let carol = Fleet::device(&fleet.account);
            let at = epoch(&fleet, &VAULT, &VAULT_DOC, 1);
            let secrets = sealed_for(&fleet, &fleet.bob, TICKET);
            assert_eq!(opened(&secrets, &carol, &fleet.alice, &at), (None, None));
            // Bob's record rewritten to name Carol, as a device holding the
            // fleet key and a device key of the account could write it.
            let mut bytes = bytes_of(&secrets);
            bytes[MEMBER_AT..EPOCH_AT].copy_from_slice(carol.enrolment.device_id().as_bytes());
            let renamed = record_of(&fleet, &bytes);
            assert_eq!(opened(&renamed, &carol, &fleet.alice, &at), (None, None));
            assert_eq!(
                opened(&renamed, &fleet.bob, &fleet.alice, &at),
                (None, None)
            );
        }

        #[test]
        fn a_record_opens_only_as_from_the_device_that_sealed_it() {
            let fleet = Fleet::new();
            let at = epoch(&fleet, &VAULT, &VAULT_DOC, 1);
            let secrets = sealed_for(&fleet, &fleet.bob, TICKET);
            assert_eq!(opened(&secrets, &fleet.bob, &fleet.bob, &at), (None, None));
            let carol = Fleet::device(&fleet.account);
            assert_eq!(opened(&secrets, &fleet.bob, &carol, &at), (None, None));
        }

        #[test]
        fn a_record_moved_to_another_epoch_vault_or_document_opens_nothing() {
            let fleet = Fleet::new();
            let secrets = sealed_for(&fleet, &fleet.bob, TICKET);
            let other_vault = [0x7b; VAULT_ID_BYTES];
            // Opened as is, at an epoch it wasn't sealed at: refused before
            // anything is opened.
            for at in [
                epoch(&fleet, &VAULT, &VAULT_DOC, 2),
                epoch(&fleet, &other_vault, &VAULT_DOC, 1),
            ] {
                assert_eq!(
                    opened(&secrets, &fleet.bob, &fleet.alice, &at),
                    (None, None)
                );
            }
            // The same vault and epoch number, through another document.
            let other_doc = epoch(&fleet, &VAULT, &[0xd9; 32], 1);
            assert_eq!(
                opened(&secrets, &fleet.bob, &fleet.alice, &other_doc),
                (None, None)
            );
            // Rewritten to the other epoch or vault, and opened there: the
            // envelopes still bind where they were sealed.
            let mut later = bytes_of(&secrets);
            later[EPOCH_AT..KEYFILE_AT].copy_from_slice(&2u64.to_be_bytes());
            let mut elsewhere = bytes_of(&secrets);
            elsewhere[..DOC_ID_AT].copy_from_slice(&other_vault);
            let mut through_another = bytes_of(&secrets);
            through_another[DOC_ID_AT..MEMBER_AT].copy_from_slice(&[0xd9; 32]);
            for (bytes, at) in [
                (later, epoch(&fleet, &VAULT, &VAULT_DOC, 2)),
                (elsewhere, epoch(&fleet, &other_vault, &VAULT_DOC, 1)),
                (through_another, other_doc),
            ] {
                let moved = record_of(&fleet, &bytes);
                assert_eq!(opened(&moved, &fleet.bob, &fleet.alice, &at), (None, None));
            }
        }

        #[test]
        fn the_two_envelopes_swapped_open_nothing() {
            let fleet = Fleet::new();
            let at = epoch(&fleet, &VAULT, &VAULT_DOC, 1);
            // A ticket as long as a keyfile key, so the envelopes are the same
            // length and can trade places.
            let ticket = [b'k'; KEYFILE_KEY_BYTES];
            let mut bytes = bytes_of(&sealed_for(&fleet, &fleet.bob, &ticket));
            let keyfile = bytes[KEYFILE_AT..KEYFILE_AT + SEALED_KEYFILE_KEY_BYTES].to_vec();
            let sealed_ticket = bytes[TICKET_AT..].to_vec();
            assert_eq!(keyfile.len(), sealed_ticket.len());
            bytes[KEYFILE_AT..KEYFILE_AT + SEALED_KEYFILE_KEY_BYTES]
                .copy_from_slice(&sealed_ticket);
            bytes[TICKET_AT..].copy_from_slice(&keyfile);
            let swapped = record_of(&fleet, &bytes);
            assert_eq!(
                opened(&swapped, &fleet.bob, &fleet.alice, &at),
                (None, None)
            );
        }

        #[test]
        fn only_a_document_ticket_that_fits_is_sealed() {
            let fleet = Fleet::new();
            let at = epoch(&fleet, &VAULT, &VAULT_DOC, 1);
            let longest = vec![b't'; MAX_VAULT_TICKET_BYTES];
            let longest_record = sealed_for(&fleet, &fleet.bob, &longest);
            assert!(bytes_of(&longest_record).len() <= crate::statement::MAX_PAYLOAD_BYTES);
            for ticket in [
                &b""[..],
                &[b't'; MAX_VAULT_TICKET_BYTES + 1][..],
                b"not\na ticket",
            ] {
                assert_eq!(
                    VaultSecrets::seal(
                        &fleet.alice.enrolment.device_id(),
                        &(&at).into(),
                        &at.keyfile_commitment(),
                        &fleet.bob.enrolment,
                        ticket,
                        &KEYFILE_KEY,
                        &[],
                    ),
                    Err(SealSecretsError::Ticket),
                    "{ticket:?}"
                );
            }
        }

        #[test]
        fn a_member_opens_its_secrets_from_a_read_and_a_bad_sealer_hides_nothing() {
            let fleet = Fleet::new();
            let carol = Fleet::device(&fleet.account);
            let mut entries = fleet.enrolled();
            entries.push(fleet.own(&carol, 1, &FleetRecord::Enrolment(carol.enrolment.clone())));
            entries.push(fleet.own(&fleet.alice, 2, &fleet.epoch(1, VAULT_DOC)));
            // Carol writes Bob a record that opens as nothing; Alice writes
            // the real one.
            entries.push(fleet.own(&carol, 3, &secrets_for(&fleet.bob, 1)));
            let alices = sealed_for(&fleet, &fleet.bob, TICKET);
            entries.push(fleet.own(&fleet.alice, 4, &FleetRecord::VaultSecrets(alices)));
            let read = fleet.read(entries);
            let devices = &read.view.devices;
            let vault = &read.view.vaults[0];
            assert_eq!(sealers(&read, &fleet.bob).len(), 2);
            let ticket = vault.open_ticket(devices, fleet.bob.keys.sync_keys(), write_document);
            assert_eq!(ticket.as_deref().map(Vec::as_slice), Some(TICKET));
            let bob = fleet.bob.enrolment.device_id();
            let key = vault.open_keyfile_key(devices, &bob, fleet.bob.keys.vault_key());
            assert_eq!(key.as_deref(), Ok(&KEYFILE_KEY));
            // A non-member opens nothing.
            assert!(
                vault
                    .open_ticket(devices, carol.keys.sync_keys(), write_document)
                    .is_none()
            );
            let carol_id = carol.enrolment.device_id();
            assert_eq!(
                vault
                    .open_keyfile_key(devices, &carol_id, carol.keys.vault_key())
                    .map(|key| *key),
                Err(KeyfileKeyRefused::NothingOpens)
            );
        }

        #[test]
        fn a_record_re_signed_by_a_device_sharing_the_sealers_vault_key_opens_nothing() {
            let fleet = Fleet::new();
            // A device enrolled under Alice's relay and vault keys, with a
            // signing key of its own: the account signs what it's given.
            let alice = fleet.alice.keys.public_keys();
            let keys = DeviceKeys::generate().expect("rng");
            let author = usable_ed25519();
            let enrolment = DeviceEnrolment::sign(
                &fleet.account,
                &EnrolmentRequest::signed_by(
                    keys.sync_keys(),
                    DevicePublicKeys {
                        signing: keys.public_keys().signing,
                        relay: alice.relay,
                        vault: alice.vault,
                    },
                    usable_ed25519(),
                    author,
                ),
            )
            .expect("usable keys");
            let copier = Device {
                keys,
                author,
                enrolment,
            };
            let mut entries = fleet.enrolled();
            entries.push(fleet.own(
                &copier,
                1,
                &FleetRecord::Enrolment(copier.enrolment.clone()),
            ));
            entries.push(fleet.own(&fleet.alice, 2, &fleet.epoch(1, VAULT_DOC)));
            // Alice's genuine record for Bob, written as the copier's own.
            let alices = sealed_for(&fleet, &fleet.bob, TICKET);
            entries.push(fleet.own(&copier, 3, &FleetRecord::VaultSecrets(alices.clone())));
            let read = fleet.read(entries.clone());
            assert_eq!(sealers(&read, &fleet.bob), [copier.enrolment.device_id()]);
            let devices = &read.view.devices;
            let vault = &read.view.vaults[0];
            assert!(
                vault
                    .open_ticket(devices, fleet.bob.keys.sync_keys(), write_document)
                    .is_none()
            );
            let bob = fleet.bob.enrolment.device_id();
            assert_eq!(
                vault
                    .open_keyfile_key(devices, &bob, fleet.bob.keys.vault_key())
                    .map(|key| *key),
                Err(KeyfileKeyRefused::NothingOpens)
            );
            // The same record, written by Alice herself, opens.
            entries.push(fleet.own(&fleet.alice, 4, &FleetRecord::VaultSecrets(alices)));
            let read = fleet.read(entries);
            let vault = &read.view.vaults[0];
            let devices = &read.view.devices;
            let mut both = vec![
                copier.enrolment.device_id(),
                fleet.alice.enrolment.device_id(),
            ];
            both.sort_unstable();
            assert_eq!(sealers(&read, &fleet.bob), both);
            let ticket = vault.open_ticket(devices, fleet.bob.keys.sync_keys(), write_document);
            assert_eq!(ticket.as_deref().map(Vec::as_slice), Some(TICKET));
            assert_eq!(
                vault
                    .open_keyfile_key(devices, &bob, fleet.bob.keys.vault_key())
                    .map(|key| *key),
                Ok(KEYFILE_KEY)
            );
        }

        /// A read of a vault whose secrets for Bob at epoch 1 Alice and
        /// Carol, both current devices, have each sealed.
        fn sealed_by_alice_and_carol(
            fleet: &Fleet,
            carol: &Device,
            carols: VaultSecrets,
        ) -> FleetRead {
            let mut entries = fleet.enrolled();
            entries.push(fleet.own(carol, 1, &FleetRecord::Enrolment(carol.enrolment.clone())));
            entries.push(fleet.own(&fleet.alice, 2, &fleet.epoch(1, VAULT_DOC)));
            entries.push(fleet.own(carol, 3, &FleetRecord::VaultSecrets(carols)));
            let alices = sealed_for(fleet, &fleet.bob, TICKET);
            entries.push(fleet.own(&fleet.alice, 4, &FleetRecord::VaultSecrets(alices)));
            fleet.read(entries)
        }

        #[test]
        fn a_ticket_that_opens_for_another_document_is_not_taken() {
            // Whichever of the two sorts first, Bob takes Alice's ticket,
            // for the epoch's document, and never Carol's.
            for _ in 0..FLEETS_AGAINST_CHANCE_ORDER {
                let fleet = Fleet::new();
                let carol = Fleet::device(&fleet.account);
                let carols = sealed_by(
                    &fleet,
                    &carol,
                    &fleet.bob,
                    OTHER_DOCUMENT_TICKET,
                    &KEYFILE_KEY,
                );
                let read = sealed_by_alice_and_carol(&fleet, &carol, carols);
                let vault = &read.view.vaults[0];
                let ticket = vault.open_ticket(
                    &read.view.devices,
                    fleet.bob.keys.sync_keys(),
                    write_document,
                );
                assert_eq!(ticket.as_deref().map(Vec::as_slice), Some(TICKET));
            }
            // With Carol's alone, nothing is taken.
            let fleet = Fleet::new();
            let carol = Fleet::device(&fleet.account);
            let mut entries = fleet.enrolled();
            entries.push(fleet.own(&carol, 1, &FleetRecord::Enrolment(carol.enrolment.clone())));
            entries.push(fleet.own(&fleet.alice, 2, &fleet.epoch(1, VAULT_DOC)));
            let carols = sealed_by(
                &fleet,
                &carol,
                &fleet.bob,
                OTHER_DOCUMENT_TICKET,
                &KEYFILE_KEY,
            );
            entries.push(fleet.own(&carol, 3, &FleetRecord::VaultSecrets(carols)));
            let read = fleet.read(entries);
            let vault = &read.view.vaults[0];
            assert!(
                vault
                    .open_ticket(
                        &read.view.devices,
                        fleet.bob.keys.sync_keys(),
                        write_document
                    )
                    .is_none()
            );
        }

        /// A current device other than the honest sealer (one whose sync
        /// keys leaked, say) seals Bob a keyfile key of its own at the
        /// current epoch, beside a ticket that writes the epoch's document.
        /// Whichever record sorts first, Bob takes the key the account
        /// committed to: the planted one is dropped before any comparison,
        /// so it neither makes the sealers disagree nor is ever taken, and
        /// on its own it gives nothing.
        #[test]
        fn a_planted_keyfile_key_is_dropped_and_the_committed_one_taken() {
            const PLANTED_KEY: [u8; KEYFILE_KEY_BYTES] = [0x6b; KEYFILE_KEY_BYTES];
            for _ in 0..FLEETS_AGAINST_CHANCE_ORDER {
                let fleet = Fleet::new();
                let carol = Fleet::device(&fleet.account);
                let carols = sealed_by(&fleet, &carol, &fleet.bob, TICKET, &PLANTED_KEY);
                let read = sealed_by_alice_and_carol(&fleet, &carol, carols);
                assert_eq!(sealers(&read, &fleet.bob).len(), 2);
                let bob = fleet.bob.enrolment.device_id();
                let key = read.view.vaults[0]
                    .open_keyfile_key(&read.view.devices, &bob, fleet.bob.keys.vault_key())
                    .map(|key| *key);
                assert_eq!(key, Ok(KEYFILE_KEY));
                assert_eq!(
                    opened_secrets(&fleet, &read),
                    Ok((TICKET.to_vec(), KEYFILE_KEY))
                );
            }
            // The planted record alone: nothing is taken.
            let fleet = Fleet::new();
            let carol = Fleet::device(&fleet.account);
            let mut entries = fleet.enrolled();
            entries.push(fleet.own(&carol, 1, &FleetRecord::Enrolment(carol.enrolment.clone())));
            entries.push(fleet.own(&fleet.alice, 2, &fleet.epoch(1, VAULT_DOC)));
            let carols = sealed_by(&fleet, &carol, &fleet.bob, TICKET, &PLANTED_KEY);
            entries.push(fleet.own(&carol, 3, &FleetRecord::VaultSecrets(carols)));
            let read = fleet.read(entries);
            let bob = fleet.bob.enrolment.device_id();
            assert_eq!(
                read.view.vaults[0]
                    .open_keyfile_key(&read.view.devices, &bob, fleet.bob.keys.vault_key())
                    .map(|key| *key),
                Err(KeyfileKeyRefused::NothingOpens)
            );
            assert_eq!(
                opened_secrets(&fleet, &read),
                Err(KeyfileKeyRefused::NothingOpens)
            );
        }

        #[test]
        fn keyfile_keys_that_agree_between_sealers_are_taken() {
            let fleet = Fleet::new();
            let carol = Fleet::device(&fleet.account);
            let carols = sealed_by(&fleet, &carol, &fleet.bob, TICKET, &KEYFILE_KEY);
            let read = sealed_by_alice_and_carol(&fleet, &carol, carols);
            assert_eq!(sealers(&read, &fleet.bob).len(), 2);
            let bob = fleet.bob.enrolment.device_id();
            let key = read.view.vaults[0]
                .open_keyfile_key(&read.view.devices, &bob, fleet.bob.keys.vault_key())
                .map(|key| *key);
            assert_eq!(key, Ok(KEYFILE_KEY));
        }

        /// What Bob opens of the vault in `read` as one record's ticket and
        /// keyfile key.
        fn opened_secrets(
            fleet: &Fleet,
            read: &FleetRead,
        ) -> Result<(Vec<u8>, [u8; KEYFILE_KEY_BYTES]), KeyfileKeyRefused> {
            read.view.vaults[0]
                .open_secrets(
                    &read.view.devices,
                    fleet.bob.keys.sync_keys(),
                    fleet.bob.keys.vault_key(),
                    write_document,
                )
                .map(|opened| (opened.ticket.to_vec(), *opened.keyfile_key))
        }

        #[test]
        fn secrets_open_together_and_only_a_sealer_of_the_epochs_document_chooses_the_key() {
            const OTHER_KEY: [u8; KEYFILE_KEY_BYTES] = [0x6b; KEYFILE_KEY_BYTES];
            // Carol seals Bob a key of her own beside a ticket for another
            // document: whichever record sorts first, Bob takes Alice's
            // ticket and key, and never Carol's key.
            for _ in 0..FLEETS_AGAINST_CHANCE_ORDER {
                let fleet = Fleet::new();
                let carol = Fleet::device(&fleet.account);
                let carols = sealed_by(
                    &fleet,
                    &carol,
                    &fleet.bob,
                    OTHER_DOCUMENT_TICKET,
                    &OTHER_KEY,
                );
                let read = sealed_by_alice_and_carol(&fleet, &carol, carols);
                assert_eq!(
                    opened_secrets(&fleet, &read),
                    Ok((TICKET.to_vec(), KEYFILE_KEY))
                );
            }
            // Two sealers of the epoch's document that seal different keys:
            // only the one the account committed to counts.
            let fleet = Fleet::new();
            let carol = Fleet::device(&fleet.account);
            let carols = sealed_by(&fleet, &carol, &fleet.bob, TICKET, &OTHER_KEY);
            let read = sealed_by_alice_and_carol(&fleet, &carol, carols);
            assert_eq!(
                opened_secrets(&fleet, &read),
                Ok((TICKET.to_vec(), KEYFILE_KEY))
            );
            // Carol's alone, with no ticket for the epoch's document, gives
            // nothing.
            let mut entries = fleet.enrolled();
            entries.push(fleet.own(&carol, 1, &FleetRecord::Enrolment(carol.enrolment.clone())));
            entries.push(fleet.own(&fleet.alice, 2, &fleet.epoch(1, VAULT_DOC)));
            let carols = sealed_by(
                &fleet,
                &carol,
                &fleet.bob,
                OTHER_DOCUMENT_TICKET,
                &OTHER_KEY,
            );
            entries.push(fleet.own(&carol, 3, &FleetRecord::VaultSecrets(carols)));
            let read = fleet.read(entries);
            assert_eq!(
                opened_secrets(&fleet, &read),
                Err(KeyfileKeyRefused::NothingOpens)
            );
        }

        #[test]
        fn secrets_for_another_document_at_the_same_epoch_make_no_member() {
            // Two account-signed epochs 1, through two documents: the read
            // takes the higher document, and Alice's secrets for Bob, sealed
            // through the other, don't make him a member of it.
            let fleet = Fleet::new();
            let mut entries = fleet.enrolled();
            entries.push(fleet.own(&fleet.alice, 2, &fleet.epoch(1, VAULT_DOC)));
            entries.push(fleet.own(&fleet.alice, 3, &fleet.epoch(1, [0xd9; 32])));
            let alices = sealed_for(&fleet, &fleet.bob, TICKET);
            entries.push(fleet.own(&fleet.alice, 4, &FleetRecord::VaultSecrets(alices)));
            let read = fleet.read(entries);
            let vault = &read.view.vaults[0];
            assert_eq!(vault.doc_id, [0xd9; 32]);
            assert_eq!(sealers(&read, &fleet.bob), Vec::<DeviceId>::new());
        }

        #[test]
        fn after_a_re_key_that_leaves_a_member_out_it_opens_nothing() {
            let fleet = Fleet::new();
            let mut entries = fleet.enrolled();
            entries.push(fleet.own(&fleet.alice, 2, &fleet.epoch(1, VAULT_DOC)));
            let first = sealed_for(&fleet, &fleet.bob, TICKET);
            entries.push(fleet.own(&fleet.alice, 3, &FleetRecord::VaultSecrets(first)));
            entries.push(fleet.own(&fleet.alice, 4, &fleet.epoch(2, [0xd3; 32])));
            let read = fleet.read(entries);
            let vault = &read.view.vaults[0];
            assert_eq!(vault.epoch, 2);
            assert!(
                vault
                    .open_ticket(
                        &read.view.devices,
                        fleet.bob.keys.sync_keys(),
                        write_document
                    )
                    .is_none()
            );
        }
    }

    mod last_copy {
        use super::*;

        /// The copy alice has now, and one she had before it.
        const PRESENT: HeadHash = [0x51; 32];
        const EARLIER: HeadHash = [0x50; 32];

        /// What `device` says it holds of the vault at epoch 1.
        fn holds(
            has_secrets: bool,
            own_head: Option<HeadHash>,
            peer_heads: Vec<(DeviceId, HeadHash)>,
        ) -> FleetRecord {
            FleetRecord::Holding(Holding {
                vault_id: VAULT,
                epoch: 1,
                doc_id: VAULT_DOC,
                has_secrets,
                own_head,
                peer_heads,
                released: false,
            })
        }

        /// Alice's fleet with `others` enrolled beside alice and bob, the
        /// vault at epoch 1 and `members` written its secrets by alice.
        fn vault_with(fleet: &Fleet, others: &[&Device], members: &[&Device]) -> Vec<FleetEntry> {
            let mut entries = fleet.enrolled();
            for device in others {
                entries.push(fleet.own(
                    device,
                    1,
                    &FleetRecord::Enrolment(device.enrolment.clone()),
                ));
            }
            entries.push(fleet.own(&fleet.alice, 2, &fleet.epoch(1, VAULT_DOC)));
            for (sequence, member) in (3..).zip(members) {
                entries.push(fleet.own(&fleet.alice, sequence, &secrets_for(member, 1)));
            }
            entries
        }

        fn report(fleet: &Fleet, entries: Vec<FleetEntry>) -> LastCopy {
            let read = fleet.read(entries);
            assert!(read.refused.is_empty(), "{:?}", read.refused);
            read.view.vaults[0].last_copy(
                &read.view.devices,
                &fleet.alice.enrolment.device_id(),
                &PRESENT,
            )
        }

        #[test]
        fn each_other_holder_is_up_to_date_behind_or_still_setting_up_with_last_seen() {
            let fleet = Fleet::new();
            let alice = fleet.alice.enrolment.device_id();
            let [carol, dave, erin, frank] = std::array::from_fn(|_| Fleet::device(&fleet.account));
            let mut entries = vault_with(
                &fleet,
                &[&carol, &dave, &erin, &frank],
                &[&fleet.alice, &fleet.bob, &carol, &dave, &erin],
            );
            let alice_holds = holds(true, Some(PRESENT), vec![]);
            entries.push(fleet.own(&fleet.alice, 20, &alice_holds));
            entries.push(fleet.own(&fleet.bob, 21, &holds(true, None, vec![(alice, PRESENT)])));
            entries.push(fleet.own(&fleet.bob, 22, &info(1_000)));
            entries.push(fleet.own(&carol, 23, &holds(true, None, vec![(alice, EARLIER)])));
            entries.push(fleet.own(&dave, 24, &holds(false, None, vec![(alice, PRESENT)])));
            entries.push(fleet.own(&dave, 25, &info(2_000)));
            // Erin is a member that holds nothing yet; Frank says he holds
            // the vault but was never written its secrets.
            entries.push(fleet.own(&erin, 26, &info(3_000)));
            entries.push(fleet.own(&frank, 27, &holds(true, None, vec![(alice, PRESENT)])));

            let mut expected = vec![
                OtherCopy {
                    device_id: fleet.bob.enrolment.device_id(),
                    state: CopyState::UpToDate,
                    last_seen: Some(1_000),
                },
                OtherCopy {
                    device_id: carol.enrolment.device_id(),
                    state: CopyState::Behind,
                    last_seen: None,
                },
                OtherCopy {
                    device_id: dave.enrolment.device_id(),
                    state: CopyState::StillSettingUp,
                    last_seen: Some(2_000),
                },
            ];
            expected.sort_by_key(|copy| copy.device_id);
            let read = report(&fleet, entries.clone());
            assert_eq!(read, LastCopy::Elsewhere(expected));
            assert!(read.up_to_date_elsewhere());

            // Read back from what a reader kept, it is the same.
            let kept = fleet.read(entries).kept;
            assert_eq!(report(&fleet, kept), read);
        }

        #[test]
        fn an_own_copy_that_is_the_present_copy_is_up_to_date() {
            let fleet = Fleet::new();
            let mut entries = vault_with(&fleet, &[], &[&fleet.alice, &fleet.bob]);
            entries.push(fleet.own(&fleet.bob, 20, &holds(true, Some(PRESENT), vec![])));
            assert!(report(&fleet, entries).up_to_date_elsewhere());
        }

        #[test]
        fn only_a_head_of_this_devices_counts_as_having_its_changes() {
            let fleet = Fleet::new();
            let carol = Fleet::device(&fleet.account);
            let mut entries = vault_with(&fleet, &[&carol], &[&fleet.alice, &fleet.bob, &carol]);
            let carol_id = carol.enrolment.device_id();
            entries.push(fleet.own(
                &fleet.bob,
                20,
                &holds(true, Some(EARLIER), vec![(carol_id, PRESENT)]),
            ));
            let read = report(&fleet, entries);
            assert!(!read.up_to_date_elsewhere());
            let LastCopy::Elsewhere(copies) = read else {
                panic!("bob holds the copy");
            };
            assert_eq!(copies.len(), 1);
            assert_eq!(copies[0].state, CopyState::Behind);
        }

        #[test]
        fn a_vault_no_other_device_holds_is_only_here() {
            let fleet = Fleet::new();
            let alone = vault_with(&fleet, &[], &[&fleet.alice]);
            assert_eq!(report(&fleet, alone), LastCopy::OnlyHere);
            // A member that holds nothing yet is no copy.
            let pending = vault_with(&fleet, &[], &[&fleet.alice, &fleet.bob]);
            let read = report(&fleet, pending);
            assert_eq!(read, LastCopy::OnlyHere);
            assert!(!read.up_to_date_elsewhere());
        }

        #[test]
        fn a_device_that_released_the_vault_is_no_copy_until_it_holds_it_again() {
            let fleet = Fleet::new();
            let alice = fleet.alice.enrolment.device_id();
            let bob = fleet.bob.enrolment.device_id();
            let mut entries = vault_with(&fleet, &[], &[&fleet.alice, &fleet.bob]);
            entries.push(fleet.own(&fleet.bob, 20, &holds(true, None, vec![(alice, PRESENT)])));
            assert!(report(&fleet, entries.clone()).up_to_date_elsewhere());

            // Bob lets the vault go: his latest holding says so.
            let released = FleetRecord::Holding(Holding {
                vault_id: VAULT,
                epoch: 1,
                doc_id: VAULT_DOC,
                has_secrets: false,
                own_head: None,
                peer_heads: vec![],
                released: true,
            });
            entries.push(fleet.own(&fleet.bob, 21, &released));
            let read = fleet.read(entries.clone());
            assert_eq!(
                read.view.vaults[0].member_state(&bob),
                Some(MemberState::Released)
            );
            assert_eq!(report(&fleet, entries.clone()), LastCopy::OnlyHere);
            // Read back from what a reader kept, it is the same.
            assert_eq!(report(&fleet, read.kept), LastCopy::OnlyHere);

            // Switched on again, he writes a fresh holding.
            entries.push(fleet.own(&fleet.bob, 22, &holds(true, None, vec![(alice, PRESENT)])));
            let read = report(&fleet, entries);
            assert!(read.up_to_date_elsewhere());
        }

        #[test]
        fn a_holding_that_names_no_copy_is_no_copy() {
            let fleet = Fleet::new();
            let base = vault_with(&fleet, &[], &[&fleet.alice, &fleet.bob]);
            for has_secrets in [true, false] {
                let mut entries = base.clone();
                entries.push(fleet.own(&fleet.bob, 20, &holds(has_secrets, None, vec![])));
                assert_eq!(
                    report(&fleet, entries),
                    LastCopy::OnlyHere,
                    "has secrets: {has_secrets}"
                );
            }
        }

        #[test]
        fn a_holding_of_another_epoch_or_document_is_no_copy() {
            let fleet = Fleet::new();
            let alice = fleet.alice.enrolment.device_id();
            let base = vault_with(&fleet, &[], &[&fleet.alice, &fleet.bob]);
            for (epoch, doc_id) in [(1, NEXT_DOC), (0, VAULT_DOC)] {
                let mut entries = base.clone();
                entries.push(fleet.own(
                    &fleet.bob,
                    20,
                    &FleetRecord::Holding(Holding {
                        vault_id: VAULT,
                        epoch,
                        doc_id,
                        has_secrets: true,
                        own_head: Some(PRESENT),
                        peer_heads: vec![(alice, PRESENT)],
                        released: false,
                    }),
                ));
                assert_eq!(report(&fleet, entries), LastCopy::OnlyHere, "epoch {epoch}");
            }
        }

        /// Alice's copies for acting on a switch-off, as read from `entries`.
        fn switched_off(fleet: &Fleet, entries: Vec<FleetEntry>) -> Option<LastCopy> {
            let read = fleet.read(entries);
            assert!(read.refused.is_empty(), "{:?}", read.refused);
            read.view.vaults[0].switched_off_copies(
                &read.view.devices,
                &fleet.alice.enrolment.device_id(),
                &PRESENT,
            )
        }

        #[test]
        fn a_switch_off_counts_its_writer_but_not_a_device_switched_off_itself() {
            let fleet = Fleet::new();
            let alice = fleet.alice.enrolment.device_id();
            let bob = fleet.bob.enrolment.device_id();
            let carol = Fleet::device(&fleet.account);
            let mut entries = vault_with(&fleet, &[&carol], &[&fleet.alice, &fleet.bob, &carol]);
            let up_to_date = holds(true, None, vec![(alice, PRESENT)]);
            entries.push(fleet.own(&fleet.bob, 20, &up_to_date));
            // Not switched off: nothing to act on.
            assert_eq!(switched_off(&fleet, entries.clone()), None);
            let vouchers = |report: LastCopy| {
                let LastCopy::Elsewhere(copies) = report else {
                    panic!("held elsewhere");
                };
                copies.iter().map(|c| c.device_id).collect::<Vec<_>>()
            };

            // Bob, up to date, switches alice off: as the one other holder
            // (a lone custodian), his own copy vouches for hers.
            entries.push(fleet.own(&fleet.bob, 21, &switch(&fleet.alice, false)));
            let report = switched_off(&fleet, entries.clone()).expect("switched off");
            assert!(report.up_to_date_elsewhere());
            assert_eq!(vouchers(report), [bob]);

            // Bob is switched off too (the race of two switch-offs): he may
            // be letting go at the same time, so he doesn't count.
            let mut racing = entries.clone();
            racing.push(fleet.own(&carol, 22, &switch(&fleet.bob, false)));
            assert_eq!(
                switched_off(&fleet, racing.clone()),
                Some(LastCopy::OnlyHere)
            );
            // Nor does he count where alice's user decides to let it go.
            let read = fleet.read(racing.clone());
            assert_eq!(
                read.view.vaults[0].last_copy(&read.view.devices, &alice, &PRESENT),
                LastCopy::OnlyHere
            );
            // Carol holds it up to date: she vouches in his place.
            racing.push(fleet.own(&carol, 23, &up_to_date));
            let report = switched_off(&fleet, racing).expect("switched off");
            assert_eq!(vouchers(report), [carol.enrolment.device_id()]);

            // Switched on again for alice: nothing to act on.
            entries.push(fleet.own(&carol, 24, &switch(&fleet.alice, true)));
            assert_eq!(switched_off(&fleet, entries.clone()), None);

            // Alice's own switch-off is her release's to act on, not this.
            entries.push(fleet.own(&fleet.alice, 25, &switch(&fleet.alice, false)));
            assert_eq!(switched_off(&fleet, entries), None);
        }

        #[test]
        fn a_switch_off_leaves_a_holder_only_counting_devices_not_switched_off() {
            let fleet = Fleet::new();
            let alice = fleet.alice.enrolment.device_id();
            let bob = fleet.bob.enrolment.device_id();
            let carol = Fleet::device(&fleet.account);
            let mut entries = vault_with(&fleet, &[&carol], &[&fleet.alice, &fleet.bob, &carol]);
            entries.push(fleet.own(&fleet.alice, 20, &holds(true, Some(PRESENT), vec![])));
            entries.push(fleet.own(&fleet.bob, 21, &holds(true, None, vec![(alice, PRESENT)])));
            let leaves = |entries: &[FleetEntry], device: &DeviceId| {
                fleet.read(entries.to_vec()).view.vaults[0].leaves_a_holder(device)
            };
            assert!(leaves(&entries, &alice));
            assert!(leaves(&entries, &bob));
            // Carol holds nothing: switching her off strands nothing.
            assert!(leaves(&entries, &carol.enrolment.device_id()));
            // Bob is switched off already, carried out or not: alice is
            // then the last holder.
            entries.push(fleet.own(&carol, 22, &switch(&fleet.bob, false)));
            assert!(!leaves(&entries, &alice));
            // Bob let it go, then was switched on again: he counts once he
            // holds it again, not before.
            entries.push(fleet.own(&carol, 23, &switch(&fleet.bob, true)));
            assert!(leaves(&entries, &alice));
        }

        #[test]
        fn a_removed_devices_copy_is_no_copy() {
            let fleet = Fleet::new();
            let alice = fleet.alice.enrolment.device_id();
            let mut entries = vault_with(&fleet, &[], &[&fleet.alice, &fleet.bob]);
            entries.push(fleet.own(&fleet.bob, 20, &holds(true, None, vec![(alice, PRESENT)])));
            entries.push(fleet.own(
                &fleet.alice,
                21,
                &FleetRecord::Tombstone(Tombstone::sign(
                    &fleet.account,
                    &fleet.bob.enrolment.device_id(),
                )),
            ));
            let read = fleet.read(entries);
            let report = read.view.vaults[0].last_copy(&read.view.devices, &alice, &PRESENT);
            assert_eq!(report, LastCopy::OnlyHere);
        }
    }
}

mod index {
    use super::*;

    const TICKET: &[u8] = b"docaaaaticketforavaultdocument";
    /// A ticket that opens as well, but for another document.
    const OTHER_DOCUMENT_TICKET: &[u8] = b"docaaaaticketforanotherdocument";
    const OTHER_DOC: [u8; 32] = [0xd9; 32];
    const OTHER_VAULT: VaultId = [0x7b; 16];
    const HEAD: HeadHash = [0x11; 32];

    /// The document a ticket gives write access to, as the document layer
    /// would read these stand-ins.
    fn write_document(ticket: &[u8]) -> Option<[u8; 32]> {
        match ticket {
            TICKET => Some(VAULT_DOC),
            OTHER_DOCUMENT_TICKET => Some(OTHER_DOC),
            _ => None,
        }
    }

    fn to_index(vault_id: VaultId, ticket: &'static [u8]) -> VaultToIndex<'static> {
        VaultToIndex {
            vault_id,
            doc_id: VAULT_DOC,
            ticket,
            keyfile_key: &KEYFILE_KEY,
        }
    }

    fn held(ticket: &[u8]) -> HeldVault<'_> {
        HeldVault {
            vault_id: VAULT,
            ticket,
            keyfile_key: &KEYFILE_KEY,
        }
    }

    fn plan(fleet: &Fleet, read: &FleetRead) -> Result<Vec<FleetRecord>, IndexRefused> {
        plan_index(
            &read.view,
            &fleet.account,
            &fleet.alice.enrolment,
            fleet.alice.keys.vault_key(),
            &to_index(VAULT, TICKET),
            Heads::default(),
            write_document,
        )
    }

    /// `records`, written in order by `writer` from `sequence` on, after
    /// what `read` kept.
    fn written(
        fleet: &Fleet,
        read: &FleetRead,
        writer: &Device,
        sequence: u64,
        records: &[FleetRecord],
    ) -> FleetRead {
        let mut entries = read.kept.clone();
        entries.extend(
            records
                .iter()
                .zip(sequence..)
                .map(|(record, at)| fleet.own(writer, at, record)),
        );
        fleet.read(entries)
    }

    fn kinds(records: &[FleetRecord]) -> Vec<FleetKind> {
        records.iter().map(FleetRecord::kind).collect()
    }

    #[test]
    fn indexing_signs_the_first_epoch_and_makes_the_indexer_a_member_holding_it() {
        let fleet = Fleet::new();
        let read = fleet.read(fleet.enrolled());
        let records = plan(&fleet, &read).expect("plans");
        assert_eq!(
            kinds(&records),
            [
                FleetKind::VaultEpoch,
                FleetKind::VaultSecrets,
                FleetKind::Holding
            ]
        );
        let read = written(&fleet, &read, &fleet.alice, 2, &records);
        let vault = &read.view.vaults[0];
        assert_eq!(
            (vault.vault_id, vault.doc_id, vault.epoch),
            (VAULT, VAULT_DOC, FIRST_VAULT_EPOCH)
        );
        let alice = fleet.alice.enrolment.device_id();
        assert_eq!(vault.member_state(&alice), Some(MemberState::Ready));
        let opened = vault
            .open_keyfile_key(&read.view.devices, &alice, fleet.alice.keys.vault_key())
            .expect("opens");
        assert_eq!(*opened, KEYFILE_KEY);
        assert_eq!(
            vault.open_ticket(
                &read.view.devices,
                fleet.alice.keys.sync_keys(),
                write_document
            ),
            Some(zeroize::Zeroizing::new(TICKET.to_vec()))
        );
        assert!(vault.may_hold(&alice));
        assert!(!vault.may_hold(&fleet.bob.enrolment.device_id()));
    }

    #[test]
    fn indexing_again_plans_only_what_the_read_lacks() {
        let fleet = Fleet::new();
        let read = fleet.read(fleet.enrolled());
        let records = plan(&fleet, &read).expect("plans");
        let epoch_only = written(&fleet, &read, &fleet.alice, 2, &records[..1]);
        assert_eq!(
            kinds(&plan(&fleet, &epoch_only).expect("plans")),
            [FleetKind::VaultSecrets, FleetKind::Holding]
        );
        let whole = written(&fleet, &read, &fleet.alice, 2, &records);
        assert_eq!(plan(&fleet, &whole), Ok(vec![]));
    }

    #[test]
    fn indexing_is_refused_where_it_would_mislead() {
        let fleet = Fleet::new();
        let read = fleet.read(fleet.enrolled());
        let (stranger, _) = AccountKeys::generate().expect("rng");
        let refused =
            |account: &AccountKeys, me: &Device, read: &FleetRead, vault: &VaultToIndex<'_>| {
                plan_index(
                    &read.view,
                    account,
                    &me.enrolment,
                    me.keys.vault_key(),
                    vault,
                    Heads::default(),
                    write_document,
                )
                .expect_err("refused")
            };
        let alice = &fleet.alice;
        let account = &fleet.account;
        assert_eq!(
            refused(&stranger, alice, &read, &to_index(VAULT, TICKET)),
            IndexRefused::NotTheAccount
        );
        assert_eq!(
            refused(
                account,
                alice,
                &read,
                &to_index(VAULT, OTHER_DOCUMENT_TICKET)
            ),
            IndexRefused::TicketNotForDocument
        );
        let outsider = Fleet::device(&fleet.account);
        assert_eq!(
            refused(account, &outsider, &read, &to_index(VAULT, TICKET)),
            IndexRefused::NotCurrent
        );
        let indexed = written(
            &fleet,
            &read,
            alice,
            2,
            &[fleet.epoch(FIRST_VAULT_EPOCH, VAULT_DOC)],
        );
        assert_eq!(
            refused(account, alice, &indexed, &to_index(OTHER_VAULT, TICKET)),
            IndexRefused::DocIndexedAsAnother(VAULT)
        );
        let elsewhere = written(
            &fleet,
            &read,
            alice,
            2,
            &[fleet.epoch(FIRST_VAULT_EPOCH, OTHER_DOC)],
        );
        assert_eq!(
            refused(account, alice, &elsewhere, &to_index(VAULT, TICKET)),
            IndexRefused::IndexedElsewhere
        );

        // Another vault the account identity key signs onto the document
        // changes neither: an indexed vault is finished where it is, or
        // refused naming nothing, and never told the other vault's id to
        // be renamed to.
        let other_on_doc = FleetRecord::VaultEpoch(VaultEpoch::sign(
            &fleet.account,
            &OTHER_VAULT,
            &VAULT_DOC,
            FIRST_VAULT_EPOCH,
            &KEYFILE_KEY,
            &[],
        ));
        let beside = written(
            &fleet,
            &read,
            alice,
            2,
            &[
                fleet.epoch(FIRST_VAULT_EPOCH, VAULT_DOC),
                other_on_doc.clone(),
            ],
        );
        assert_eq!(beside.view.vaults.len(), 2);
        assert_eq!(
            kinds(&plan(&fleet, &beside).expect("plans")),
            [FleetKind::VaultSecrets, FleetKind::Holding]
        );
        let elsewhere_beside = written(
            &fleet,
            &read,
            alice,
            2,
            &[fleet.epoch(FIRST_VAULT_EPOCH, OTHER_DOC), other_on_doc],
        );
        assert_eq!(
            refused(account, alice, &elsewhere_beside, &to_index(VAULT, TICKET)),
            IndexRefused::IndexedElsewhere
        );
    }

    #[test]
    fn a_holder_takes_its_part_once_and_a_removal_of_it_then_rekeys_the_vault() {
        let fleet = Fleet::new();
        let read = fleet.read(fleet.enrolled());
        let indexed = written(
            &fleet,
            &read,
            &fleet.alice,
            2,
            &plan(&fleet, &read).expect("plans"),
        );
        let bob = fleet.bob.enrolment.device_id();
        assert!(!indexed.view.vaults[0].may_hold(&bob));
        let take_part = |read: &FleetRead| {
            plan_take_part(
                &read.view,
                &fleet.bob.enrolment,
                fleet.bob.keys.vault_key(),
                &[(
                    held(TICKET),
                    Heads {
                        own: Some(HEAD),
                        peers: vec![],
                    },
                )],
                write_document,
            )
            .expect("plans")
        };
        let taken = take_part(&indexed);
        assert_eq!(
            kinds(&taken.records),
            [FleetKind::VaultSecrets, FleetKind::Holding]
        );
        assert_eq!(taken.skipped, Vec::<VaultId>::new());
        let joined = written(&fleet, &indexed, &fleet.bob, 2, &taken.records);
        let vault = &joined.view.vaults[0];
        assert!(vault.may_hold(&bob));
        let opened = vault
            .open_keyfile_key(&joined.view.devices, &bob, fleet.bob.keys.vault_key())
            .expect("opens");
        assert_eq!(*opened, KEYFILE_KEY);
        assert_eq!(take_part(&joined).records, Vec::<FleetRecord>::new());
    }

    #[test]
    fn a_held_vault_not_indexed_on_its_tickets_document_is_skipped() {
        let fleet = Fleet::new();
        let read = fleet.read(fleet.enrolled());
        let skipped = |read: &FleetRead, ticket: &[u8]| {
            plan_take_part(
                &read.view,
                &fleet.bob.enrolment,
                fleet.bob.keys.vault_key(),
                &[(held(ticket), Heads::default())],
                write_document,
            )
            .expect("plans")
        };
        let unindexed = skipped(&read, TICKET);
        assert_eq!(unindexed.records, Vec::<FleetRecord>::new());
        assert_eq!(unindexed.skipped, [VAULT]);
        let indexed = written(
            &fleet,
            &read,
            &fleet.alice,
            2,
            &plan(&fleet, &read).expect("plans"),
        );
        let moved_on = skipped(&indexed, OTHER_DOCUMENT_TICKET);
        assert_eq!(moved_on.records, Vec::<FleetRecord>::new());
        assert_eq!(moved_on.skipped, [VAULT]);
    }

    #[test]
    fn a_holding_names_peers_other_than_itself_as_many_as_fit() {
        let fleet = Fleet::new();
        let read = fleet.read(fleet.enrolled());
        let alice = fleet.alice.enrolment.device_id();
        let mut peers: Vec<(DeviceId, HeadHash)> = (0..=MAX_PEER_HEADS)
            .map(|_| (stand_in_device_id(), HEAD))
            .collect();
        peers.push((alice, HEAD));
        let records = plan_index(
            &read.view,
            &fleet.account,
            &fleet.alice.enrolment,
            fleet.alice.keys.vault_key(),
            &to_index(VAULT, TICKET),
            Heads {
                own: Some(HEAD),
                peers: peers.clone(),
            },
            write_document,
        )
        .expect("plans");
        let Some(FleetRecord::Holding(holding)) = records.last() else {
            panic!("no holding planned");
        };
        assert_eq!(holding.peer_heads.len(), MAX_PEER_HEADS);
        assert!(holding.peer_heads.iter().all(|(peer, _)| *peer != alice));
        assert!(holding.peer_heads.is_sorted());
        assert!(records.last().expect("holding").encode().is_ok());
    }

    #[test]
    fn a_keyfile_key_other_than_the_one_sealed_is_refused_and_taking_part_skips_it() {
        const OTHER_KEYFILE_KEY: [u8; KEYFILE_KEY_BYTES] = [0xa5; KEYFILE_KEY_BYTES];
        let fleet = Fleet::new();
        let read = fleet.read(fleet.enrolled());
        let indexed = written(
            &fleet,
            &read,
            &fleet.alice,
            2,
            &plan(&fleet, &read).expect("plans"),
        );
        // The indexer, asked again with another keyfile key, is refused.
        assert_eq!(
            plan_index(
                &indexed.view,
                &fleet.account,
                &fleet.alice.enrolment,
                fleet.alice.keys.vault_key(),
                &VaultToIndex {
                    keyfile_key: &OTHER_KEYFILE_KEY,
                    ..to_index(VAULT, TICKET)
                },
                Heads::default(),
                write_document,
            ),
            Err(IndexRefused::KeyfileDiffers)
        );
        // A holder that took its part, asked again with another key, is
        // skipped.
        let take_part = |read: &FleetRead, keyfile_key: &[u8; KEYFILE_KEY_BYTES]| {
            plan_take_part(
                &read.view,
                &fleet.bob.enrolment,
                fleet.bob.keys.vault_key(),
                &[(
                    HeldVault {
                        keyfile_key,
                        ..held(TICKET)
                    },
                    Heads::default(),
                )],
                write_document,
            )
            .expect("plans")
        };
        let joined = written(
            &fleet,
            &indexed,
            &fleet.bob,
            2,
            &take_part(&indexed, &KEYFILE_KEY).records,
        );
        let skipped = take_part(&joined, &OTHER_KEYFILE_KEY);
        assert_eq!(skipped.records, Vec::<FleetRecord>::new());
        assert_eq!(skipped.keyfile_differs, [VAULT]);
        assert_eq!(skipped.skipped, Vec::<VaultId>::new());
    }
    /// A keyfile key another device seals a holder doesn't sway it either
    /// way: only the account's commitment does. Alice seals bob a key the
    /// epoch doesn't commit to (as any device can, base mode naming no
    /// sender); bob, holding the committed key, takes part as ever, and
    /// bob holding the sealed key instead is skipped, though a sealer
    /// "agrees" with it.
    #[test]
    fn a_keyfile_key_another_device_seals_a_holder_neither_sways_nor_stops_it() {
        use keys_pairing::vault_seal::{EpochPlace, keyfile_commitment};
        const PLANTED_KEY: [u8; KEYFILE_KEY_BYTES] = [0xa5; KEYFILE_KEY_BYTES];
        let fleet = Fleet::new();
        let read = fleet.read(fleet.enrolled());
        let planned = plan(&fleet, &read).expect("plans");
        let indexed = written(&fleet, &read, &fleet.alice, 2, &planned);
        let binding = indexed.view.vaults[0].binding();
        let planted_commitment = keyfile_commitment(
            &PLANTED_KEY,
            &EpochPlace {
                vault_id: &binding.vault_id,
                epoch: binding.epoch,
                doc_id: &binding.doc_id,
            },
        );
        let secrets = VaultSecrets::seal(
            &fleet.alice.enrolment.device_id(),
            &binding,
            &planted_commitment,
            &fleet.bob.enrolment,
            TICKET,
            &PLANTED_KEY,
            &[],
        )
        .expect("seals");
        let with_planted = written(
            &fleet,
            &indexed,
            &fleet.alice,
            2 + planned.len() as u64,
            &[FleetRecord::VaultSecrets(secrets)],
        );
        let take_part = |keyfile_key: &[u8; KEYFILE_KEY_BYTES]| {
            plan_take_part(
                &with_planted.view,
                &fleet.bob.enrolment,
                fleet.bob.keys.vault_key(),
                &[(
                    HeldVault {
                        keyfile_key,
                        ..held(TICKET)
                    },
                    Heads::default(),
                )],
                write_document,
            )
            .expect("plans")
        };
        let committed = take_part(&KEYFILE_KEY);
        assert_eq!(
            kinds(&committed.records),
            [FleetKind::VaultSecrets, FleetKind::Holding]
        );
        assert_eq!(committed.keyfile_differs, Vec::<VaultId>::new());
        assert_eq!(committed.skipped, Vec::<VaultId>::new());
        let sealed = take_part(&PLANTED_KEY);
        assert_eq!(sealed.records, Vec::<FleetRecord>::new());
        assert_eq!(sealed.keyfile_differs, [VAULT]);
    }

    #[test]
    fn taking_part_switches_a_device_on_over_its_own_switch_off_only() {
        let fleet = Fleet::new();
        let read = fleet.read(fleet.enrolled());
        let indexed = written(
            &fleet,
            &read,
            &fleet.alice,
            2,
            &plan(&fleet, &read).expect("plans"),
        );
        let take_part = |read: &FleetRead| {
            plan_take_part(
                &read.view,
                &fleet.bob.enrolment,
                fleet.bob.keys.vault_key(),
                &[(held(TICKET), Heads::default())],
                write_document,
            )
            .expect("plans")
            .records
        };
        let intents = |records: &[FleetRecord]| {
            records
                .iter()
                .filter(|record| record.kind() == FleetKind::SwitchIntent)
                .cloned()
                .collect::<Vec<_>>()
        };
        assert_eq!(intents(&take_part(&indexed)), []);
        // Bob's own switch-off stands (a release that failed, or the vault
        // added back there): taking part switches him on again.
        let own_off = written(
            &fleet,
            &indexed,
            &fleet.bob,
            5,
            &[switch(&fleet.bob, false)],
        );
        assert_eq!(intents(&take_part(&own_off)), [switch(&fleet.bob, true)]);
        // Alice's switch-off for him stands: his guard acts on it, so taking
        // part leaves it.
        let alices_off = written(
            &fleet,
            &own_off,
            &fleet.alice,
            6,
            &[switch(&fleet.bob, false)],
        );
        assert_eq!(intents(&take_part(&alices_off)), []);
    }

    #[test]
    fn a_holding_keeps_what_it_claimed_while_it_has_a_copy_and_adds_what_is_new() {
        const NEWER: HeadHash = [0x22; 32];
        let fleet = Fleet::new();
        let read = fleet.read(fleet.enrolled());
        let indexed = written(
            &fleet,
            &read,
            &fleet.alice,
            2,
            &plan(&fleet, &read).expect("plans"),
        );
        let alice = fleet.alice.enrolment.device_id();
        let take_part = |read: &FleetRead, heads: Heads| {
            plan_take_part(
                &read.view,
                &fleet.bob.enrolment,
                fleet.bob.keys.vault_key(),
                &[(held(TICKET), heads)],
                write_document,
            )
            .expect("plans")
            .records
        };
        let bobs = |read: &FleetRead| {
            read.view.vaults[0]
                .holdings
                .iter()
                .find(|(device, _)| *device == fleet.bob.enrolment.device_id())
                .map(|(_, holding)| (holding.own_head, holding.peer_heads.clone()))
        };
        let joined = written(
            &fleet,
            &indexed,
            &fleet.bob,
            2,
            &take_part(
                &indexed,
                Heads {
                    own: Some(HEAD),
                    peers: vec![(alice, HEAD)],
                },
            ),
        );
        // Nothing merged since (a restart), its own copy kept: nothing
        // taken back, nothing written.
        let own = || Heads {
            own: Some(HEAD),
            peers: vec![],
        };
        assert_eq!(take_part(&joined, own()), Vec::<FleetRecord>::new());
        // A newer head from alice: the holding has it, and still its own
        // copy.
        let records = take_part(
            &joined,
            Heads {
                peers: vec![(alice, NEWER)],
                ..own()
            },
        );
        assert_eq!(kinds(&records), [FleetKind::Holding]);
        let moved_on = written(&fleet, &joined, &fleet.bob, 4, &records);
        assert_eq!(bobs(&moved_on), Some((Some(HEAD), vec![(alice, NEWER)])));
        // Joined afresh, with no copy of its own: it claims nothing it had.
        let records = take_part(&moved_on, Heads::default());
        let afresh = written(&fleet, &moved_on, &fleet.bob, 5, &records);
        assert_eq!(bobs(&afresh), Some((None, vec![])));
    }

    /// The read once alice has indexed the vault.
    fn indexed_by_alice(fleet: &Fleet) -> FleetRead {
        let read = fleet.read(fleet.enrolled());
        written(
            fleet,
            &read,
            &fleet.alice,
            2,
            &plan(fleet, &read).expect("plans"),
        )
    }

    /// `me` switching the vault (held with `ticket` and `keyfile_key`) on
    /// for `member`, as read in `read`.
    fn switch_on(
        read: &FleetRead,
        me: &Device,
        ticket: &[u8],
        keyfile_key: &[u8; KEYFILE_KEY_BYTES],
        member: &DeviceId,
    ) -> Result<SwitchOn, SwitchRefused> {
        plan_switch_on(
            &read.view,
            &me.enrolment,
            me.keys.vault_key(),
            &HeldVault {
                vault_id: VAULT,
                ticket,
                keyfile_key,
            },
            member,
            write_document,
        )
    }

    fn released() -> FleetRecord {
        FleetRecord::Holding(Holding {
            vault_id: VAULT,
            epoch: FIRST_VAULT_EPOCH,
            doc_id: VAULT_DOC,
            has_secrets: false,
            own_head: None,
            peer_heads: vec![],
            released: true,
        })
    }

    #[test]
    fn switching_a_vault_on_seals_the_member_what_opens_it_once() {
        let fleet = Fleet::new();
        let indexed = indexed_by_alice(&fleet);
        let bob = fleet.bob.enrolment.device_id();
        assert_eq!(switched_on(&indexed.view, &bob), Vec::<VaultId>::new());
        let SwitchOn {
            seal: Some(record),
            intent,
        } = switch_on(&indexed, &fleet.alice, TICKET, &KEYFILE_KEY, &bob).expect("plans")
        else {
            panic!("nothing sealed");
        };
        assert_eq!(record.kind(), FleetKind::VaultSecrets);
        assert_eq!(intent, switch(&fleet.bob, true));
        let switched = written(
            &fleet,
            &indexed,
            &fleet.alice,
            5,
            &[*record, intent.clone()],
        );
        let vault = &switched.view.vaults[0];
        assert_eq!(vault.member_state(&bob), Some(MemberState::WaitingToSync));
        assert!(vault.may_hold(&bob));
        assert_eq!(switched_on(&switched.view, &bob), [VAULT]);
        let opened = vault
            .open_secrets(
                &switched.view.devices,
                fleet.bob.keys.sync_keys(),
                fleet.bob.keys.vault_key(),
                write_document,
            )
            .expect("opens");
        assert_eq!(*opened.ticket, TICKET);
        assert_eq!(*opened.keyfile_key, KEYFILE_KEY);
        assert_eq!(
            switch_on(&switched, &fleet.alice, TICKET, &KEYFILE_KEY, &bob),
            Ok(SwitchOn { seal: None, intent })
        );
    }

    #[test]
    fn switching_a_vault_on_is_refused_where_it_would_mislead() {
        let fleet = Fleet::new();
        let read = fleet.read(fleet.enrolled());
        let indexed = indexed_by_alice(&fleet);
        let alice = fleet.alice.enrolment.device_id();
        let bob = fleet.bob.enrolment.device_id();
        let outsider = Fleet::device(&fleet.account);
        let refused = |read: &FleetRead, me: &Device, ticket: &[u8], key, member: &DeviceId| {
            switch_on(read, me, ticket, key, member).expect_err("refused")
        };
        assert_eq!(
            refused(&indexed, &outsider, TICKET, &KEYFILE_KEY, &bob),
            SwitchRefused::NotCurrent
        );
        assert_eq!(
            refused(&indexed, &fleet.alice, TICKET, &KEYFILE_KEY, &alice),
            SwitchRefused::ThisDevice
        );
        assert_eq!(
            refused(
                &indexed,
                &fleet.alice,
                TICKET,
                &KEYFILE_KEY,
                &outsider.enrolment.device_id()
            ),
            SwitchRefused::MemberNotCurrent
        );
        let tombstoned = written(
            &fleet,
            &indexed,
            &fleet.alice,
            5,
            &[FleetRecord::Tombstone(Tombstone::sign(
                &fleet.account,
                &bob,
            ))],
        );
        assert_eq!(
            refused(&tombstoned, &fleet.alice, TICKET, &KEYFILE_KEY, &bob),
            SwitchRefused::MemberNotCurrent
        );
        assert_eq!(
            refused(&read, &fleet.alice, TICKET, &KEYFILE_KEY, &bob),
            SwitchRefused::NotIndexedHere
        );
        assert_eq!(
            refused(
                &indexed,
                &fleet.alice,
                OTHER_DOCUMENT_TICKET,
                &KEYFILE_KEY,
                &bob
            ),
            SwitchRefused::NotIndexedHere
        );
        // Bob syncs the vault but hasn't taken his part.
        assert_eq!(
            refused(&indexed, &fleet.bob, TICKET, &KEYFILE_KEY, &alice),
            SwitchRefused::NotMemberHere
        );
        assert_eq!(
            refused(
                &indexed,
                &fleet.alice,
                TICKET,
                &[0xa5; KEYFILE_KEY_BYTES],
                &bob
            ),
            SwitchRefused::KeyfileDiffers
        );
    }

    /// The read once alice has indexed the vault and sealed it to bob, with
    /// no switch intent written.
    fn sealed_to_bob(fleet: &Fleet) -> FleetRead {
        let indexed = indexed_by_alice(fleet);
        let bob = fleet.bob.enrolment.device_id();
        let planned = switch_on(&indexed, &fleet.alice, TICKET, &KEYFILE_KEY, &bob).expect("plans");
        written(
            fleet,
            &indexed,
            &fleet.alice,
            5,
            &[*planned.seal.expect("seals")],
        )
    }

    #[test]
    fn a_device_that_let_a_vault_go_isnt_listed_as_switched_on_by_an_earlier_seal() {
        let fleet = Fleet::new();
        let bob = fleet.bob.enrolment.device_id();
        let switched = sealed_to_bob(&fleet);
        assert_eq!(switched_on(&switched.view, &bob), [VAULT]);
        let let_go = written(&fleet, &switched, &fleet.bob, 6, &[released()]);
        assert_eq!(switched_on(&let_go.view, &bob), Vec::<VaultId>::new());
        assert_eq!(
            let_go.view.vaults[0].member_state(&bob),
            Some(MemberState::Released)
        );
    }

    #[test]
    fn the_latest_switch_intent_decides_whether_a_vault_is_switched_on() {
        let fleet = Fleet::new();
        let bob = fleet.bob.enrolment.device_id();
        let switched = sealed_to_bob(&fleet);
        // Switched off from alice: not listed, though the seal stands.
        let off = written(
            &fleet,
            &switched,
            &fleet.alice,
            6,
            &[switch(&fleet.bob, false)],
        );
        assert_eq!(switched_on(&off.view, &bob), Vec::<VaultId>::new());
        // Bob let it go, then alice switched it on again: the seal that
        // stands brings it back, with nothing sealed afresh.
        let let_go = written(&fleet, &off, &fleet.bob, 7, &[released()]);
        assert_eq!(
            switch_on(&let_go, &fleet.alice, TICKET, &KEYFILE_KEY, &bob),
            Ok(SwitchOn {
                seal: None,
                intent: switch(&fleet.bob, true)
            })
        );
        let on_again = written(
            &fleet,
            &let_go,
            &fleet.alice,
            8,
            &[switch(&fleet.bob, true)],
        );
        assert_eq!(switched_on(&on_again.view, &bob), [VAULT]);
        assert_eq!(
            on_again.view.vaults[0].member_state(&bob),
            Some(MemberState::Released)
        );
        // An intent written before the release still decides: the
        // release is what bob has, the intent what the user wants.
        let on_first = written(
            &fleet,
            &switched,
            &fleet.alice,
            6,
            &[switch(&fleet.bob, true)],
        );
        let then_let_go = written(&fleet, &on_first, &fleet.bob, 7, &[released()]);
        assert_eq!(switched_on(&then_let_go.view, &bob), [VAULT]);
    }

    #[test]
    fn a_switch_intent_is_refused_where_it_would_mislead_or_strand_the_vault() {
        let fleet = Fleet::new();
        let read = fleet.read(fleet.enrolled());
        let indexed = indexed_by_alice(&fleet);
        let alice = fleet.alice.enrolment.device_id();
        let bob = fleet.bob.enrolment.device_id();
        let outsider = Fleet::device(&fleet.account);
        let plan = |read: &FleetRead, me: &Device, device: &DeviceId, on| {
            plan_switch_intent(&read.view, &me.enrolment, &VAULT, device, on)
        };
        assert_eq!(
            plan(&indexed, &outsider, &bob, false),
            Err(SwitchIntentRefused::NotCurrent)
        );
        assert_eq!(
            plan(
                &indexed,
                &fleet.alice,
                &outsider.enrolment.device_id(),
                false
            ),
            Err(SwitchIntentRefused::DeviceNotCurrent)
        );
        assert_eq!(
            plan(&read, &fleet.alice, &bob, false),
            Err(SwitchIntentRefused::NotIndexed)
        );
        // On for a device never sealed the vault: a holder switches it on.
        assert_eq!(
            plan(&indexed, &fleet.bob, &bob, true),
            Err(SwitchIntentRefused::NotMember)
        );
        // Alice holds a copy; bob holds nothing.
        let held = written(
            &fleet,
            &indexed,
            &fleet.alice,
            5,
            &[FleetRecord::Holding(Holding {
                vault_id: VAULT,
                epoch: FIRST_VAULT_EPOCH,
                doc_id: VAULT_DOC,
                has_secrets: true,
                own_head: Some([0x51; 32]),
                peer_heads: vec![],
                released: false,
            })],
        );
        // Off for alice, the only device holding it, from bob, who doesn't.
        assert_eq!(
            plan(&held, &fleet.bob, &alice, false),
            Err(SwitchIntentRefused::WouldLeaveNoHolder)
        );
        // Off for bob, who holds nothing: alice still holds it.
        assert_eq!(
            plan(&held, &fleet.alice, &bob, false),
            Ok(switch(&fleet.bob, false))
        );
        // Off for this device itself while it syncs the vault: it lets the
        // vault go instead. Syncing none of it, it may decline the vault,
        // even with no other device holding it.
        assert_eq!(
            plan(&held, &fleet.alice, &alice, false),
            Err(SwitchIntentRefused::ThisDevice)
        );
        assert_eq!(
            plan(&held, &fleet.bob, &bob, false),
            Ok(switch(&fleet.bob, false))
        );
        assert_eq!(
            plan(&indexed, &fleet.bob, &bob, false),
            Ok(switch(&fleet.bob, false))
        );
        // On for bob, sealed it, from any current device, himself included.
        let sealed = sealed_to_bob(&fleet);
        assert_eq!(
            plan(&sealed, &fleet.bob, &bob, true),
            Ok(switch(&fleet.bob, true))
        );
    }
}
