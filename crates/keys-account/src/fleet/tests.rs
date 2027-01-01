//! Tests of the fleet document: the records' byte forms, sealing, and the
//! reader's rules.

use std::collections::BTreeSet;

use keys_pairing::address::{MAX_DISPLAY_NAME_CHARS, MAX_RELAY_URL_BYTES};
use keys_pairing::backup::BackupKeyBinding;
use keys_pairing::hybrid::{KeyId, KeyRole};
use keys_pairing::invite::INVITE_ID_BYTES;
use keys_pairing::keys::SIGNATURE_BYTES;
use keys_pairing::vault_seal::{
    HOLDER_PROOF_BYTES, KEYFILE_KEY_BYTES, MOVE_PROOF_BYTES, MoveKey, PasswordKey, VaultFactors,
};
use keys_pairing::verified_once::VerifiedOnce;
use keys_pairing::{
    AccountKeys, DeviceKeys, DevicePublicKeys, FleetKey, FriendshipKey, Invite, PairingAddress,
    RecoverySecret,
};
use zeroize::Zeroizing;

use super::password::CHANGE_ID_BYTES;
use super::people::MAX_ENDED_DEVICES;
use super::read::FleetRefused;
use super::record::MAX_PEER_HEADS;
use super::*;
use crate::enrolment::{DeviceEnrolment, EnrolmentRequest};
use crate::friendship::{FriendshipPlace, MAX_FRIENDSHIP_TICKET_BYTES};
use crate::statement::{FleetKind, Placement, Statement, StatementError, StatementKind};
use crate::test_support::{
    PASSWORD, PASSWORD_KEY, access, checks, factors, kat_account, kat_device_sync, left,
    rekey_proof, seal_secrets, sign_epoch, stand_in_device_id, unhex, usable_ed25519,
    usable_signing_key, with_ed25519_half,
};
use crate::ticket::WriteAccess;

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
        FleetRecord::VaultEpoch(sign_epoch(
            &self.account,
            &VAULT,
            &doc,
            epoch,
            &KEYFILE_KEY,
            &[],
        ))
    }
}

/// The move key of the stand-in document `doc`, whose epoch's keyfile key is
/// `keyfile_key`.
fn move_key(doc: &[u8; 32], keyfile_key: &[u8; KEYFILE_KEY_BYTES]) -> MoveKey {
    MoveKey::of(keyfile_key, &access(doc).secret)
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
            &FleetRecord::VaultEpoch(sign_epoch(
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

/// Reads `entries` under `anchor` with `memory`, which earlier reads filled,
/// and asserts the read is what one without it makes.
fn read_with_memory(
    fleet: &Fleet,
    anchor: &AccountAnchor,
    memory: &mut VerifiedOnce,
    entries: &[FleetEntry],
) -> FleetRead {
    let remembered =
        memory.scope(|| read_fleet(anchor, &fleet.key, &DOC, Vec::new(), entries.to_vec()));
    let fresh = read_fleet(anchor, &fleet.key, &DOC, Vec::new(), entries.to_vec());
    assert_eq!(remembered.kept, fresh.kept);
    assert_eq!(reasons(&remembered), reasons(&fresh));
    assert_eq!(device_ids(&remembered), device_ids(&fresh));
    assert_eq!(remembered.view.removed, fresh.view.removed);
    remembered
}

/// A device's records, found good while it was enrolled, don't count once
/// it is removed: which key a record is checked under, and whether its
/// signer counts, is decided again on every read.
#[test]
fn records_remembered_from_before_a_removal_dont_count_after_it() {
    let fleet = Fleet::new();
    let bob = fleet.bob.enrolment.device_id();
    let mut entries = fleet.enrolled();
    entries.push(fleet.own(&fleet.bob, 2, &name(&fleet.bob, "Bob's phone")));
    let mut memory = VerifiedOnce::default();
    let before = read_with_memory(&fleet, &fleet.anchor(), &mut memory, &entries);
    assert!(device_ids(&before).contains(&bob));
    assert!(!memory.is_empty());
    entries.push(fleet.own(
        &fleet.alice,
        3,
        &FleetRecord::Tombstone(Tombstone::sign(&fleet.account, &bob)),
    ));
    let after = read_with_memory(&fleet, &fleet.anchor(), &mut memory, &entries);
    assert_eq!(device_ids(&after), [fleet.alice.enrolment.device_id()]);
    assert_eq!(after.view.removed, [bob]);
    assert_eq!(reasons(&after), [FleetRefused::Removed; 2]);
}

/// Records found good under one account identity key count for nothing
/// under another, as after the account's keys are replaced: the identity
/// key is part of what was remembered.
#[test]
fn records_remembered_under_one_identity_dont_count_under_another() {
    let fleet = Fleet::new();
    let mut entries = fleet.enrolled();
    entries.push(fleet.own(&fleet.alice, 2, &fleet.epoch(1, VAULT_DOC)));
    let mut memory = VerifiedOnce::default();
    let ours = read_with_memory(&fleet, &fleet.anchor(), &mut memory, &entries);
    assert_eq!(ours.view.vaults.len(), 1);
    let replaced = AccountAnchor {
        identity: Fleet::new().identity(),
        recovery: fleet.account.recovery_public_key(),
    };
    let theirs = read_with_memory(&fleet, &replaced, &mut memory, &entries);
    assert_eq!(device_ids(&theirs).len(), 0);
    assert_eq!(theirs.view.vaults.len(), 0);
    assert_eq!(theirs.refused.len(), entries.len());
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
        FleetRecord::VaultEpoch(sign_epoch(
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
        vault_password(&device, &VAULT_EPOCH_3, PasswordSlot::A, 1, PASSWORD),
        vault_password(&device, &VAULT_EPOCH_3, PasswordSlot::B, u64::MAX, b""),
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
    const PERSON: PersonId = [0x9e; PERSON_ID_BYTES];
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
        FleetKind::VaultEpoch => FleetRecord::VaultEpoch(sign_epoch(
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
                PersonPin::sign(
                    &fleet.account,
                    fleet.alice.keys.sync_keys(),
                    Verified {
                        keys,
                        salt: [0x5a; PERSON_SALT_BYTES],
                        invited_as: PERSON,
                        at: u64::MAX,
                    },
                )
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
            invite: invite(usable_signing_key(), usable_ed25519()),
            knock: InviteKnock::Opened,
        }),
        FleetKind::VaultSecrets => FleetRecord::VaultSecrets(
            seal_secrets(
                &alice,
                &at,
                &checks(&KEYFILE_KEY, &VAULT, &VAULT_DOC, u64::MAX),
                bob,
                &[b't'; MAX_VAULT_TICKET_BYTES],
                &KEYFILE_KEY,
                &vec![move_key(&DOC, &KEYFILE_KEY); MAX_MOVE_PROOFS],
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
        FleetKind::SealedAccountKeys => FleetRecord::SealedAccountKeys(Box::new(
            SealedAccountKeys::seal(&DOC, &fleet.account, &alice, bob).expect("seals"),
        )),
        FleetKind::AccountReplacement => {
            let new_code = RecoverySecret::generate().expect("rng");
            FleetRecord::AccountReplacement(Box::new(
                AccountReplacement::sign(
                    ReplacementSigner::Change {
                        by: ChangeSigner::Recovery(recovery),
                        new_code: &new_code,
                    },
                    &fleet.identity(),
                    &fleet.account.recovery_public_key(),
                    &AccountKeys::replaced_under(&new_code).expect("rng"),
                    &DOC,
                    &fleet.key,
                    &VAULT_DOC,
                    &fleet.alice.enrolment,
                    std::iter::once(alice).chain((1..MAX_SURVIVORS).map(|_| stand_in_device_id())),
                )
                .expect("signs"),
            ))
        }
        FleetKind::SwitchIntent => FleetRecord::SwitchIntent(SwitchIntent {
            vault_id: VAULT,
            device_id: alice,
            on: true,
        }),
        FleetKind::PersonRemoved => FleetRecord::PersonRemoved(
            PersonRemoved::sign(
                &fleet.account,
                &PERSON,
                &(0..MAX_ENDED_DEVICES)
                    .map(|_| stand_in_device_id())
                    .collect(),
            )
            .remove(0),
        ),
        FleetKind::FriendshipLink => friendship_link(
            &fleet.account,
            &fleet.alice,
            PERSON,
            u64::MAX,
            &[b't'; MAX_FRIENDSHIP_TICKET_BYTES],
        ),
        FleetKind::VaultPassword => vault_password(
            &alice,
            &at,
            PasswordSlot::B,
            u64::MAX,
            &[b'p'; MAX_VAULT_PASSWORD_BYTES],
        ),
        FleetKind::BackupKey => FleetRecord::BackupKey(Box::new(
            BackupKeyBinding::sign(
                recovery,
                &fleet.identity(),
                &fleet.account.recovery_public_key(),
                u32::MAX,
            )
            .expect("signs"),
        )),
    }
}

/// `writer`'s record of `password` as version `version` at `at`, under
/// [`PASSWORD_KEY`].
fn vault_password(
    writer: &DeviceId,
    at: &EpochBinding,
    slot: PasswordSlot,
    version: u64,
    password: &[u8],
) -> FleetRecord {
    let version = PasswordVersion {
        version,
        change_id: [0x3e; CHANGE_ID_BYTES],
    };
    FleetRecord::VaultPassword(Box::new(
        VaultPassword::seal(writer, at, slot, version, &PASSWORD_KEY, password).expect("seals"),
    ))
}

/// `device`'s link, for `account`, from `person` to a friendship at `epoch`.
fn friendship_link(
    account: &AccountKeys,
    device: &Device,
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
    let device = device.keys.sync_keys();
    FleetRecord::FriendshipLink(
        FriendshipLink::sign(account, device, &person, place).expect("a ticket"),
    )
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
fn only_canonical_records_are_written_or_read() {
    let identity = kat_account().identity_public_key();
    let invalid = vec![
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
/// the formats (both halves of a composite signature are signed
/// deterministically).
#[test]
fn account_records_known_answer() {
    let account = kat_account();
    let device = kat_device_sync().device_id();
    let tombstone = FleetRecord::Tombstone(Tombstone::sign(&account, &device))
        .encode()
        .expect("encodes");
    assert_eq!(tombstone, unhex(KAT_TOMBSTONE));
    let checks = EpochChecks {
        holder_proof: KAT_HOLDER_PROOF,
        ..checks(&KEYFILE_KEY, &VAULT, &VAULT_DOC, 3)
    };
    let epoch = |moved_from: Vec<RekeyProof>| {
        FleetRecord::VaultEpoch(VaultEpoch::sign_checked(
            &account,
            &VAULT_EPOCH_3,
            &checks,
            moved_from,
        ))
        .encode()
        .expect("encodes")
    };
    assert_eq!(epoch(vec![]), unhex(KAT_VAULT_EPOCH));
    let bytes = epoch(vec![KAT_REKEY_PROOF]);
    assert_eq!(bytes, unhex(KAT_MOVED_VAULT_EPOCH));
    let identity = account.public_keys().identity;
    let opened = VaultEpoch::open(&bytes, &identity).expect("opens");
    assert_eq!(opened.binding(), VAULT_EPOCH_3);
    assert_eq!(opened.checks(), checks);
    assert_eq!(opened.moved_from(), [KAT_REKEY_PROOF]);
    assert!(opened.commits_to(&KEYFILE_KEY));
    assert!(!opened.commits_to(&KAT_FROM_KEYFILE_KEY));
    // The account signs the commitment and the proofs with the rest: a
    // different one fails it.
    for at in [
        VAULT_EPOCH_FLAG - HOLDER_PROOF_BYTES - 1,
        VAULT_EPOCH_FLAG - 1,
        bytes.len() - SIGNATURE_BYTES - 1,
    ] {
        let mut forged = bytes.clone();
        forged[at] ^= 1;
        assert_eq!(
            VaultEpoch::open(&forged, &identity),
            Err(RecordError::NotAccountSigned),
            "byte {at}"
        );
    }
}

/// A move proof proves exactly its move, and only under the keyfile key and
/// the document secret of the epoch the vault moved from: not under any other
/// (the account identity key's holder has none of the vault's), and not for
/// another vault, new document or new epoch, or other keys there; and a proof
/// claiming another document to move from proves nothing either.
#[test]
fn a_rekey_proof_proves_only_its_move_under_the_old_epochs_keys() {
    const OTHER_KEY: [u8; KEYFILE_KEY_BYTES] = [0x6c; KEYFILE_KEY_BYTES];
    let from_key = KAT_FROM_KEYFILE_KEY;
    let proof = rekey_proof(
        &from_key,
        &VAULT,
        &KAT_FROM_DOC,
        &VAULT_DOC,
        3,
        &KEYFILE_KEY,
    );
    let to = VAULT_EPOCH_3;
    let theirs = checks(&KEYFILE_KEY, &VAULT, &VAULT_DOC, 3);
    let held = move_key(&KAT_FROM_DOC, &from_key);
    assert!(proof.proves(&held, &to, &theirs));
    assert!(proof.claims_from(&KAT_FROM_DOC));
    assert!(!proof.claims_from(&VAULT_DOC));
    // The new epoch's own key, or any other, proves nothing, nor does the
    // old one with another document's secret.
    for key in [KEYFILE_KEY, [0; KEYFILE_KEY_BYTES], OTHER_KEY] {
        assert!(!proof.proves(&move_key(&KAT_FROM_DOC, &key), &to, &theirs));
    }
    assert!(!proof.proves(&move_key(&VAULT_DOC, &from_key), &to, &theirs));
    // Another vault, new document or new epoch.
    for elsewhere in [
        EpochBinding {
            vault_id: [0x7b; 16],
            ..to
        },
        EpochBinding {
            doc_id: [0xd3; 32],
            ..to
        },
        EpochBinding { epoch: 4, ..to },
        EpochBinding { epoch: 2, ..to },
    ] {
        assert!(!proof.proves(&held, &elsewhere, &theirs), "{elsewhere:?}");
    }
    // Another keyfile, or another password key.
    let other_keyfile = checks(&OTHER_KEY, &VAULT, &VAULT_DOC, 3);
    let other_password_key = VaultFactors {
        password_key: PasswordKey::mint().expect("rng"),
        ..factors(&KEYFILE_KEY)
    };
    let other_password_key = to.checks(&other_password_key, &access(&VAULT_DOC).secret);
    assert_eq!(
        other_password_key.keyfile_commitment,
        theirs.keyfile_commitment
    );
    for other in [other_keyfile, other_password_key] {
        assert!(!proof.proves(&held, &to, &other));
    }
    // The same MAC, claiming another document moved from.
    let other_doc = RekeyProof {
        from_doc: [0x98; 32],
        ..proof
    };
    assert!(!other_doc.proves(&held, &to, &theirs));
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
    assert!(!planted.proves(&held, &to, &theirs));
}

/// Whoever holds the account identity key can re-sign a moved epoch, but
/// not swap its commitment under the holder's proof: the proof vouches for
/// the keyfile the holder committed to, so an epoch committing to another
/// key, carrying the same proof, isn't proven to the vault's holders.
#[test]
fn a_moved_epoch_resigned_with_another_commitment_is_unproven() {
    let fleet = Fleet::new();
    let from = left(&KAT_FROM_DOC, &KAT_FROM_KEYFILE_KEY);
    let honest = sign_epoch(&fleet.account, &VAULT, &VAULT_DOC, 3, &KEYFILE_KEY, &[from]);
    let planted_key = [0x6c; KEYFILE_KEY_BYTES];
    let swapped = VaultEpoch::sign_checked(
        &fleet.account,
        &VAULT_EPOCH_3,
        &checks(&planted_key, &VAULT, &VAULT_DOC, 3),
        honest.moved_from().to_vec(),
    );
    let read = |epoch: VaultEpoch| {
        let mut entries = fleet.enrolled();
        entries.push(fleet.own(&fleet.alice, 2, &FleetRecord::VaultEpoch(epoch)));
        fleet.read(entries).view.vaults.remove(0)
    };
    let (honest, swapped) = (read(honest), read(swapped));
    assert!(honest.move_proven_from(&access(&KAT_FROM_DOC), &KAT_FROM_KEYFILE_KEY));
    assert!(swapped.claims_moved_from(&KAT_FROM_DOC));
    assert!(swapped.commits_to(&planted_key));
    assert!(!swapped.move_proven_from(&access(&KAT_FROM_DOC), &KAT_FROM_KEYFILE_KEY));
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
/// epoch, keyfile commitment and holder proof.
const VAULT_EPOCH_FLAG: usize = 16 + 32 + 8 + 32 + HOLDER_PROOF_BYTES;

const VAULT_EPOCH_3: EpochBinding = EpochBinding {
    vault_id: VAULT,
    doc_id: VAULT_DOC,
    epoch: 3,
};
/// Stand-ins, as the account signs the fields without reading them. The
/// proofs' own known answers are in `keys_pairing::vault_seal`.
const KAT_HOLDER_PROOF: [u8; HOLDER_PROOF_BYTES] = [0x4d; HOLDER_PROOF_BYTES];
const KAT_REKEY_PROOF: RekeyProof = RekeyProof {
    from_doc: KAT_FROM_DOC,
    mac: [0x3c; MOVE_PROOF_BYTES],
};

/// The document [`KAT_MOVED_VAULT_EPOCH`] moves from, at epoch 2, and that
/// epoch's keyfile key.
const KAT_FROM_DOC: [u8; 32] = [0x99; 32];
const KAT_FROM_KEYFILE_KEY: [u8; KEYFILE_KEY_BYTES] = [0x6b; KEYFILE_KEY_BYTES];
const KAT_MOVED_VAULT_EPOCH: &str = concat!(
    "7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7ad2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2",
    "d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2000000000000000389148b4dc9e78983",
    "eb5d8857870df09663341b49de1fbf5811ec15b99c250b814d4d4d4d4d4d4d4d",
    "4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d0199999999999999",
    "999999999999999999999999999999999999999999999999993c3c3c3c3c3c3c",
    "3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c180f4c0b016081",
    "3476ce0d06b97de6914fa87ff418670a080076309931f507754668ae14b3ba88",
    "a384a62c8caa60c79e1c60477adcfa2a7300b467977b4e86813c0c9921e4a9a9",
    "0b1f17b4c9ac14080f6129a7687602f430a00829223fa0268fedf6573345b183",
    "130db0fad95aa46fb068ecd811271f9b6f670b435985f1aae70c0ec6ec6bf9f3",
    "ca5f6970e2e162201f15ab90246d583d56b2b63eedbf509acf285952b0e93404",
    "7a67e313d02367ea3975bced4a8fa8f2bdad71a5a98ecb0fc4988c82cc7b95d2",
    "4981e60b1f1a40c538a5897257314a21811a9022b3077afc286f6437afafc586",
    "650574b7aea74350b80f10ba268a767c8d2943b42f3cc4408270650fcb4f8111",
    "9b761e3a039e0fef6e8de51cb755cea3f16f9959eb8b832deff55e79958e2ab8",
    "9abfe4f5808e1b83c62e6b81bfd67f8bf8c4e5e7a78c18d36f4678dc1ca29cbb",
    "e54ac6e66732a5d80219d25fedf98d5b9d770a3d8378c4ee6ca1642df7687790",
    "36107c708347ded877c1b0a6c31d547cecc6694fc2764c703a8f6849940d33b0",
    "4ee0a2346f5694083cf2517700230f6d3c3ccc87b8316571091c196b0d97f2ef",
    "3b69f43336a647e87104020316dea7db74a09dd6166972c7a6fef4a1b23b5a3d",
    "46aaf0d95583ef762fecf2faf502028f2879e46ff2d8a27290a2e324d761ede7",
    "6ca5887268c6964f6b06dd89467891e8e9476a0e0b5fae42797c235eefa4d732",
    "50f229d2275a5bfcaf1f65cbe36e28a3a41a54c08cb1cb85a32bcd79a967e03a",
    "2700b452cf2366a385fef40c713333e37a6b1224ab7c0f94fb37e24512c28184",
    "7a6809e043ac83065894de4d3d25687af4abb3e14cb4bfcb297f943198625044",
    "a1fcf0a4c67c20cae4d4dfa0eb086394513da28bfd58c5eb4ee20ef5eb5309c9",
    "14d147996cc5dfc930152656cb5a85fe26d282e976379bc8e6a3c8c6cebbdd6f",
    "a1aa7357fbb03dacc0fbf6ff3596454efb13f9445c8f8eb00ec51db21de97735",
    "ec431091b44e8bf391c281c84974b2936cd5039003eba3c94f2fe98e484e7c68",
    "4ff568d0f5512aa9d49b263fa5cb2053c2683a6178201944897a7ff63ac5f5c0",
    "38f08a3784fbae8e34d05327110ae32601cdf2e18e0294c3d92c3b63f7b1b334",
    "2fc3f19e2c9f98eabaf17d611064645739ef97b50366e4722586ae748e21e7b7",
    "c963ede0a2f695cbb5c04e744918ed1632933cee60d9b29708d3c85b0c16262c",
    "915b22e34e99835cbd7d45ea19b88c899c6b35fbc0f0703fcc90db686cb63d1d",
    "0a23e65fe436d622c1ebe478d3662e69eca56bc9178f5cd711b23e853cfc099d",
    "601d971bbbf794c4abbe18866ba18e2b57b4c3cf396b1a035c9e08d21eb109c6",
    "7a5bf70a6f33adeed2fe6a00d622bca495d7d8ed8ae5f9b0a815033e887fe519",
    "fde54e549b8aa15729b70725b9d4e39d067612103331d4a70487d2e8f7916fb1",
    "4b04807d6fefab4ccfac27b1b9c35858cdd2fcdf2ec8f192ef4ed629a7275c60",
    "5d31045b44f6c003183615ad57828491a12dce6abb5177e7a9478607ae59c999",
    "9145ac0689e437bfa992be0345c9d6c0452c4be3c029cea14d977144d29563ee",
    "129317dfe63494cb33574d991f187d575bd0cded63139ac96212c233e0a85b0b",
    "8f17ffa3124c051dc0519e76a1f9254dde4006a380546a7760e583c4b40f91d4",
    "a6a43e72ba0896c87caa060bfc36f2d76a0f95a33e4aacb99a0678c4b07c8693",
    "8d58e63f63aadbfeaccb8add427577ecf5a7deedf386aa05c5895a88f0f7f28d",
    "f05176e6dd427d1273e8ba36583c107d8a15b6bc7fd0c90ba84baa76c2a20fbf",
    "b86ea9cbf76789a2e693d3e9d5e35088e866e751be009a72fa60c86e08e879c7",
    "9d83177f9ab886c1f5481447cecca165d7fcf3c26b327c766e7edaaf1a3e1a81",
    "6a4c03144308d37665c92b5c7eff6bec537c97e6d55614433a4e20ea23a68c16",
    "3d91a69ffc4acc083fd1e68506178b56c62a861a3eff198f1930bc0c5021fd22",
    "9669b95fdc6c6d37942d00195b3d0d76611889482f01b37aee834d08be87e182",
    "764b7e82fcf4878b5aaf6bce725746b56320237b4c0377496898047d089e91e9",
    "2b659cf60be11455d74a861e814c755e6b33fd0ccc57c735bb24d29f15229941",
    "d546d705e2bdb8a113577c60de0f0a7f0d228a4d7110cd645633c1cd5f644077",
    "26bf01a1a4b2892cccaa50c5a4c9d20d427d92b4e6bb649dd42075a6d4c6482d",
    "2b08277024a7e1938f49fe8c34a4803badd3a8cdd80e63d918aac5826e0b033b",
    "4a09b0127215fb102f7d1babafa38d10bc20d5ab839a32f5cd0403f8688a3564",
    "a2905b954f7987ce7190f46b7286fd4d0266446e79a2d2bdee2a60ba607ac8a4",
    "ebbccdbe4bfbce49d9a23eb5e8443cd3081640ac4ea4d3784c0a74948cd509c7",
    "24e5af9835491d038929782750b001d9ffd46701a6316d13dd834556c1082e18",
    "c5a43365442752997230a88a2ac1e49e79efdd419f026ee3ac73bf910fb005f3",
    "01e215d2b8f5fee05cbb1120f0c6a0f1b0dc2f2e61008721a2ebcca9e73c8898",
    "8bcabdf58c885d91289274894c7ea5a009a05d70dfdcc1a400a353557b877f24",
    "c96093db5d5825ba619831e150977d2ecf1dcff49e1d5383d787cad3137efbcc",
    "2bb3e27365428421c48929fbc15cad05ca0fbab26dd9c406b3c594be094db3a5",
    "aaa326512f0dae41d92dffe415e5ad40f966f5cb50369ad80b33807b62675781",
    "f63253d4c01c6caaf4a2686da36f39efcc46208f960562845cbecc0c8c61aa15",
    "99796be847ea14ea7fdfb0c60063501b69434b6d4315e21b8f2a9dd2865ae750",
    "eae19a6f83e79e92f1c97231dacfc97fcaec0fc5f1d04c5f0ce10713fdf9abfa",
    "b877694effde3eb70489170eb5ee4f6b2b3a0d6a1753bae5cb59295d499e41b0",
    "9ed92f9f301c901585c005be4ce65ecd48e11dd79775c8ff9ba855ded4df6c65",
    "d142d962a9cefd8439c78892e7fc487962d7d90bbc76317d20d687edd6527c2b",
    "47192782f0e9ee69a89a327e48a60f0cbb5291d715160e012bb22b7cf9d502bb",
    "fbaeaed423b2e8bdf525746a6d09a4f196840923b67afefdbc611332d03f5918",
    "e6ecbbc0ab8aaea2e0267ffc76b42ede17d026755ce791f1e6e2dd2b4c5fbc79",
    "47b04dfdc2dffcd1f3017cc855d6d406e5d83387b97e020b0de1def72444baa3",
    "5e5fcc81ce513690394b2902d8b40e1817bbd3144624e4cce77e7117281f69d0",
    "51e2d7cc36fb7fc26d61160d9863bbbacda33e1757976a5856391db31e336692",
    "8b5416146e8de8c0be3a91835704b70c98978ded04ed88e9976f7f00b590e077",
    "28919bb2c8ab8b1416503941f9a49ebfaf1f889e9e010c32544f7df53c50e2a1",
    "6e1e39c0a2f404a9d86a1e6c6d9039fe4d19f934bba05ae7f58b1b21410d2404",
    "2db24bd61ad14a1fe1b4889facbb114ffb421c7b17edfb5883927bcdf01600af",
    "2aec5059618fea32816a05fb82cad9bad954e5122c2eb835a1399fdbf427387a",
    "89c75783abe16db4c17228501ed6c6e330735eab9c3c7ee84a7ecbadfba866b2",
    "4b4fe6c7439c313aae992439ae088a78b12e521d11689c3bc614f9fef6a8fd43",
    "83de969e0ce54e0e52086c945fa8d535832d6e4a427592d2a580bead4ecab795",
    "942f697c1525cf08619b724de6ddea815630fdf3110777dbab496ae558b7838e",
    "d5f9fa2d689a20dcf513f7bde83e0da613cd36de5f2ca05c74dd80a608c5b1c3",
    "8bf6b7dc9ae4183f651ca6c4245b81f1106806326477cd2fb4728a8d3804f3c7",
    "b2f5da66f87f979072aecde43aa6e20212795f9b19852f067fc16699c89afbd1",
    "83e4299af26307aa4061b4f24b56cdf7adaefcaab2cd799a9fc0811e46a24e08",
    "a12562d62f4625678389db6bb896cccb2dcdfd3ae1a984962669722cdc515ed7",
    "368342126dadb5222d4bc065483cbd18ef9999de2365433d3345c6d7703d5f3c",
    "99e4a2b5df6400ac6fbd32c498b51d097e12e08fe6ce68696786bcbfe2494a1e",
    "536dc001a05381242d263b259058eb48874cad808abadcec763c89ee604d6204",
    "63144e6ffee9f5250dc6c49f8c0cb5add035fa505352afc10c3cf2fd7d597a48",
    "9d99fead67a5f425a45256c3fe00c57cd4d6858a1c183c6ac839b104d8bb6354",
    "4280cd56a42cc728b42b8c4dfebc79226dbb751c62a8d4f1890f97ed506d122a",
    "37f092b4e6ffc8d0ad6ba91243b74d7d0e663201b355b4882a5dc6ea08ff9d70",
    "f710001f31230a848affb69eb959eac55f2ff6b88176b76708a8dec9d403d1cc",
    "97cade4870f080edcaac99e397a4833ab0edf8758aeb576f812eaef90a5e489f",
    "01eb68172605a30b9134ff1e5af7c2f9c2b4cf31cdef7ddab72fdd8e2e72268f",
    "afab21236101e12df6d8f9415ba930b1b6272199990d2338f31d43dbfcc06340",
    "776e2583076345bb554d875dd77f87ac347148f7f5dd6be78994b0506d3d6609",
    "234e55b7b7029c7318993a83c818f3aea894d2b772c4a4a2a53923920aa501aa",
    "60b6fef322d3bf9a811dec5bacd1f7588c6a19cd2832e78d2edcc09ca04a5c76",
    "875a07331802c4d9eee0506e30076046059d4b0471e6f877d254142f8b72d817",
    "a86516a7f20790d3d618465f88b243647e91a3bcd4daef103c47c70042f1fb34",
    "5a5d78e049ad0000000000000000000000000000000000000000000000000000",
    "050e12161b1d16570112091d84ef85ef571ca5227ecba796ce598e2f7971b318",
    "4f63c5a444dbb0e213440c6087e891b0bef1c81864c560b864d3a38f920b25b3",
    "73c84474910e",
);

const KAT_TOMBSTONE: &str = concat!(
    "82f7f6214aa413677f776695cfcca292404d4a5de82895fad9d78f94969d7c53",
    "0211bbee17df55f11a028b9b43afeb1a1077cdb7502c97db0e1844cc2402bb82",
    "ce063b0c0dda98f75de547f2c80c533e13e9332c56915f2e88328205c7a8b993",
    "babac3875ed576eb25f3455c0c02ab1326d193fc198cd797039d30ae477bfc69",
    "fa42e3e43168faf963b99c245a84ad729d4df5ea4e753c98c84b68e6d6e3480a",
    "f53014f025293a8309e38d92c0d558f0b3197bcb83eb242d693c613271fe5ac4",
    "f3264b2b01719442faafe6d3ab4675b2c6990e70b39fa00a4331696c9fa4ca95",
    "fefb1a95160aadeffe861bf1bdedb0dea84d3d54d6289d4158a2fd997432041e",
    "264d2c55de10842345e791a43159f2bfeeed116d9383fa1e9e9eb67084198438",
    "6fde6ce4e9b8495d407911899f26e97ef5498d4867b4797c5d61f9b13c88d00f",
    "f05a27387cd7abf40130dd25bd50c8f20c82255470b95887dcd7e7d87fa48ca5",
    "a8a16e7463cee45aa4f8d24d8e46603740da0658df090d01c1e739a13f7791b2",
    "5f04c937ff5fa325d5fb8b862ee8d379b48d12b723059fec56276f8fd50a75f0",
    "b5a00ace193f004e9738a3e002a1637f83ed55af2c658c4c2ac8c0695c5db4a0",
    "afd3c8b4cc9629e28739e639f8d2b140ec3cb4fea8fe9225e9c266970db45d0d",
    "a3a121ddb70a949c3e5d03afdbe20541c027214acf9ccebe0054a070729bafc1",
    "382791aba622801017d85519d62cdf2db5320475266f268648ffe95923cd075a",
    "9951e10bc02540538ef3c3ef7b8778d75bd2b0698efa7e07b7e47ac70ffe4ac3",
    "13dd431e551f1f5c9e84f57b929cf698b9bbb91e77408db9fe7e05429be4d979",
    "9cbcca62954b9146170ca531fb2813d679cf37787439a3ac977b7ca19bf791c2",
    "df368ea52673a41e5cad48a0ec1ac1e6e65acfb343d3a542c238a70bbd85de12",
    "cb12775624b9fc3b39d35f4f45ed0589a70050040b942a62bddaf6930a8046a9",
    "6b2c12def12aca5cbb31c01c26592a781e54e62d46e41e8c235a16ef42b2f0f2",
    "bbb6a98e15bd046c098529301dd91f7521ffce0b6fa62300e79279ab08b661dc",
    "2babe212fb24dac41045ba2dfe4f3897659b042f80330e1dc86b106cbbda5dbb",
    "c3011128ace9a88f4c83592542fd4907e57238aaa0ff53bd3a8b65e8371f1f92",
    "242c67d11350ffc427069d6e545946e99eac86def420bff8189f37023f75d863",
    "f25550a4526d52b96b6e30a179ed618e2ee4c2f75bd9efea9f42fc269fb6a50a",
    "f39d4a569745d73a93a11288fb9b6b09f0a67e1868dba351f92a01e7ddfaca42",
    "5a74fcc60a0dbe9eca1f0af2cd97618328200db5d9447e70ec61a6eab8f4591f",
    "cf841c3d6e966d55a344cf7f1d31250def27a3054f1948ee5eec516a664c6ee0",
    "10f3e153c325ed3af368d72acabcf96c0c29fe42806597243e9931e01dd87149",
    "e096d5f138f55f31fa6d73e5ee4885cc822fcae65c8c53a4bd7c9f59e6a22625",
    "ac7ce12c8e0e45ba5e430ee0f1905fdfe3e1298021fd17b45ae7ecd6aeed1b41",
    "3b5a33ae6c22c8f5adeafccf728cf303f3d92af3d92d571133671b7f9c94c7cb",
    "b9de6e5fbdd113b7e32f696f9ea24c73b3e7f09b0ab71ea085315d207fe3391e",
    "9b2f9f79f640b645b75f9eba63e5b040ee07c953da707cdffee8177f1afa80a8",
    "2647a03207ec3073edc6a26acbca182b49f8e5e331dff242bf230d4570149bce",
    "5336598912122cb6dfee3aaf74f08c8e3b89ca8640232bb758e0baaf1511c1f4",
    "95ff596ec793e5d8fba70c83eb7fe592cbfee1d8ab397df795a44dcc92dc6041",
    "eddccfe2d488a1bd5a6e6e1463a7dd346eac9525f8dd44cd67db72ad55a3c1cf",
    "0e0697651a1601062cbb9d1007bdc9ed1a59b55472ca77272c8a6ba744db0311",
    "6a0c9e98ab59ddbfb9f6f396e8fdc1a222275faceb8debcc011600123d9f99a2",
    "6a7e894d8e9037b873f59904b6bc2556cb23fbf8077dd53cb0245f1fcae35d03",
    "bfdec58896fbde3ee4a5f379133cfc48f68b652f93ac0228f5e3671b2cbe8054",
    "74cb3e273413e1db3dfa1195abb8e7638ae20df3d71663e5be54a320b5f63521",
    "4953ab2c40f8feca70fb0fdae8613dc93081fd872a6dbc21fc26831aeea97487",
    "51bb735d67174221412a9875ecfecc74b1b0dcdebdfb34a3ce4824ff22053701",
    "738cdaf3a6e8a05eb5afe88d8d6ee8352691fd805e6cd58f5bf91b04b12df044",
    "955b29690eb108b383857f6f730b5f49aae064df774f9a64977f558c89ee83ff",
    "91bbe31712039fdde8501cc3a11970e449f4af9b5b3687bf7c7469d7578754a1",
    "2c62196c734b0b3d33977c81a4b1c869b8b478a003eee73abf7c7c5321dca0a4",
    "784400d1cdccc586a05a1d84bdd1b821cb60052acd343fb6c0631464265c0275",
    "b183e816562f30803d8d3e5bbb4b0c0832c7f48be4d9e91ab79b412c8243c64d",
    "b82eb5710a921db9f67c76a10c0245b2370cb1083004c36e66dfc15b735f5194",
    "5ddbc2c299c9f18ef8ca4d4972f0e8f26fc82962a68b2086de20dd8ecc092b9b",
    "03dee1b8dfba253e7b60746c2f9a6a75c453716dfbf64c497570be2042811524",
    "7f337020dabc0f09d2f8cb4db46023e2a59eed8e3397eef5f34620f083d25d30",
    "a1358348cfd58fa9183016dd3f03d008d6453e954fe18e5c234a1235ef8976ee",
    "a65956780efc8eed01026fcaedfb4a42e55ca663785c8cfb013aed224fbeb6be",
    "b691a6779208410749c50b25fd7d75085550406aff982a2fb4bca11dbc2768e3",
    "80e6181472dab04d32a9017b92c3198f4a82882619b3d0a9e175472797bb9865",
    "9f53f4036c3fcc72c84d24d6f3bd13f96c4e6538a110bfd2b8f6efe69a37418b",
    "ca5dd7b9fd621db1d604db8f44331ca9c94845ee07d8294e9e08969aab3ce4db",
    "526de0554afcb8af1ea0ba86165d6695355c76315323463ce6c5ee5d8296c0b2",
    "8647b7e4a95a5ba20f0bb0d03b1b1966f8361ffeece1dc277d753073809ad580",
    "4c2d5dc6ce514161d238d1e37860c0f6024d74ea25bece06bda2741bc4a9636a",
    "2bb6a91df09473f849c633520795bfb18529febe3b8db801d1e2ba2ec81cd569",
    "3d2d835c8b142164a8c0dee9120a098d7897a172b71d16ba13f889e9907b6215",
    "72b2a4fb4efd4442f3663a4dc37736acc7f3d5b92b166a9be669b9f93984ca7a",
    "82a7e39313056c854ba852969b1e5a94ba6597bfca6d420a5b84be80270f7552",
    "f754d60ffe70b5a60637d2fe56c773279b9d74c7ede28f23ab11afaaba476c22",
    "79973966bb1dfa56dd64d9465387f48f58486e960d63fe72490191418baff53e",
    "f2efe97546295b012fee5e4b50fbade288b7826429602f73d6b2b685c714258d",
    "f48b32678137914ccb733e0450de74022ae0d31ef55383b446123585309b6cfa",
    "2ecca774e5dadac9d5a07e192a10282c36b3d054597330b77456882fd87ecf19",
    "5051884bd4446acd42f1fbcbeb4982160f8e4d713747647adc986dcd812969f0",
    "106f8a0c5a7e6d167ee448399b6d67f4e08887ab09a165ab5b9385c4377ec295",
    "3a7af3a92884ae2a0d8ad02b4669c93004cfe0d97a4040e2cacb726a79825190",
    "5c68771a32e6398dfb80a625d37950cc69b69c69f62435361d7d6c378dc59f78",
    "ff668a1e7e832c3d5c42791ef9038758dbbec8c3271a5d014ef80ca58fe93456",
    "f4f6b487758db70fc9f735754be4a066279b5d3eda3d7187fcb89b9a9f3849f6",
    "a6ce4bee07e025f58944b844fdeadbcf02fb09ffe5163e21f58d48e41e95a811",
    "be67ce9d3e6795943043f3f58a5e30019893bd578eba9554796a956b58708d58",
    "136e647b61dc65c2d4b51d914f8c9f26aa956337905a1538d93cecb3bec83138",
    "fea79399a6f65e0c8e6a15dfbd4758005b8df11a7cc716cdad49b9f9f4b27eb3",
    "34612f18141e221b8a8ad06d24693ef98aa39074226d4478829c1aa0b6aa2714",
    "3520b226fce0a27f87b2d558216d9dc3d5089e8267e32437ab52d9f013c835e5",
    "659a1117c535ff35e62b5e346253b935489f6f494caea5244848d46631b5fd39",
    "91e6befa3575e774e530271c1876439a56ab036e596576423f9bcd4750b9f440",
    "c85e7a919c77d6272862ca93a96da859fbc39882af80b4176245cfa155d1e638",
    "9127f39a0fe3c676f842ddb4e4872076d831f098785e1023071d02805a3ff61c",
    "9ae3c2ab79ef9688bb13f93565800caf82355922c11262277b1e7e4b5c40b4a4",
    "3b34d3a21d7c5da17b8b92c7a4c1bd1454980bdcb7a35ec02af281a34cd98702",
    "ad39109f62b01fa805589a07eb23c8921804ee8001d89d8e299a4db31624124a",
    "ca2f57ae098f1d1370533f494acd95c39c870d85ab8abc947b18a6dc69fccb71",
    "d5df331587d11c44c5f488ea91f924c9f10b7bb973ef0ff6b32899e79619ae1a",
    "d3f40706f1b8494ed96cf31f5383dbddbdf56f0a347a5ffb5266e060e32f76dc",
    "336b9c3ac64011b40d79a9f172ca4ebbf0f426c971c71313dce492204d0978bc",
    "687ceeac78111540262ffa3a50a30b685db791091f99eae19add6e4c241f27d1",
    "13394eeb5385f8b7ed03ced1db232374ed317bb02dc575965747a721db20e32d",
    "8148f26838ea515e0cd3b133050e26d1550c9d7f53f60cf34e50f638a0051ba6",
    "9c6a88452c12b68dc2c2d1616731d7142fd8e2f2f72b6377b6c0ced1f912314c",
    "9fa3dfe427355e7999d1fd2841787bb3c8270000000000000000000000000000",
    "00000000000000050d141b212281702ac1cbe35ad82dc1bbed1a7176b04ea214",
    "507401f4c71a992c89003209ee10825f75cf43ef638ac2b5ecef6deacc011cfb",
    "a2889df381ef5efd59e76f3b01",
);
const KAT_VAULT_EPOCH: &str = concat!(
    "7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7ad2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2",
    "d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2000000000000000389148b4dc9e78983",
    "eb5d8857870df09663341b49de1fbf5811ec15b99c250b814d4d4d4d4d4d4d4d",
    "4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d006c1a10d281834a",
    "df3ea2c08860daeb65de3b697f9df30d60c08b8b71cfa29965fdd368e4e8d7b7",
    "458c447938767e1be44337b74e6c2964d5ef5b9eb3ae148edf9137a1147a8e47",
    "08d1cfa16a5dc787b618c4b0980da160070a36df0f6cfb3f90ff5f3c0fb03b19",
    "5c46072078dae5fb425676bf5e6db20b64c3ae673f44e7ea9cb481834a8cd216",
    "fc98190e6c250c991bdf9bf889d098c37a0f7095a6bbf046f03353c2701663ff",
    "51cf7232513ff9a43e0caeaa994cdfbbe04be34a02087f75c8efa12e3478cc46",
    "3331f4c6f854356a3e48174223b6190c68ec46d1c591b7d132890c11bb7009ad",
    "d0632873712d2f59e24476f24b9dea307bc2bd7e8548d58618d2aead35fc919b",
    "8271d5307221b52a72706301ac65d7bd917f04bbbd7b1e338877f23d3aa95ca6",
    "c893c86cdc2afe31a280b2df6212f71c27211d8910ddaaaeb068cfa9cb6f9b6c",
    "3216427d678c617ac0543bbcf4a1e83b46ebc8a84456dad20e615ee7641ebed7",
    "64abc3e825821949e78d3dc356f2bf02be414d7dc645d5a6299d226d7df34352",
    "6e2101d36e8b780836dd60c9b2ca87cb7df68d0eef51ce3e566c7b5c0eda6f4b",
    "a865079d2baebe7b6bd7fc176c4242f24c02e7bdcc8d7a49df2cc68b4f8e27fc",
    "155d866df04fb22e7be7ce2dc6de0ae7069f16bf4329d424e1657ffb63cf6d07",
    "d129d705956a39175737b417d0e643b4a23a5d9ca27ade2564b5fe453ae79a37",
    "9ede0366353cf2a948f5e0112a665d91552520210d666b30abee132605cd3b29",
    "0d96a6df7e0dd158b1f419a20c6c369d2d201f57bf22001cdba52592118c5dae",
    "72a1f8e677cb41989725d33e00f5edc2583d255cfa43e52239e11df31598c5aa",
    "fe82c0e83d7469432320d48baa71090577b297cea86164ab7fa22ddf5f1226c2",
    "03d603eac6ae4a639c2a286b842e727b272e90734184088396cc5c6ee76f24f6",
    "1f4af4abd50576d48222bff698be8285ee7b863e214243859963abd21ad13506",
    "4fb55ea16810a89229b937add8881f5f5ace739aa83011483f82634a1045b793",
    "f7e2e95b2f45b7d1792b2a545020160b9a8f0d49f600d0da02435804f7841849",
    "91efbf63a8e1a1e251aba3c07022ff26938c47e3d957dede6a6294b5af26e4d3",
    "c6a59f842945e501bae1a473fc57dc73dd0e279b4ad56b0c328d0d924f47b79d",
    "747c88030208e47cd60fabefdb88b5ded48ab891431cc3de70c26398c5992d57",
    "dd6e7704f21177cd0e53c25d1819b93292310a3affbcfe1dcba4c12ad2dffb71",
    "f6e9997333e570d8be411748739c6d1e9ff33cda8e888570a9531d86d99214a1",
    "0d242e893ed362f5a4999f8e6d39a5884f19274d0bc21273c6dc44f9e2d7edd1",
    "e32e1a613162f712e4faf807a25b19f972617317e0ea695a809526b8615d7317",
    "67490afa636744a84006dd7fa4ef93a21d224a51172f2b4474e2a001bf9dae94",
    "caf260b2b0d616314c0b0842d4708def81f210cf6ad4f1ed2a2431920ec3836f",
    "810b66cc9556a6bc0539d14ba16e8aa0b8daeb2c27ceb1bc1eec375bb7000175",
    "a49e9c71329b57711c2a6c1f6164fe35b0caabc449cd81d5ad17095af9519c1a",
    "b94f36d0084d911b98adb4932e479af810e09179c3d32aa1609c91c70119990e",
    "50bc7ad84dff0b519656cdccd8bcf49fd059bd01918166fab7d992c0ba63fc96",
    "cb7a26f4cfef13e4907faa9a92a03c1c4669d25880f841d3a02c4718e7c043d1",
    "eb01639e7209d0adf92fbd156e3f9d44b9c416dbff5f24c4b5bda13fef74ecd1",
    "743020f3879ce611042f99814165f7294e11521c44239b0e2505fb6f6eab7ecd",
    "f2cec8d53c2fe08d048cbb6a235ef95f00d26acc4e016b56f6986b62af95299e",
    "5d78280b9f69a986233798c192526a3805f827376456ae61cf32652445cc3d05",
    "fbea0af8db0786aefb2dd90d1dee7dafe1f144039c23959bf548c1ce736fa522",
    "09f4504b165b949d37d90557120773b7406fa059ebea9a28cd7a9cd22cb2c404",
    "0cf07dc99d49a928780d4807e4143673d50ea20642ffb957a0b1f335468d5383",
    "b1e14a5824eefb233d8798eba81580e73348da89cdb2e92f6f8bc50b2cb82466",
    "edc0c6359df056a646853e6049216e1898899a416d0798a211d2cda6512d9096",
    "fe413fcfc04eac2811d9c56d29c97d899d6f6345b86c755f25f1084ca8ada18f",
    "002bc3c0be1a348a863886863cb7b673a691c0130d763e372d10dacc3f298fea",
    "cc803433bcc23df67e4de636ff0d8949698dba4093606c61ef41d4ddbe6712fc",
    "a98a2c61fe96818f64ececc373a17bc7dce88bf4ce439acd3b22afcc6d4032cf",
    "f05e4d4d18eb4b624f643eda16ea27d210ddf3d2a1eb5842824d9ba2f3631ceb",
    "ed538a79c487b31fa32cc9a8434d71f55fb19cd58c5d1e0bef32ab39c6837c8e",
    "d3b63973a1ffd0afcb433f62148452aa4b7176645d2a09bdee45313056eff926",
    "5efb023cc679f032ff0aaea7598a21690dc9c900e5d767356f29e55707a752d0",
    "3286a550da76bb2362c4c6ef86a3e71984d60223e4d4cd608e57a5b30a7c763f",
    "00124237ed983f7a6a4f1acd4dccfcaad818ef0e33e76453b4af02900eb77b76",
    "a6a0726a85bbce10bd654ac252e053a501ce12fe8e64a21764bf36c0d5ff03da",
    "43cc09e755d5be67215c3aa26260617354ff7ed5d501fd86ae826ebe7bb049b0",
    "ad966f68ede2dd14ede5e559054952b8fb31c95b4dfcb6b35e61fc47c2604348",
    "45e01aa71cfcd812d6632b1536079df74a31066006386336431519557c612066",
    "73ef4f0034254ab08f994cdd9892942ad88f3e533ac480582a95bf1c87d36366",
    "a0bbc1cdf9059b332f180791a81b43ebffcf09c04d2e52180152353a51726a77",
    "106de7b430389d26138a480f2a7a06718df1496d5afe9c4662f76cf0608b6a7f",
    "5307092db0b902b4b1617daf48e4f91da3750f23ad8f12fc91175d0f20f95a36",
    "defbf99cd09bb62d8ebc3794b5407f756cd635805a38b2e684adbecd25071045",
    "efd75ade974e287db67a61afb6726e8b361311ce022c0dddbd863463b46d045c",
    "e89e5b62e5fda963a1246dc2952a9f64216e9ae5f1cae2df9bd0217c119c3913",
    "6cb2603949867ac475af19d2d238396c1f78acc253b66a1931de5b9c692a4fe0",
    "0d43afea59e84a3d9eae0dd23294cd3a5fa253bc781ec9374d1c3f957f1cef7e",
    "4051157184c70f7d9945eb98d7750069d9f26ef07080737b85f1585b2cb39432",
    "25b6d58ea04d2e7e7a8ee28d8fc38d9c91ed0fad2e7c78ac0aaa50665d4c92fd",
    "76ba80186a2c0a7b57a856edd85c6ffdad21f1a3b28874402061fbaf4b0ea538",
    "98bcedd192cc8cc54664c2f56c71e51f63252e498369731123f62b1d2b0a8535",
    "d36044df324f751fa4926adf9d793b90b0395c07db9f2cba497c16cc382f3a89",
    "2587146a09412fba90fd64bda9d3b6e2c8323d7f4545af7e754ad52bbc7bbcca",
    "dda9a17200342d3b8ecc883235c464dc236c65468732c39aeb695f790f233118",
    "3818903f18bf1bdfd74c86bdfd099a23f61c0215f3423228410786edbc0851d7",
    "853468414bdc56c0918d09d43d9162ea88a94cce79166146035c1b7f3f61683d",
    "8d1817a7909f328d6654c2fc423f9d8508e5b34cf17081e819faa10f9676ddfe",
    "b8ae76ed91a08e81b580c291bf48f9b90297a1d8986b7630ce9f82c475c5442a",
    "88562998ff4de90e8110d6954bf1b8a142574d9f94707e16e2865bfb1844a075",
    "c5219f00611add3e69d1920fa87918dff7b49ce0ee847fbdc95ba52d30522961",
    "849d392ddfc615ae3a299f7a008bcb5f2f67231f92bf7f73c3128a6f8f44176b",
    "a1ea2623b582a5434c7cb9a795dc2f49cdc91cdd31d89bfe2a5f45ab2cd338ab",
    "8617dac7a42fe19c99f2bcefe03c24350c21c819c85ad5faa0d2354c4281898a",
    "3fb793112104b5c6ac149eedd245df29cf66c00098f68e28bb0ab13881cb998e",
    "87f1b457bbf0c68955118192179e8d37b8d11d4bb0486d25e12fd372d97c18af",
    "07859efc5a8dd66417396c99ae68ee06fc54c1f52330c2a11514e02d2196f54f",
    "b13dd9dcf0c6014a15fda0b0cdaa6273e73a36b5c70ec6dfeabd754ea0013a00",
    "528fcf70cad48ebbaea64cc7c98fa1a1f84e41afca311c71e10966d6ac3b76ed",
    "d4a9bf087245e62090a61c5c3c07f0922b7ed896c18181f217cf7caf253bca79",
    "ee840a6bd9c16b698b3d837971453fe43b465405d3501e08a7eb8cfc92775032",
    "837bde26b87cb29aadb1dbe097d1fd8a80721308365df2510077020d41db8da3",
    "bdc8e2f913e727ef1b8d2a3c05ef59fb5679c0f786a8edab37c9a62369ca2cc7",
    "e50a22f60cf5102b98ecb0813e5f3035c23cb733c390ea2175e4cb1fb8ad3654",
    "82110f78806829230112e2bb18eec448f5991e04936b5286ef047e27080df0b5",
    "e24ba5ba486c35d4713313fba998be89b73e99fc42a7a7a40ae78d5a3b170b98",
    "45a4c04d2f6ac87772c6b0a80f3a883087140bab45a62183b2d0944fa886e9f7",
    "03dbbce761f792bd77442cc8b600d23caad9a0d0ff5acb6446600e3890953d63",
    "1d56e9b17f47210fcca0496f9fb93f68f1b2f977e930011eede7436ddeb21f23",
    "e39ddc32b1a388f66512272a2c6b76ccda1743595b71b1cb6a739dd9e46ca132",
    "601f81c3cce80000000000000000000000000000000000000000000000000000",
    "080f1416181d85a43d5c3b9c7c02224922db28743c1e889b08fe345b45df11c4",
    "2852d9cdd28839850707e6a9be26c7db3c17719e00e1ce8be57ba9e0193afc6d",
    "82e115fa5c04",
);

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
    // At the bound itself the size check passes, and the entry is opened
    // (padded, it then fails to open): the longest record, which seals to
    // exactly the bound, is never refused for its size.
    let mut longest = fleet.own(&fleet.alice, 2, &info(5));
    longest.value.resize(MAX_SEALED_BYTES, 0);
    let mut entries = fleet.enrolled();
    entries.push(longest);
    assert_eq!(reasons(&fleet.read(entries)), [FleetRefused::NotSealed]);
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
    use keys_pairing::hybrid::{KEM_PUBLIC_BYTES, KEY_ID_BYTES};
    use keys_pairing::invite::INVITE_ID_BYTES;
    use keys_pairing::{AccountPublicKeys, DeviceSyncKeys, Invite, PairingAddress};

    use super::*;
    use crate::test_support::stored;

    const MUM: PersonId = [0x9e; PERSON_ID_BYTES];
    const TOMAS: PersonId = [0x7b; PERSON_ID_BYTES];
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
        identity_key: &[u8; keys_pairing::keys::SIGNING_PUBLIC_KEY_BYTES],
        endpoint: [u8; 32],
        invite_id: [u8; 16],
    ) -> Invite {
        Invite {
            inviter_identity: KeyId::of_signing_key(KeyRole::AccountIdentity, identity_key),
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
            invite: invite(&fleet.identity(), device.enrolment.endpoint_id(), INVITE_ID),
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

    fn received(
        person: PersonId,
        inviter: &[u8; keys_pairing::keys::SIGNING_PUBLIC_KEY_BYTES],
        knock: InviteKnock,
    ) -> FleetRecord {
        FleetRecord::ReceivedInvite(ReceivedInvite {
            person_id: person,
            invite: invite(inviter, usable_ed25519(), [0x2e; 16]),
            knock,
        })
    }

    const SALT: PersonSalt = [0x5a; PERSON_SALT_BYTES];

    /// What a verification of the Person invited as [`MUM`] gave.
    fn verified(keys: &AccountPublicKeys, at: u64) -> Verified {
        Verified {
            keys: keys.clone(),
            salt: SALT,
            invited_as: MUM,
            at,
        }
    }

    /// The id of the Person with `keys` in these tests' pins.
    fn id_of(keys: &AccountPublicKeys) -> PersonId {
        person_id_of(&SALT, keys)
    }

    /// `by`'s pin of `keys`, made at `at`.
    fn pin(fleet: &Fleet, by: &Device, keys: &AccountPublicKeys, at: u64) -> FleetRecord {
        FleetRecord::PersonPin(
            PersonPin::sign(&fleet.account, by.keys.sync_keys(), verified(keys, at))
                .expect("usable keys"),
        )
    }

    fn retired(fleet: &Fleet, person: PersonId) -> FleetRecord {
        FleetRecord::PersonRetired(PersonRetired::sign(&fleet.account, &person))
    }

    /// The account's removal of `person`, whom Alice's device had verified.
    fn removed(fleet: &Fleet, person: PersonId) -> FleetRecord {
        let word_of = BTreeSet::from([fleet.alice.enrolment.device_id()]);
        let [removal] = PersonRemoved::sign(&fleet.account, &person, &word_of)
            .try_into()
            .expect("one record");
        FleetRecord::PersonRemoved(removal)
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

    /// Alice's invites to `count` People with nothing else about them, and
    /// their names.
    fn invited(fleet: &Fleet, count: usize) -> Vec<FleetRecord> {
        (0..=u8::MAX)
            .take(count)
            .flat_map(|n| {
                let person = [n; PERSON_ID_BYTES];
                [
                    issued(fleet, &fleet.alice, person),
                    person_name(person, "Someone"),
                ]
            })
            .collect()
    }

    fn room(fleet: &Fleet, records: &[FleetRecord]) -> Result<(), AccountFull> {
        let mut entries = fleet.enrolled();
        entries.extend(
            (100_u64..)
                .zip(records)
                .map(|(sequence, record)| fleet.own(&fleet.alice, sequence, record)),
        );
        fleet.read(entries).view.room_for_person()
    }

    /// The most People an account takes, nobody having an entry over those
    /// each Person counts for.
    const MOST_PEOPLE: usize = MAX_PEOPLE_ENTRIES / ENTRIES_PER_PERSON;

    #[test]
    fn an_account_takes_people_up_to_its_limit_and_an_end_counts_for_one_entry() {
        let fleet = Fleet::new();
        assert_eq!(room(&fleet, &invited(&fleet, MOST_PEOPLE - 1)), Ok(()));
        assert_eq!(
            room(&fleet, &invited(&fleet, MOST_PEOPLE)),
            Err(AccountFull::People)
        );

        // One Person's room is what as many ended ones take.
        let ends = (0xe0..=u8::MAX).map(|n| retired(&fleet, [n; PERSON_ID_BYTES]));
        let mut records = invited(&fleet, MOST_PEOPLE - 2);
        records.extend(ends.take(ENTRIES_PER_PERSON));
        assert_eq!(room(&fleet, &records), Ok(()));
        records.push(removed(&fleet, [0xd0; PERSON_ID_BYTES]));
        assert_eq!(room(&fleet, &records), Err(AccountFull::People));
    }

    #[test]
    fn a_full_account_has_room_for_the_invite_of_someone_to_be_verified_again() {
        let fleet = Fleet::new();
        // Carol, who isn't enrolled, verified them.
        let carol = Fleet::device(&fleet.account);
        let mut records = invited(&fleet, MOST_PEOPLE - 1);
        records.push(pin(&fleet, &carol, &their_keys(), 1));
        assert_eq!(
            room(&fleet, &records),
            Err(AccountFull::People),
            "invites already wait"
        );

        // People verified rather than invited, but for that one.
        let mut records: Vec<FleetRecord> = (1..MOST_PEOPLE)
            .map(|_| pin(&fleet, &fleet.alice, &their_keys(), 1))
            .collect();
        records.push(pin(&fleet, &carol, &their_keys(), 1));
        assert_eq!(room(&fleet, &records), Ok(()));
        // Once an invite waits, it is the one for them.
        records.extend(invited(&fleet, 1));
        assert_eq!(room(&fleet, &records), Err(AccountFull::People));
    }

    /// Someone to be verified again makes room for one invite, not for any
    /// number of other People.
    #[test]
    fn an_account_with_someone_to_verify_again_still_has_a_limit() {
        let fleet = Fleet::new();
        let carol = Fleet::device(&fleet.account);
        let mut records: Vec<FleetRecord> = (0..MOST_PEOPLE)
            .map(|_| pin(&fleet, &fleet.alice, &their_keys(), 1))
            .collect();
        records.push(pin(&fleet, &carol, &their_keys(), 1));
        assert_eq!(room(&fleet, &records), Err(AccountFull::People));
    }

    /// A removal names every device whose word it ends, in as many records as
    /// they take, each with a slot of its own, and a reader counts them
    /// together.
    #[test]
    fn a_removal_names_any_number_of_devices() {
        let fleet = Fleet::new();
        for (count, records) in [(0, 1), (MAX_ENDED_DEVICES, 1), (MAX_ENDED_DEVICES + 1, 2)] {
            let named: BTreeSet<DeviceId> = (0..count).map(|_| stand_in_device_id()).collect();
            let removals = PersonRemoved::sign(&fleet.account, &MUM, &named);
            assert_eq!(removals.len(), records);
            let mut entries = fleet.enrolled();
            entries.extend((100_u64..).zip(removals).map(|(sequence, removal)| {
                fleet.own(&fleet.alice, sequence, &FleetRecord::PersonRemoved(removal))
            }));
            let read = fleet.read(entries);
            assert!(read.view.people.is_removed(&MUM));
            assert_eq!(read.view.word_on(&MUM), named);
        }
    }

    #[test]
    fn a_removals_devices_are_in_order_and_signed() {
        let fleet = Fleet::new();
        let named = BTreeSet::from([stand_in_device_id(), stand_in_device_id()]);
        let removal = PersonRemoved::sign(&fleet.account, &MUM, &named).remove(0);
        let bytes = FleetRecord::PersonRemoved(removal)
            .encode()
            .expect("encodes");
        let decode =
            |bytes: &[u8]| FleetRecord::decode(FleetKind::PersonRemoved, bytes, &fleet.identity());
        assert!(decode(&bytes).is_ok());
        let first = PERSON_ID_BYTES + 1;
        let mut swapped = bytes.clone();
        swapped[first..first + 2 * KEY_ID_BYTES].rotate_left(KEY_ID_BYTES);
        assert_eq!(decode(&swapped), Err(RecordError::Malformed));
        // One device fewer than the account named.
        let mut fewer = bytes;
        fewer.drain(first..first + KEY_ID_BYTES);
        fewer[PERSON_ID_BYTES] -= 1;
        assert_eq!(decode(&fewer), Err(RecordError::NotAccountSigned));
    }

    #[test]
    fn every_people_record_has_one_byte_form() {
        let fleet = Fleet::new();
        let identity = fleet.identity();
        let records = vec![
            pin(&fleet, &fleet.alice, &their_keys(), VERIFIED_AT),
            retired(&fleet, MUM),
            removed(&fleet, MUM),
            friendship_link(&fleet.account, &fleet.alice, MUM, 1, b"ticket"),
            person_name(MUM, "Mum"),
            issued(&fleet, &fleet.alice, MUM),
            opened(issued(&fleet, &fleet.alice, MUM), usable_ed25519()),
            received(MUM, &their_keys().identity, InviteKnock::Unanswered),
            received(MUM, &their_keys().identity, InviteKnock::Opened),
            received(MUM, &their_keys().identity, InviteKnock::NotOutstanding),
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
        let sign = |keys: &AccountPublicKeys| {
            let device = fleet.alice.keys.sync_keys();
            PersonPin::sign(&fleet.account, device, verified(keys, VERIFIED_AT))
        };
        let mut cases = vec![fleet.account.public_keys()];
        let good = their_keys();
        for bad in [
            [0; keys_pairing::keys::SIGNING_PUBLIC_KEY_BYTES],
            with_ed25519_half(&good.identity, IDENTITY_POINT),
        ] {
            cases.push(AccountPublicKeys {
                identity: bad,
                ..good.clone()
            });
        }
        for keys in cases {
            assert_eq!(sign(&keys), Err(RecordError::Invalid));
        }
        // Any 32 bytes are an SLH-DSA recovery key, so none is refused as
        // unusable.
        for recovery in [[0; 32], IDENTITY_POINT] {
            let keys = AccountPublicKeys {
                recovery,
                ..good.clone()
            };
            assert!(sign(&keys).is_ok());
        }
        // An encryption key that isn't a usable X-Wing key can't be held as
        // a key, so can't be pinned; one in a pin's bytes (here an ML-KEM
        // coefficient not reduced mod q, or a small-order X25519 half) is
        // refused as it is read.
        let bytes = pin(&fleet, &fleet.alice, &good, VERIFIED_AT)
            .encode()
            .expect("encodes");
        let encryption_at = PERSON_SALT_BYTES
            + keys_pairing::keys::SIGNING_PUBLIC_KEY_BYTES
            + keys_pairing::keys::RECOVERY_PUBLIC_KEY_BYTES;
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
            pin(&other, &other.alice, &their_keys(), VERIFIED_AT),
            retired(&other, MUM),
        ] {
            let bytes = record.encode().expect("encodes");
            assert_eq!(
                FleetRecord::decode(record.kind(), &bytes, &fleet.identity()),
                Err(RecordError::NotAccountSigned)
            );
        }
        // A pin of the account's own keys is no pin, whoever signed it.
        let mine = pin(
            &other,
            &other.alice,
            &fleet.account.public_keys(),
            VERIFIED_AT,
        );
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
                &their_keys().identity,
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
        let bytes = received(MUM, &fleet.identity(), InviteKnock::Opened)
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
        let person =
            DeviceSyncKeys::from_stored(&stored(b'S', &[[0x65; 32], [0x66; 32], [0x88; 32]]))
                .expect("sync form");
        // Any 32 bytes are an SLH-DSA recovery key: here an Ed25519 key's.
        let recovery =
            DeviceSyncKeys::from_stored(&stored(b'S', &[[0x76; 32], [0x77; 32], [0x99; 32]]))
                .expect("sync form");
        let keys = AccountPublicKeys {
            identity: person.signing_public_key(),
            recovery: keys_pairing::keys::ed25519_half(&recovery.signing_public_key()),
            encryption: person.relay_public_key(),
        };
        let pin = FleetRecord::PersonPin(
            PersonPin::sign(&account, &kat_device_sync(), verified(&keys, VERIFIED_AT))
                .expect("usable keys"),
        );
        assert_eq!(pin.encode().expect("encodes"), unhex(KAT_PERSON_PIN));
        let retired = FleetRecord::PersonRetired(PersonRetired::sign(&account, &MUM));
        assert_eq!(
            retired.encode().expect("encodes"),
            unhex(KAT_PERSON_RETIRED)
        );
    }

    const KAT_PERSON_PIN: &str = concat!(
        "5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a3bc3e088f259bc111855910ee0b25d9e",
        "4a295a53e9d7ab6405d96e9c03ec186b3ed4da4532dabb9f16131cc6a8a66dd8",
        "a8ec6a4d45d22b5dbc7f511cdb41035bdb3d0f899e716e4cf7dd9c6e12056830",
        "79538b7a6b2fbffa6651a33661c35502e539e9917784dd889086c456b6652caf",
        "f1b7c58a812915ec19bb1dee9c6f11bfcbea454d438dd66b29cd711b70954411",
        "51c7a0d5d31cb9f938e2c5585f7af3170e8cdcda2410fd551a276db0db8b6a0d",
        "ead5065440873b4dc46997a0cd2cb0831b646a66dbc37f8e2842f305cc3ee6b9",
        "a31019b3f6e2b3ff605a62158bdd0219bb099391f584b1b48ed5256304a29a20",
        "f001f2d0e50ac6fa72ea4b8d805a3b781832ad82784037072f11c3a4a7347581",
        "e16d6346268e6d7603a8031f45dd06d0742d4a03d257a3db76d2a045d3dd24a3",
        "7c76f4c18c045878047c6d68a5d5c51854281aaa9d6cf2e8fcd536848232008b",
        "164fdcefbffba4827d99e07cd3640c86697dc5d7428f558f7a632018e3dad911",
        "b60db515b5f6753f0e91056291da65f752d7be47c077ad3ab6bb9c53ceca17a3",
        "37c0f3ac4ce38615b2066e0b59e154772663924791c628fe8e614335178b4e87",
        "0b06fc4c0e2647d1faf2fe766128c879dd3c9bdfcdbec74096cfe79c017da9e0",
        "48b3677e369aa9a7aa8e5822ffbadac2f8447a3c9c867847f8827f6e83398bec",
        "029f717f1a780429e9473c19aff9edf7b72d4842618cfe5aabb1cff5f1ed0302",
        "cc47b167c2038a65c7960fcd2dfacaa4b06b1498342b20fa05e959ca53e6d4ea",
        "8820425e5248df2220bbcb47f4ad73126d533cb773bae1805565d3962e1660d7",
        "c95df96be74fba436db97d6b8c50004000fb7a4fc76734f79eb059ebe09487c8",
        "f8cd0b116ad43777916e723a6ed14a3ba6212c164e61410d0eebad8f5eddf092",
        "cbc0fe83fc9b2bd77e73c1fa1a4c886fc8e0b0b78ec9d57a826e13be7703f925",
        "2a25ca1d335bf6813a6bea7e37dbc279d129a1d648040a46262e054df3b6a7ca",
        "6239c28c22958845bfcada981a670dd09385f50e5c7fd5fd8e0783409ef6c664",
        "bcae8c6a4f5afb77787db04862f7dbb37c750294d4d61a1aa4d5a9fbc4f501ad",
        "a9465fa12568a18973eca5ce50b31616acdbe947de948085b1a22f6fd67d5223",
        "4fd3ead9448622cb8d4a027557b3d7d37126a218861cf904d90ae47faad08731",
        "2c67169250035ad872a1dcf924ca05b5fc25bb5b269f0dfc83dbf8c72664e507",
        "c78c862da9a03b1ef910df0bdf03d847cd825b02f9b299ff33085a0c9f03c908",
        "6fb5e68f1a561b629e56c07fc37fa08bc1253fc64926709e477b66285872e394",
        "a0ca5b46f2a71e92ba67eaf9d40d923de5bdf1f39b6df7cd2c5db3c6dd9079a5",
        "5528951c6bfa2620b9cdcf25345dec0aa0a21f86d54168d7dc169b13f12b7ff1",
        "1a69fc891f3017c4670d44823d59779f45ba3b4d844b0aaa0e01fcc9dd2c6749",
        "89b870ad0d3db12b527f9f0efb6040b977ab6c5781e30851ff71c06914e189eb",
        "470ca07de06c18dfdf87f48c5e144adf8123ef7af3a0e8b98ea786acd785e550",
        "6d38e7c0a7cb0397e64fa389e60f413571b593c0b27891becbfda3d184be2759",
        "b7a9223cce83da0c2416db55097ac0bb7c9789cf35a3c5b0f85d02110ebac566",
        "2fa9109565ed1113bdca0087739c160389d5da6abc4bdff9fec3954aef244c44",
        "b9e5c6333350e305a66855299004db57ff0cdad461c56778dac322adb8702344",
        "f99435dbf01b05c19cb87384eb4c288ab9aa23a3ce03149695e465950ca35149",
        "44c9c2f8f1bbdd93ff5957d41541bbd63ffd40c9efc5f590c056ae627005e99d",
        "9192e30f563626f2f6bf25dd184d525dccf8e2ce996031ba656ff76c48cfbd59",
        "4569218ab0ab2fb8165fa0dd20164f9eeaa525ce0e39a86454ddbe0b2c159e68",
        "e9d7dc44e61d2cd555f4af9a3a822d8934ed3300c1b5efbc69c7713072406c3c",
        "6a37d73d243648fa14a03343c8fa4de06ebee1ae0821ec39c3aa2097c084b76c",
        "8f03b8ff29c3dbf494f8ab91ce1cf159b7f177050f1763934408a0c9925d245d",
        "5927290a9aea94b8581f6596d0a93b69dddbe3bb395354068836e9d13c99c258",
        "fc9502bfbf73ac4fe6d228d96c03195354efe07270e7095944c70541555fba83",
        "d742012bcd3b6eb2fafdc9151c2c9ee333e6f8437afe61fe4652ef4970fe1e4c",
        "25cb6d5f2d0eb6f69b560ec89504d2a180182d544d809d3d803bd67fa9928dd6",
        "ce46989547a7cdaf61c70c9a79438a1b72787f742de6443d9c9d28cf4f1e0ca6",
        "25f168d8f7f3e1dfff6e0e4f5769895fa8fb76e2f39a2a171846632968392f4d",
        "c9cdbae254b403a116764576b8f1bd51a5b988c98b919ce77de56153ddf9f835",
        "1f2d72c50e8f7c1df5901f7c1689f859099028f77207882d7b472f9f6d74396b",
        "c47099a6a3313b85e973d7f12e158a61958773674009efb5bea25a1e9ffe9011",
        "e2b328cfd13718106cfe9f8280b09cb1732104f8afc2ac5a2f7ff56b03f1728f",
        "6ed93972669c34916629ec02e9a56f863e9de17bef0b945ebd43f631060b53f8",
        "dc6aab354155de72949f2f6ab9422c2224aec4b00e715fafe80067a9fe29610a",
        "103b4f1ad22a2b2706b04cd007b7b3645322fbb3093952ac43bc3cd72cb03077",
        "e2d928a14b293cb2f352634985df0c7764449663cddc383558add4ca7b94c64c",
        "595d2d080a86b3e80297d056b88f9afff3f679fe59aa3f12bcc76e3425f42c01",
        "bab690130d0275c77c12b77175aa00ab34b4d9043156cb6dcf0beb0a2949b755",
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
        "69f347166b66c510133d22cfa963ea7600066517289880009e9e9e9e9e9e9e9e",
        "9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e82f7f6214aa41367",
        "7f776695cfcca292404d4a5de82895fad9d78f94969d7c5335ce0ecc766b61e8",
        "9388893537b1f9b164cf9d089c3c1d7df9c1753801cc4a2f949d60257448ae1f",
        "d949eee5c7a17e8f4550bffd42f8bf33b9c26bcb254b8406698f2cd825ee6de3",
        "2c68dd04aaaf401a25330e569f8dcaef018d8f2b54469f6e8886f7d3728a8e82",
        "479dc269321aa49e74494b459568e8593480d2cf619f367207757d3353311cd7",
        "fe3813cacecdadd07f3daf748f60b1310d4d3d9c389c6fb35777a321a58c57e1",
        "0ea7efc7745cae6e9a0e2aa1579734408e3ffec3cfe275dcb1638f871edb7170",
        "dc3597857a51866a7cb61ccb49c367083ef61ef036f16523bed395e85ff612de",
        "5846fad73fd31dd1ef26e4837e9ed3e985b5b6814a0a905c416be10863f25412",
        "15868905ada1fc7b402c29030e0dc0c9217507efbe9254d9d4c7f3cfe5678e82",
        "68d0bbe954cf183529ffabfe86a00599f40821535fa4094b8f0e2082f18acf05",
        "91302d6037d9abd4e29d2821ae4b72e7e644c31c1a816e482cc7d7bb2cbfda3a",
        "1bd044dddd1145380eb91d3600e9d6a2db6aeb938f387d7eb817b14d8b3cf38c",
        "618f46596f49a356b6109adbe5f29c45d756170924974c5d563e567066d7cb7b",
        "eb4440c29e7618de9cd8409113f268f2d4d439c93555a0bcb7390d8a13c26fe0",
        "69b61ec48568f4c0babb5a7695e0b2c94d2b1d8a2ede2845651defefc6daec31",
        "703dfad01480d9edc2e5ef578b203948a62ea073804f1cf570b6cf0f8b5aecb2",
        "da8a99d84aab71ac1003c3091ffb4808c8957fa68aa8468660a71837e5006540",
        "c00995a2dba7faf23c1dea2137c489be44e92914aa571e9e791bc47fec4ec125",
        "8e1d0a0b38c64fce6fc0e19ee09f5e1c7fc51fa01d12575fc6371a1159563b9e",
        "3c0aba148dfd4e62de4d8f6deeed503fa676c70328efac1d06319d11d7858c4c",
        "7ae3f3914ee3363a611b7940f415774ebcf433ad249b98c5c1627b194fdc9ead",
        "68307ccf1335a55851f8ee54480c2a4a61ebc01bf7d5e7d8bbff4817ac851cda",
        "f24fb1973252f54af945b31c451d395085d06cf71c0957df20f26d20ef3e4de4",
        "06bc2a65b62cdfad057575d9189e44458c63c6a227588f60fdcd9cd855e7ca76",
        "704a964d0f3c39dbd8ecb1fd1a9667be25874605448ea0c324b11152ec07b13b",
        "a1bc34120e16e58c83734507b199db220227758731d8b25a97671c78830470f4",
        "4b79fc6cffe6db7c8ab52fe0cc602be5a6252b8ac4f11e2906edbcd94a62e0b7",
        "d4ad022b10e405267e8da06aa9477cb6e726cdf595e8b0b6332a7b2dea70b2f7",
        "e0c9439034af54a71d30157ab048b49650544e2075898303afc39b32c5582348",
        "3dafcff9aabd9cd5d6ae6fbc9a283b000e88fdc640dce561bf4b9b04f6ccb7e2",
        "71d6d90f0b09eee5e95229b72a0520918707e7d375cf6c0215c596d537b2bc6f",
        "f79590471fc340556b37ea68949d93d9a98f7ab7f32a8c8335f76b1cf611a7b0",
        "73ce0789d58019ee1f211245a23035961b55e5f1f2375d230a507c28b568afbe",
        "26e7eb443a7dbb53933a9667c732a9935c9a63b65a19e9cac8dca8d79d2f076a",
        "d54a3cfe0f74d9a5eacd4c95bd9788e56b7d698d7659cff86967c253c8dd84d9",
        "be3601415f20931fc5632202efc0e5b0d9ec889a0257c1950e9d0871eefe9973",
        "150c4b636c41191110bff99398e428c103c7c51ed29194a7c0398ecf5b0affa6",
        "9a2ece6ed0c31525c11e1856557028ab28f2add1e3e639fa78903711a5a129a9",
        "7c453a25199a3dffebf63e780363df98f26c7483156a5e48f7b3f72e7d52b5b3",
        "5413e759be29d8bc213a6f23328b17c384bcd9d7755af9d9cbd1182f83ce9f84",
        "839e2a25c6c3462c78bfc61bbbf746a20663cfe73a61c6fcac1c65b604dc5efe",
        "13dce59bab2cdee453ee1d0a040b43b0c95a261979bcfe18adbc536413c3669c",
        "1edf8dad54681a78575b9d1b2a0a91107ef7983ae4f287e7842b30ba653dd99a",
        "d53a9b06e51ca34c79e18d252775573d60ada9abf5b5a82457399e7c00eea4af",
        "4d49cb0604deffec33f4c39d3a336577ec167a943665012feb41df6c0e2f2de5",
        "8789cbf3feb2cd32e6faabc0abf22e96cb4ed466792d2a62367c8c7286a23679",
        "7b522caf30f04c8e3b16509a5adc831e360ad7cb6818f3eb549a714e44cf53f4",
        "ce75c34780f5450bfa497333d73324784132b5218dacc14072ff0024c8fc7823",
        "90c84c8f01332f2f923e6a68b59fb7b71e64ba8314219d1ee097ae3f0f1e35d0",
        "10e10969bdd2e188dcd3ce50c69d48fcd2110c20fcabd8adbcf9e3f1654a491e",
        "9329fbaf7b04c559ca13093a502854d1fb9a5ba0550b4455b9cb1d5a2458afb9",
        "4f225ffdfa19e5ed9ceac81c0cb0b5694486037c8fa115f344b19d16258e5781",
        "ee937d1f75f5189d20227a50cadd05bafe8702ed5e80f5c0a40f8f2b2eae92c5",
        "8236a2bd18718c3b40dd23645010dbceb647009681a9988436e675075a518b74",
        "9763605c971bccb04e952a169ce35a88e86920e3860795db271dd8bf05cf3b90",
        "5cbab33db5399d35d73261ecb5514df0a4c1629e4fc87088dec510e00b976c8f",
        "2d1ee4f0bb14c5020af55393c78971a43bc6456897b4da74a50614dc72d05145",
        "0f6bdad1d2646d85e6522b01614ffc269214872fd0ecb98f7512e1b6ce071574",
        "6f88f80b60280f0554ab8fde9f10fda10bd3ea93673dfe8b54fdce352f19debe",
        "5ede98ab27e645df222e8b69ca73ebfa5518551d9a26a985b2abb0dd6f2fd991",
        "151ea0f86f735dbfee2edc1479534608963859c60e77c15e19d695956d9ec3dd",
        "734bc08196f7ea3649c09290426184d42dc40a7114a165ab3c4cc577cd9459d9",
        "6c5f5384d5b987ae2d773f960d6d7b9e985e98eb6580a54e74e69a2999e10c91",
        "b18ed75283763076f460a10d01cf5b07bce20983331fe308b5526fe5d80cc509",
        "f20e3f61bda6a2b3fd2ec827883f17e16dc24c9f999fc21c936d81e8c4e8ea18",
        "10363c0649a71d424ee971983e2a91d6ee03d6fe6d4b3eb7ef7d2c61dc7c4bd6",
        "a9d59d463932ae83a88aaff15353a60d3793f19e6309c6744c413aee3ebad85b",
        "2e5a3ac1bf8993f6bc5c8b384dc97b46faa30e2227d099b87c68a55f5b826b17",
        "d0bb933cdc514bd5aa090b43abc911c461ddad2113d08ba43c9e07f396c14435",
        "edd534bf55bc0481045770cfb86355103535a8e3778f7d2d385a3c73e5f17052",
        "18b0fe4499a3efea34c1959b188821081e81504f8cd391b3240fded048c0cd13",
        "d22b8fd278136d29b60768fbd9d930634caaf316a7ff181b909801e148df9f85",
        "3a8538da8a370c2ab0121a14d30e441df6172c0c680edc5ce34a5f0a8e298177",
        "8a6944efccbea3972cbcf634f5a6b1bd7d02f42d940e3df5b4cb74f05a6fd934",
        "fc624683ce974fda0875ee106b858ddeb269cb946583479c893e8e839022a2c5",
        "647e8e2fb1228543b9a7c210dd3bc45d0192eec2fb43873a8213c54e417c1656",
        "2389c40536b0a8d6b96cf498fea96b623295da292aa46dbfb475e548d588089e",
        "02063748fc52d04d85a96333b3c5439d6ac7ac1d563baf90412d363070ba9b61",
        "80ecec64d7d912b06d280ef4eff93326aec1ca98a6b76d437c483f6359a70a40",
        "e4000b7060578c220416792fea459bb7007c2ef45802ec9aa411fd6b4bf4c5e2",
        "2c3f77947213a56b85e99911615c66eacef6125742e4cebc7404d6d0523c8aba",
        "0d19785d24b510eb475e2f87707ee3de8b846433b44ad870c3a4832e81453fcd",
        "fa7bfe8324461f8b15893e476f4ac63aef5fb829d5a04ed8119c3fbf4d377801",
        "312882cd6dbb903ad25015eaff73ee9d1dab5c885605c3fa7896e7ff67a1fc8f",
        "e0aa25339dfc005e3e44d7e0155a6d6febb2a393ea29b5f3cda950527397d367",
        "3b005136bcd39731fec5a37e06b0ee6ad419b78f3733d6daf61889ffa7c6774d",
        "ba3ecf3b5126e102732281d36122846d73d16a9151e22456e154b802153555a0",
        "2b364cbe51fab4c86c0a30193dda26db71d6ce49449246df263f1d200dfc3bc3",
        "c877be18e8baa81abc9abec2962e4e72ec22427d0259844a04d4c29f2cfdc619",
        "fc287d357a73f28501099b69f3df5f0d7006e43f4c06c9f52f23fba3b2659693",
        "b7ddc67cb8d7bd6bdd04a07a1550a3b31a03e31d08c170a38eb7bbeffe7759c0",
        "f539ccb04ab824b68aa5a6d5a25c0a2ced621c234f0190bef750de8147aadcfe",
        "b349c5e5a3e56b2d51ae4706c841678b70a73a96ca311dbb2c5e9faafc078b1f",
        "1a10b0ff4524bed9258966df96922c2df569ce3a267c3763e8811e8901596865",
        "10f9bc0632d669b56e4ff2410ab3b1209b2372690f46bb8c0f40d8d896c0c6c6",
        "6ba4a0cba70e7e688bd3952517b520cf95d79cd74f63c216321ce9ab48429043",
        "a37ff7fdabd1b105bb4481147ed2e9249382605f15761e0c1ce3e822f5c686d0",
        "59be7329538caa62c06219aea893215c8a07af7242866b65d46e01ac53905f92",
        "471689fe683960e901180e4287eb09cf91197d07280475a1324a5c3ed4aa8f95",
        "7e9275d2c679a1480b98f94b6f3759263446d5c8d4ac64b68e1347df1480f978",
        "932f00b7609f10de932a1690353d816f9a8ea7daca52eb98fa7ea39d99ba9260",
        "a0a4fa424a7d63bc1232586b6d767a9ebcc4c6faff30b22b3361c3ef131e25ce",
        "0e141ab5b60b515c6a99aab4c7e0edee0000000000000000000000000000000d",
        "0f14181d2881f98b3ecb78db4252864c4f8a0ae8ef793e3fc4b25c5ddb6d6be0",
        "4779376d53c7ea53f992d15d88f8b76e3936d049d73dca34e33c1b308af11c70",
        "25d2a849033b9073b0e39676dcda458e7b01abf1ab4a2769cfa3a37621c34754",
        "2ba9cc7705a4d3d543479ce27783107ffa148513aa8f99e1e39baf6eda3ec2ce",
        "74006b39df118b1c829ee3d0bc7c7b802b20b060c023b8a054d5e07657fa1237",
        "62846d693268ceacfcd3118dfe5a823c2e4da3089d0f73a3ea45e626db062f71",
        "76d22f83ceb051a7fa0f9ee765b44a83760e401ee0ee325a53436a45bbbf863f",
        "481c873372e18f11b01048662ce5f7c3dc0a3867e105cef62992c3c6fe9d207d",
        "f22b38ca75625df0ce7a66b3172944727141e0c23bd331c69944bf8bfb3d1f4e",
        "e7871407e8bf600555ed2c740b9d606537be1edd9f7beae4c74a6b4858bef1d8",
        "c0b743991935cc99aa1573a6330839cb0c6ef4239d07ccef904ba32e6e77ad67",
        "a1722d9164b4f66997cf3495fefde0f766f40dd0944bf67e3054576f2eba2479",
        "a6bc4bced607591904bf46be8146c0163c1ac1ebffa38b7bfe0d9f6e68868206",
        "057005ad4d47d1f9ebe491bbe0e1c67eaa0d410193c37f5485fb998adba13a7c",
        "7fdc93d1a563e8ade9aac3fd3300abb7d0a01939fc02135c4c08fd5d034e4ca4",
        "f6a0206a72dabdd53f4c9d67209c20b1ef1e64e95c95b85e996e71fbd757e227",
        "f605dd60a0d26105638c1f35d8387a0bf0ac1f2b3d50588a1fb25b50281e7040",
        "532185481a8847cefd7fc9a8a23ea63c763f752a362cc8cb68ef72b691530cf4",
        "1db5c3f294e3f1d810e7583af0cd512bc7d24bbeeb587de4142476be34f71aea",
        "3b0e70e459c14bdb973a0b3831ae4f92b1326415d064e1db53aa42a8d89bef7f",
        "c1642d48522036efd28e42d030144a2bafc372ee9b80c653f5ce9139e8865516",
        "c1153fc0524d9c2692a28ea1df9147334a0edcdd39ec6eaf2553da0d439e577b",
        "ef4d929bd5ae18f1dd65b287123c88e90ceaa3d32e43abb6fe27aff3b792fe13",
        "c674e0d22748f2ff841964f0e5f76e9526cf6e902acff7e9765c7d008af33ead",
        "351c31804c777eadc1d12f4310064023166f72893095c4a6890f65d575a26f54",
        "b7afae747bf87052ac9bc6e473bc69e13903d087cebe10cfa613888ff2fb1eef",
        "1f8b6ebdc8bf501e768520a916774e99be74cfad9d8b9fab2c8fa476580b2869",
        "0344e67fb4fbde6978636fabce264315a82b93e7c890d28b4918ab0377fd4cf2",
        "7d4e5edd3421482f1bf197fcb85ecf46ba6a8cb8a09986e95a6cdc194b401259",
        "1bd0a1281e089a8cf861d3011298b87eee9088e2907185edcef7a2bdaace4cac",
        "0ab6bf50f7ee8f3318bab8fb5658a8c94ad7361c54d890ca04a7c833e75b30c6",
        "f4ecb50afb7affa30d9608a0b16da3f56682892260a5b1ca816a81bcbf69c6f6",
        "b82ae6104069bd89b1c76b33f15a656c637494c4d8842294950131b93bbcc2fb",
        "9909e1ec6becf52e325887b182749733fcb26fe434eee620402c753049972674",
        "5aa1f50461f827b1d7deb6bbad108c6e255f7629f6762bea9de2d89002c68d39",
        "266716f9762f91da4b05f195f49c7a806ea5c3ffdb7b37688ef5458fe3a872d4",
        "cd1e65a34e3f0ef5ebec08877a66d06172315c8b3ca5dfac9d814f2062bb09f7",
        "44fbddf009ea5c97530ab9c2e90037c86a392f16e037a5d6ff52cbba8a6d4708",
        "c5e34bb03a2c63b686634541b3b71a0372c5fd4af670ccfc082c9223eb9142a6",
        "58ea77d56ab7a3c52fbc5c7059683c91e4826b5528533603e9bf3bcc923d29a3",
        "90ae1d43075b5d58d778644e222f5e6a231b948931534d29c9783852fbb88fae",
        "5603924cbc41c719b0bff7f3c9dc1972e83f0420caadbfd4c9105403069fea63",
        "69c2e28678933c5df3598d3858a929b2fb8cadf5235ff5701cedc2eeab2864cd",
        "3e76e7c2e41e1b57b083dd298cd5b41b87eb64e349675f3127135c89678f09f2",
        "2ca0775f3fe35637fbeec8dc0fc8f9dcebcd07c1d23a38c8a99c0438cffc183b",
        "bcfaf4c41abfd58e132c757c20203c266da48399f3e923b73176d1d8649f475d",
        "19c56fc0846d1c155e28079239609be6e5eadea4d5ed9238b676ea47c46a94e9",
        "c82e514b330a16832fca51439fa77f37267ec6344fda74beecec898330ef2f8c",
        "8aa5ea963b5f323742c1c37a057ee179d6021282a0a3659c773a086dc6d533c6",
        "2d53a56ecc67e019d2a6a4555d246323a701220711c6f87816dc298885e03b6e",
        "5ab444209acb0b8caa075535f7181f8775d45f96cda2f6eed7c0ddf2e78b81cf",
        "99f6374fda3ffb8326e37b936c32b8ddc7848a575a177e57b2dd124f08cfcc28",
        "bf0197f38afa67544763417f3e094cea21f48d65a1eff9b2dd0e51dceb72c024",
        "4a929e739ab9d5932c9155300fbf9f58eed57fc9dc56df3d0470d18617855d15",
        "de374724b7b6b6803a35b547d50a49a4b608c041447ad063640f31b3e9f719ff",
        "bce7f8db271d174f0043da40a8117101404310f77ba5f9bbdf0296c9627aa0d6",
        "dcbca1118013fb26c9571acb584bd0700b7c3d6fb132dcbd7af2e413887f8aad",
        "101d4b054481e74ac8d58cabc03e00692b20d37f10d83fa0c18b90648e46d039",
        "333a8e3d79920344a3705891fae9aae57d7b2b0915a7dfe8960dd1cb8544b669",
        "7c94443f7bc693247a9d1457d1686d8cdb1f794bbcd62bb2726b806819af812e",
        "d499430549c6b9da130ad87396ba93230cbbd1ba91cb57c213cc24d1d2897480",
        "c3283084a3c620acc5a441d27844c11f6b182ab7701bf73994dc78dd82174500",
        "887f049434a21a3ea3838f746f698c499c358bfbfc2d99b7b32a7330f386c5e0",
        "7021f79ef003a5ecb85f754d3abc5db64655f9a39ec7c79fdc2f79524e128a40",
        "df94551b26fafc3c4c63fcc41cfeed992f12ef17d10690d0baa50819a43de48f",
        "51eac0bda1b4733067e8635176d58783bf648efd067975ae3cace51bd735cd25",
        "f9140d6f0c73fba5b3ececbd9768b8b2b1526e71412a5f064ff263137064ccbe",
        "41cf1e6e2d910ebd70e5ca0a973983e28271248a522a2a75f3681d1085c8e079",
        "03f7bafd3538bf9da8f10664253d15d5078391ee2d4a62d319b19f15f2cedddb",
        "7cbe2ab7567b53e16491f82079d2a29a17f6b2fdf6daf787d92b27f618400342",
        "b6201f928376ec9268e127dd1dce20ad34cd351905ba5c603ab18e1875f3789e",
        "4f5ff77f109bed7ffd26c3ca196b7bd500e459c6f357261c45d47419e8f511e3",
        "2b4188ac13e4bb2dc9137b5fbeb4ad688b0a7a693c7ba824cc27f065de78127d",
        "328edcde08ab816365a688160c266f8a249ab2d9e9806e15e127e4b2e9337b70",
        "85f7ad74be325b9f77abd46a17e22426fc20bc724988f152bcd3041f05e9b7d1",
        "d117e80481038ab7813b6305790d53f1a67c2abbab39b7f68949fbcfa466d199",
        "c2f1f49bf0c88339625298494ea57219e52c3151efa51d5791c7d0fcbf027a88",
        "f803e364c572fcd4c68d08e38252ba76b09e22e0202734516328a537c9cf848a",
        "33f7eafdbb87d4b166b3d6c1c8c2fe1d279bc7b36c27fcf1d8f00d36aebeb46a",
        "b42f6df8b31cb9f0faed9f4e6b9312dde806b85231a880d4bbeaeb3d60b0eede",
        "531223bf01906d7dbdc61d7514f109010bd965bfb2455d533ea3dc9cd926b062",
        "7c5894703cf0b5173a79a2bb4d37493fa47c84fbf14b56dc8b2d9b0614b582ef",
        "59ddf36bb58c49c8e46e26cb96f1ff4b51f7fc857b5b362a3e381380fb22bd73",
        "4dfab3b500b64bff4373916f761395b1fb674956142dd2b6fe22c271927fde24",
        "734ad043317328d53a85b8060b6166b3aad7e20e93829156df27b422a2ff4c9c",
        "233d2bc7cb3e1d252cf2a559ca7fd82a068f216ac30d6a7c7331d5d3e65fd94f",
        "c41346b25cad3a496fcc6b1c003816c7c9861b12500b0067a51476ca941f88c5",
        "21df18d433d6223ef1d0fbdd9424e293404c0fc4fa77587a4f11c8b713d13132",
        "4c71361e6846c53eb01a746fa4b9528c146440e29d807afb0a5c0b97402ecff0",
        "5632ac15058943f8bb7c001662352ba31b18e2296be315415f09df82840f2f29",
        "45dbdbeb81f3c64f7d70c5fa0dbeaca008b34d35647b288cd31d270e9842582a",
        "7fa02787bf77e9907948fbdac85fef2b2d7b2d0054bd2a44001098bc05968914",
        "f6385898954e6fb896cf6c9f92028f510216a3d983d5d6b8cc1804c4d314782f",
        "dabc8cf4b453b8a4db265f8643b60456946d4bb190d33b5900c4cae636dbcf13",
        "b00232d2f17a6ecf92d60bb0505b0654e27df4cb2cb74d8314c6a1024c322ae7",
        "ecc7b3252c8d8aab2c3cbedf984a45d22f7d3b5ff7ec861b182e037c3a5f2187",
        "1c26e2d5d6dccda8f157dda3b24f8a9d66187f994fb9d5b5aa7bf2f032d35f0d",
        "ce71453a5cc9fde16dada2d0a32018eb27530cb43c7085ce98ca6e81208d55fe",
        "2ee6b9a4f4d50b9e7b92755911059f235c25c4ff3a7151fbd7645120a693cda2",
        "bcc3dad9f7fd5217ac12ab723bfad05cc1e37bdf8e722fd206a2ee0b69c4802b",
        "ea9ed154754127f85a16e75f9dd8e67c999e944aecda25701986dc03b7a94624",
        "be07cfc575adb4165a5ece04e0b4aec9aa100c404b92f752a7f18a5287b68846",
        "f3f2807d823d6b0d79169c34cc92e19f6c99a6c91a3c68a30deb1d087076a6f8",
        "95cda29c4a7b9a5e8e03cc3588703aaa08a7260ae923baf4000d17293c405d71",
        "768e98abe007214f55d4ec0b1364657dc2ecf1125669c1de10169af9ff000000",
        "0000000000000000000000000310161e2328f4ff6f321041afde27709d876e1c",
        "15a59e08e44075376a2ef103dce6f4c7d5f01305b190ca0a682c174c0f0c99d3",
        "55f42b0bd0518efb3880c71c12b1700ba803",
    );
    const KAT_PERSON_RETIRED: &str = concat!(
        "9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e9e",
        "a61826f0ae7c105cb2fc3f603ed40cde7415be4d4f4dcae47ec0198853c5c687",
        "f8e894d2a5cfc222913addbb4241ccb934eca2b76c3971e7c14f859073088557",
        "cde4585543e03e16555d2f0566cbe8f68cbabbf56dd38bf48e4af1ed04fbd518",
        "5fd4ba1f30568df6448befc19966c48172f18bfe570f315d8ce3402958c3f446",
        "836242009f1c6caf3194aac2d832096d9476419a3cc5203c6f98f36ffd291233",
        "ba7064089bda42090b9992dae41b22b85da1707e852c6a3add19d13e2b0154be",
        "e7a51daa579435b5b9b298a75be281b219695f4bc111161243c71846fc3be63f",
        "cc98dec364d4485c22d74651b0f093bf68a0a58b780fc9807f570649f3ad7633",
        "9be23097be7cc431d9da522ec814ec52aa28244b1dd10e0a13869f207790774c",
        "e2427139fcc2ef5fa9d7c0c9b595a21d68d875b236cf58a9ae245af5b8cf712a",
        "7a673ff87f6f66e16ba34b86218097fff2bb7eb1407626edfddd1c27257e6f8b",
        "f3aacfc4b909d741297b14f9aca5e538d0e9d40789bf485bf335f161a8166324",
        "2631c40a50c8519c002ff2143789e3e473dca64ebe0d1540ad4536f4fbd1583c",
        "28a9b8c71d40b4b280ca36888770b1c0f4547c3485576ea24fb8ab8eaff38265",
        "67dd6820282d920d622c4169f0e48ea64cb0c3905807faeff2b62fb55ad46c2d",
        "217c6259b5fc4b00baa40897a823d7f9b2c950361872beb5dec03b33ef42096d",
        "8dbd708e06e7db20a31b475f2d5091c4be6ef093a9ac5314d0570276accb301a",
        "4a64777a06904552b66ea782fc6539db95dbceaadadf12be0d643831432e7fb8",
        "dd6a37de2d3fc5a61a284d7130f46be9f23dc468349e334cc35ef6b5054f0702",
        "980c70fa3bd4436e79748600751265aa245e2853702d2dc6438e6a71f1cb5519",
        "c7c6e513f5b7c676596610b20970b75068474905c9feba9fb441a7da3cda16b3",
        "53113c95026b54bdee1aad0103fecf025456fa5bbace03d2f863b77ba8de95e8",
        "224705719d769d2ad9c35abff53ce3abfbfbd4b780066e641de5fb1f7816958a",
        "9f48abd28b06331ad846b1f75eb86fcdf6bf98b61edd27a1599cfc4ae55ecde0",
        "35e5aafee2a47807f247df463c29025e57788e6f22e8036e849c8bffb64fea3c",
        "e239a31934b6f97eca47b3f1211f4daab8b53dcd0cd4e3f56524a87cc5574ac4",
        "4f5ac67c4ecd73fe861dc2742a3a4e320dd8e69c185276e458762b0ddf786b1b",
        "a5b91eb7b26bfa56e8b933549993670b7a1faeb9d200813e6a3ebbc9bd657145",
        "b7956a1cd657cf8c3bce55674530660f105267577fc619a16fef44f238416001",
        "44c00844e4c5ea2a477d2b4b4a4dc2e2f59a8e601d80905795fe976216775ac3",
        "19d31b62c2e12181be0378714a36119b300131df82ce646e9a97305c15246a92",
        "0d294e600055fb90a6a7cb35195b6d5f9744469a30b55b208658b0582960022c",
        "c2488a259938f0d4c26386937e9617b7aed59b7b9aa51dbd0b1e4151fbd41240",
        "ceabd5bd4cae459ab539603373d29b37efefae3cb53e40abff7c1e8fc36832ce",
        "276abd77dc6814cb6231dd3b4b2c70de4ca5f5326e9e52ce109e3123bd1f6fb2",
        "a3143abef37fa507bbf8360f2397f5d50c72344fcc104f9bae6580756b9d9465",
        "a63eea5334bffb904573df3f6e060264058c9edaca745bfd29fa4ab3eee900eb",
        "86d1e243c02f76ccf52f554eacaa372b506bb4a09053ed174dd4fbb8347a6db7",
        "18f0cbef7a89d96d12399a75b8055a1db29d9cca68fb64cd5ccef8ecc37f3329",
        "ec34c25cbaac57cdbc5144268021bb87cac7ab86f113c4a467bd054be4e0c24f",
        "e94ffe321359eac4eda5acb2d60c0c3c74e4f66c5a59b4598159b7189c1c061a",
        "6f662743f12c88ab8b42adae1c43a7c9185ef215dc242f6ca41fc54d0486594d",
        "2420b20bfd9df25ab83cd742ebf2caa36f02e244be102361b6d91cc22fc57b85",
        "1c0b797a3ff368aeead15afbb557a155349e24a45ad155c9ed1578a20c9a8fbb",
        "5c0c12481147df53cc811f60da08408a4ab06e148544b49a71f37f588198535e",
        "abb42c1b79c2278bee3da2aaf4fa50941b957e9e2d7fe7b7dd93ce97f0be27ac",
        "aca5d63d69824b71376ee05f73696b2f0bb0dbc4f2045593ceac5ddf73d87eed",
        "0fa15328aead47d101cd385f030c20ae60434bdf47a13b996304642e526122fb",
        "37a6abc7e07bef2d5e56313c56df21b1e8fd7feb7ebcdb3ec7bd346930e7f683",
        "25c62381f93b8dde30760b0cb28e5ab355162b842c478fbd957c87499fdd3354",
        "e720f54b49bda5bb9c2e4e8210e0d51a5c1de93e792256b036102ad9c34dd124",
        "e526b67dbc14604567c284e81b1ae2257e6e760a46fffb996cb1477ca927ba5f",
        "921d85875c4e3c8756440e5f7a13d24bc5c60d0ab401d090810d0bde57fa3839",
        "f51948826e23f13cd48b86638744a52f65c9e7cb63507a307717ac1eb974f954",
        "1873e4402fd016dfae23c10891c131c39454862c5de0a28185651c40ec4fff40",
        "062c72322c768c8fa50a8d766cdb2b51de9f9447c6cb118e7e397236c830a4ae",
        "c04c8eb06a01bc839dfb2f8758b33070eab65d4af5569b1acb88d4f9e4e107de",
        "90813555712470dc2daa8c598d43baf1d00a9f60822efa3937c42c766f02872b",
        "28933714bc1fffcb6c340e31ffd854f7267bc84ca057751928aae9651cf8f664",
        "6b7dd23cf6acff57d907f5be8f76ec5f5fcb8751c8235c6c56a96155d839124e",
        "34f4c44ed050bc5d5ce1d1e88d7fbc61f86f47e955dbeea21fefeeb07916caa8",
        "1837104970452c773914c488ed06bb014e7ecc1e68a0f2cbed6d8e7f7c57e13f",
        "6a01f837733176d2b5b75a7693fd7796c29dd26b3fef1d5c139571b9d0ce1e3a",
        "82a0eea8de94c55c5a384dbf18cb2b3e019b90eb42323d9c7c3ff9ba538ff3d7",
        "04aa2be771e3439e00eed690680922998e9cba17e5fece2ca6f7311d6dc6cc26",
        "586e772e25a24972fe36cb104a0936c4249b2f76bdc37df47eac39ab7c4081f3",
        "4768292f3db3d30275cfad1beabbdd419b24d7a153105ada8959c58175b1ff68",
        "42633d513ee8900eff1681a311d7ad99e7e544e205919ef8c6f0386aa24375bf",
        "1ca811862fccec5344227e21b420d2541aa50d51d53e86f995efe11d354c732b",
        "850bea356f5a1751364fd3763cdd17e7528fd64d227714c0917f51b3d0e9333a",
        "0303b3fba5169cb8e41674ab0cc38d899a04b65b5a2567b71feab1fd328fb77d",
        "30c72487624b552fb130f2943b136b27dc3c802837eb5d6a655930b9ed6d7a00",
        "9274442930a14844dc7d94ce8761c165c0af6d1d63c96b082cd60a5e7013a973",
        "231e976dd56503c256998e6c39752900398a8102f33a6dfb34339e4cc9e0cb7d",
        "fa0eb00b8028b7317fdd6c83c89627a60fcb54d106bc96d8279c1270dbbc59aa",
        "296919d9fa68e9ac6190593ba1039aa512dce3e3224af95943ab64db41fe1821",
        "0fbf262381f31f218b2caa940b6a181d7ec0773d31b565ba7e25ef4caa4c60a4",
        "c41c7c05fb95c129979fdffc3ace453ac0dcff980a1de725e2e51c381324c08f",
        "6e6eac66591535d607c18dbe907b1af048cc3792b15539f4d10140d360c07d75",
        "5c59fac8f1c942198adb41c674cd5181b5d907919846080927df317769c23494",
        "af0dbcd464bea71720851e580105b392e84f10960da0a030b4588923f9b5285d",
        "bcbaa5e5283b434010f787a02ea9afea96d39bafbba65aab8ea7f55cb79a9c41",
        "71053510d274127db9dcf5031782deb0ee1d07b1e50327ea013918790205c549",
        "31f229b14b56fbf80c8a806be1aaf9dbbee600781d48fc2181997ddfb9cebc74",
        "b87e407b41f62675cf913a0fd036a2e294b49e06b608eb152adb7b5015b14a99",
        "db0cbf40d3d822df5773cd3a727d118a7e2e413ed57e4fe636f8d7b5037e1f9f",
        "8b346bd61a3a2abca3134d69e392a07272ef0bbc357c43a28310edf6aeb05c85",
        "697a11a1264fed1efafad03059be0539eda5bc9dd1623ace5eb991b28545c48f",
        "474ae9dc9f83cfc4bdead41094d829d9c9175f2e43ff5ef71ac6ea1f28de2714",
        "fda08d1a238b09002c34f4e3561caf1efd652adfa33dd9fc4dcf93c1e77368f5",
        "0e1804384685595dcd144006687d5bf6783e746f3808a4bafddfe33be2987f7c",
        "8c4ecf0f37cdbf09bda2556c953fc66ac60c0bc3a3e779affd1c391fcc35be96",
        "7c66490a504f3ce352998253e56c02c8ce9982a286dbbbe57e4b3838372fbcef",
        "0ffbf0bf32de3495ba520bbc523c255aeac1d0f7777147f6d009323153343ca9",
        "d6d115c9c657458901468504a053c8cd33009c8d1eb40a3bf9b465bff9c178cc",
        "a5322aa690786a928f790949bc6b029b255fc33286bfef47a8f7e955a3e38094",
        "68f8ea79a808b5a168663e78197cc4ff27156ccf3620750a60931f0d8b5b1167",
        "25ee3011032fb36e476b86a0bb51b9251d6dcef873f2890168d57785349841cd",
        "9d5fdaa94152f91996ffe0a479aa8ade64a3ec8843f3f7ee3f5070bc1115968c",
        "ac810a0704f83acbf59c3fb10a42f91dc5bc3f562d46b912657bd8fa1e12a016",
        "8a41d9a85d9369edf0af6aaaf04f6d141f5b76f8f983eb4cdddce7979b6df5af",
        "6df8ae81083e4b1940b2d3f2ceee7230070a494d5e647378b4c81cb5ee33386d",
        "79898be91f3d5591caf4fc1b222b4963930646618ca600000000000000000000",
        "000000000000000a0d141b2126cd4f1852068d5fd3ffc57f03a743d675d4a2b4",
        "624e1717c1c8f8a4b83788cbb73189f39e3d8120400230a0759aac9bc919cc7d",
        "87980bd212080d94ef63128f00",
    );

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
            invite: invite(&usable_signing_key(), unusable, [0x2e; 16]),
            knock: InviteKnock::Opened,
        });
        assert_eq!(junk.encode(), Err(RecordError::Invalid));
        let mut bytes = received(MUM, &usable_signing_key(), InviteKnock::Opened)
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
            &received(TOMAS, &tomas, InviteKnock::Unanswered),
        ));
        let read = fleet.read(entries.clone());
        let Some(PersonState::TheyInvited(invites)) = state(&read, &TOMAS) else {
            panic!("they invited");
        };
        assert_eq!(invites[0].0, fleet.bob.enrolment.device_id());
        assert_eq!(invites[0].1.knock, InviteKnock::Unanswered);
        entries.push(fleet.own(&fleet.bob, 3, &received(TOMAS, &tomas, InviteKnock::Opened)));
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
            &received(MUM, &their_keys().identity, InviteKnock::Opened),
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
        // Verified from Bob, who names her under the id her keys give and
        // pins her.
        let mum = id_of(&keys);
        entries.push(fleet.own(&fleet.bob, 3, &person_name(mum, "Mum")));
        entries.push(fleet.own(&fleet.bob, 4, &pin(&fleet, &fleet.bob, &keys, VERIFIED_AT)));
        let read = fleet.read(entries);
        assert_eq!(read.view.people.people.len(), 1);
        let Some(PersonState::Connected(pinned)) = state(&read, &mum) else {
            panic!("connected");
        };
        assert_eq!(*pinned.keys(), keys);
        assert_eq!(
            read.view
                .people
                .person(&mum)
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
        // The invite and its name are no longer kept; the pin and hers are.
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
    fn a_retired_person_is_gone_and_leaves_the_retirement() {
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
            enrolled_kept + 1,
            "the invite and its name are moot; the retirement is kept"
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

    /// A verification that completed is a fact on both sides, so an invite
    /// cancelled while it ran, or a Person retired by mistake, doesn't undo
    /// it.
    #[test]
    fn a_pin_outranks_a_retirement_whichever_came_first() {
        for retire_first in [true, false] {
            let fleet = Fleet::new();
            let keys = their_keys();
            let mum = id_of(&keys);
            let mut entries = fleet.enrolled();
            let (retire_at, pin_at) = if retire_first { (2, 3) } else { (3, 2) };
            for (device, id) in [(&fleet.bob, MUM), (&fleet.alice, mum)] {
                entries.push(fleet.own(device, retire_at, &retired(&fleet, id)));
            }
            entries.push(fleet.own(
                &fleet.alice,
                pin_at,
                &pin(&fleet, &fleet.alice, &keys, VERIFIED_AT),
            ));
            entries.push(fleet.own(&fleet.alice, 4, &person_name(mum, "Mum")));
            let read = fleet.read(entries);
            let [person] = read.view.people.people.as_slice() else {
                panic!("Mum is connected: {:?}", read.view.people.people);
            };
            assert!(matches!(person.state, PersonState::Connected(_)));
            assert_eq!(
                person.name.as_deref(),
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
        let mum = id_of(&keys);
        let mut entries = fleet.enrolled();
        entries.push(fleet.own(&fleet.alice, 2, &issued(&fleet, &fleet.alice, MUM)));
        entries.push(fleet.own(
            &fleet.alice,
            3,
            &pin(&fleet, &fleet.alice, &keys, VERIFIED_AT),
        ));
        entries.push(fleet.own(&fleet.alice, 4, &person_name(mum, "Mum")));
        let link = friendship_link(&fleet.account, &fleet.alice, mum, 0, b"ticket");
        entries.push(fleet.own(&fleet.alice, 5, &link));
        let before = fleet.read(entries.clone());
        assert!(matches!(
            state(&before, &mum),
            Some(PersonState::Connected(_))
        ));

        let removal = fleet.own(&fleet.bob, 2, &removed(&fleet, mum));
        entries.push(removal.clone());
        let read = fleet.read(entries.clone());
        assert_eq!(reasons(&read), []);
        assert_eq!(state(&read, &mum), None);
        assert_eq!(read.view.people.people, []);
        assert_eq!(
            read.view
                .people
                .invites_to_retire(&fleet.alice.enrolment.device_id()),
            [INVITE_ID]
        );
        let kept_of_mum = |read: &FleetRead| {
            let slots = [
                pin(&fleet, &fleet.alice, &keys, VERIFIED_AT),
                person_name(mum, "Mum"),
                link.clone(),
                issued(&fleet, &fleet.alice, MUM),
                removed(&fleet, mum),
            ];
            slots
                .iter()
                .map(|record| fleet.key.entry_key(&record.slot()))
                .map(|key| read.kept.iter().any(|entry| entry.key == key))
                .collect::<Vec<_>>()
        };
        assert_eq!(kept_of_mum(&before), [true, true, true, false, false]);
        assert_eq!(kept_of_mum(&read), [false, false, false, false, true]);

        // A device that hadn't seen it verifies her again, later.
        let late = fleet.own(&fleet.alice, 9, &pin(&fleet, &fleet.alice, &keys, u64::MAX));
        let again = fleet.read(read.kept.into_iter().chain([late]));
        assert_eq!(state(&again, &mum), None);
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
        assert!(again.view.account_records.contains(&removed(&fleet, mum)));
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
            assert_eq!(FleetRecord::PersonRemoved(mum.removal.clone()), record);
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
            let keys = their_keys();
            let mum = id_of(&keys);
            let link =
                |device, epoch| friendship_link(&fleet.account, device, mum, epoch, b"ticket");
            let (first, second) = (link(&fleet.bob, 0), link(&fleet.alice, 1));
            let mut entries = fleet.enrolled();
            // The older link is written later, by a device that hadn't seen
            // the newer.
            let older = fleet.own(&fleet.bob, 9, &first);
            entries.push(fleet.own(&fleet.alice, 2, &second));
            entries.push(older.clone());
            let read = fleet.read(entries.clone());
            assert_eq!(read.view.people.people, [], "a link alone is no Person");

            let pinned = fleet.own(
                &fleet.alice,
                3,
                &pin(&fleet, &fleet.alice, &keys, VERIFIED_AT),
            );
            let read = fleet.read(read.kept.into_iter().chain([pinned]));
            let person = read.view.people.person(&mum).expect("pinned");
            assert_eq!(
                person.friendship.clone().map(FleetRecord::FriendshipLink),
                Some(second.clone())
            );
            let again = fleet.read(read.kept.iter().cloned().chain([older]));
            assert_eq!(again.view.people, read.view.people);
            assert_eq!(again.kept, read.kept);
            for link in [&first, &second] {
                assert!(
                    again.view.account_records.contains(link),
                    "a new fleet document carries each device's"
                );
            }
        }
    }

    /// Each device's pin is kept, and the latest is shown.
    #[test]
    fn a_reader_keeps_each_devices_latest_pin() {
        for _ in 0..FLEETS_AGAINST_CHANCE_ORDER {
            let fleet = Fleet::new();
            let keys = their_keys();
            let mum = id_of(&keys);
            let mut entries = fleet.enrolled();
            let first = fleet.own(
                &fleet.alice,
                2,
                &pin(&fleet, &fleet.alice, &keys, VERIFIED_AT),
            );
            entries.push(first.clone());
            for (device, at) in [(&fleet.alice, 1), (&fleet.bob, 2)] {
                let pinned = pin(&fleet, device, &keys, VERIFIED_AT + at);
                entries.push(fleet.own(device, 3, &pinned));
            }
            let read = fleet.read(entries.clone());
            let latest = |read: &FleetRead| match state(read, &mum) {
                Some(PersonState::Connected(pinned)) => {
                    (pinned.verified_by(), pinned.verified_at())
                }
                other => panic!("connected: {other:?}"),
            };
            let bobs = (fleet.bob.enrolment.device_id(), VERIFIED_AT + 2);
            assert_eq!(latest(&read), bobs);
            assert_eq!(
                read.kept.len(),
                fleet.read(fleet.enrolled()).kept.len() + 2,
                "one pin per device is kept"
            );
            // The newer pins' entries are gone from the document; the oldest
            // is put back. The reader keeps the newer.
            let again = fleet.read(read.kept.iter().cloned().chain([first]));
            assert_eq!(latest(&again), bobs);
            assert_eq!(again.kept, read.kept);
        }
    }

    /// Two devices that verified one friend before either read the other's pin
    /// made two People of them. Either is verified again as who they are, and
    /// once one is removed, that one's salt isn't used again.
    #[test]
    fn a_verification_again_takes_the_salt_of_the_person_meant() {
        let fleet = Fleet::new();
        let keys = their_keys();
        let salts: [PersonSalt; 2] = [SALT, [0xa5; PERSON_SALT_BYTES]];
        let ids = salts.map(|salt| person_id_of(&salt, &keys));
        let mut entries = fleet.enrolled();
        for (device, salt) in [&fleet.alice, &fleet.bob].into_iter().zip(salts) {
            let verified = Verified {
                salt,
                ..verified(&keys, VERIFIED_AT)
            };
            let pinned = PersonPin::sign(&fleet.account, device.keys.sync_keys(), verified);
            let pinned = FleetRecord::PersonPin(pinned.expect("usable keys"));
            entries.push(fleet.own(device, 3, &pinned));
        }
        let people = fleet.read(entries.clone()).view.people;
        for (id, salt) in ids.iter().zip(&salts) {
            assert_eq!(people.salt_for(&keys, Some(id)), Ok(Some(salt)));
            assert_eq!(people.salt_for(&their_keys(), Some(id)), Err(NotThatPerson));
        }
        for (sequence, id) in (4..).zip(ids) {
            entries.push(fleet.own(&fleet.alice, sequence, &removed(&fleet, id)));
        }
        let people = fleet.read(entries).view.people;
        assert_eq!(people.salt_for(&keys, None), Ok(None));
        assert_eq!(people.salt_for(&keys, Some(&ids[0])), Err(NotThatPerson));
    }

    /// A Person's pin and a friendship's link count while the device that
    /// made them is in the account, whoever wrote the entry: once it is
    /// removed, another device's do, and with none the Person is to be
    /// verified again, with no friendship to follow.
    #[test]
    fn a_pin_and_a_link_count_while_their_device_is_in_the_account() {
        let fleet = Fleet::new();
        let keys = their_keys();
        let mum = id_of(&keys);
        let (alice, bob) = (&fleet.alice, &fleet.bob);
        let link = |device| friendship_link(&fleet.account, device, mum, 0, b"ticket");
        let (alices_link, bobs_link) = (link(alice), link(bob));
        let alices = pin(&fleet, alice, &keys, VERIFIED_AT + 1);
        let bobs = pin(&fleet, bob, &keys, VERIFIED_AT);
        let mut entries = fleet.enrolled();
        // Bob copied what Alice made, as a removal does.
        for (sequence, record) in (2..).zip([&alices, &alices_link]) {
            entries.push(fleet.own(bob, sequence, record));
        }
        let read = fleet.read(entries.clone());
        let person = read.view.people.person(&mum).expect("pinned");
        assert!(matches!(person.state, PersonState::Connected(_)));
        assert!(person.friendship.is_some());

        let tombstone = FleetRecord::Tombstone(Tombstone::sign(
            &fleet.account,
            &alice.enrolment.device_id(),
        ));
        entries.push(fleet.own(bob, 9, &tombstone));
        let read = fleet.read(entries.clone());
        let person = read.view.people.person(&mum).expect("pinned");
        let PersonState::VerifyAgain(pinned) = &person.state else {
            panic!("to verify again: {:?}", person.state);
        };
        assert_eq!(FleetRecord::PersonPin((**pinned).clone()), alices);
        assert_eq!((&person.friendship, &person.left_link), (&None, &None));
        assert_eq!(
            read.view.people.salt_for(&keys, Some(&mum)),
            Ok(Some(&SALT))
        );
        // Read back from what was kept alone, she is the same.
        assert_eq!(fleet.read(read.kept).view.people, read.view.people);

        // Bob verifies her: the same Person, whose friendship he can link.
        entries.push(fleet.own(bob, 10, &bobs));
        let read = fleet.read(entries.clone());
        let person = read.view.people.person(&mum).expect("pinned");
        assert!(matches!(&person.state, PersonState::Connected(pinned)
            if FleetRecord::PersonPin((**pinned).clone()) == bobs));
        assert_eq!(person.friendship, None);
        assert_eq!(
            person.left_link.clone().map(FleetRecord::FriendshipLink),
            Some(alices_link.clone())
        );

        // Nothing of Alice's is left once Bob's counts.
        entries.push(fleet.own(bob, 11, &bobs_link));
        let read = fleet.read(entries);
        let person = read.view.people.person(&mum).expect("pinned");
        assert_eq!(
            person.friendship.clone().map(FleetRecord::FriendshipLink),
            Some(bobs_link)
        );
        assert_eq!(person.left_link, None);
        for record in [&alices, &alices_link] {
            assert!(!read.view.account_records.contains(record));
        }
    }

    /// The account's signature alone doesn't make a pin or a link the word
    /// of the device it names, nor does that device's for another account.
    #[test]
    fn a_pin_and_a_link_are_refused_unless_the_device_they_name_made_them() {
        let fleet = Fleet::new();
        let other = Fleet::new();
        let (alice, bob) = (&fleet.alice, &fleet.bob);
        let keys = their_keys();
        let mum = id_of(&keys);
        let identity = fleet.identity();
        // The record's bytes with `from`'s part (`length` bytes ending where
        // the account's signature starts) put in, signed by the account.
        let forged = |record: &FleetRecord, from: &FleetRecord| {
            let (bytes, from) = (
                record.encode().expect("encodes"),
                from.encode().expect("encodes"),
            );
            let end = bytes.len() - keys_pairing::keys::SIGNATURE_BYTES;
            let start = end - keys_pairing::keys::SIGNATURE_BYTES;
            let mut body = bytes[..end].to_vec();
            body[start..].copy_from_slice(&from[start..end]);
            let (statement, version) = match record.kind() {
                FleetKind::PersonPin => (keys_pairing::SignedStatement::PersonPin, 5),
                _ => (keys_pairing::SignedStatement::FriendshipLink, 2),
            };
            let signature = fleet
                .account
                .sign_statement(statement, &[&[version], &body]);
            body.extend_from_slice(&signature);
            FleetRecord::decode(record.kind(), &body, &identity).expect("the account signed it")
        };
        let place = |record: &FleetRecord| match record {
            FleetRecord::FriendshipLink(link) => link.place().clone(),
            _ => panic!("a link"),
        };
        let alices_link = friendship_link(&fleet.account, alice, mum, 0, b"ticket");
        let relink = |account: &AccountKeys, device: &Device| {
            let device = device.keys.sync_keys();
            FleetRecord::FriendshipLink(
                FriendshipLink::sign(account, device, &mum, place(&alices_link)).expect("signs"),
            )
        };
        let alices = pin(&fleet, alice, &keys, VERIFIED_AT);
        // Alice as another account's device.
        let elsewhere = FleetRecord::PersonPin(
            PersonPin::sign(
                &other.account,
                alice.keys.sync_keys(),
                verified(&keys, VERIFIED_AT),
            )
            .expect("usable keys"),
        );
        for (record, from) in [
            (&alices, pin(&fleet, bob, &keys, VERIFIED_AT)),
            (&alices, pin(&fleet, alice, &keys, VERIFIED_AT + 1)),
            (&alices, elsewhere),
            (&alices_link, relink(&fleet.account, bob)),
            (&alices_link, relink(&other.account, alice)),
        ] {
            assert_eq!(&forged(record, record).encode(), &record.encode());
            let mut entries = fleet.enrolled();
            entries.push(fleet.own(bob, 2, &forged(record, &from)));
            let read = fleet.read(entries);
            assert_eq!(reasons(&read), [FleetRefused::NotItsMaker]);
            assert_eq!(read.view.people.people, []);
        }
    }

    /// A Person's id is their keys', so a pin with others is another Person's.
    #[test]
    fn other_keys_are_another_person() {
        let fleet = Fleet::new();
        let (keys, others) = (their_keys(), their_keys());
        let mut entries = fleet.enrolled();
        for (device, keys, at) in [(&fleet.alice, &keys, 0), (&fleet.bob, &others, 1)] {
            let pinned = pin(&fleet, device, keys, VERIFIED_AT + at);
            entries.push(fleet.own(device, 2, &pinned));
        }
        let read = fleet.read(entries);
        for keys in [&keys, &others] {
            assert!(
                matches!(state(&read, &id_of(keys)), Some(PersonState::Connected(pinned))
                    if pinned.keys() == keys)
            );
        }
        // Someone removed is verified again as a new Person.
        assert_ne!(
            person_id_of(&[0x5b; PERSON_SALT_BYTES], &keys),
            id_of(&keys)
        );
        // Every key counts towards the id.
        for changed in [
            AccountPublicKeys {
                identity: others.identity,
                ..keys.clone()
            },
            AccountPublicKeys {
                recovery: others.recovery,
                ..keys.clone()
            },
            AccountPublicKeys {
                encryption: others.encryption.clone(),
                ..keys.clone()
            },
        ] {
            assert_ne!(id_of(&changed), id_of(&keys));
        }
    }

    #[test]
    fn copies_of_a_pin_and_a_retirement_are_kept_once() {
        let fleet = Fleet::new();
        let records = [
            pin(&fleet, &fleet.alice, &their_keys(), VERIFIED_AT),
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
    use keys_pairing::vault_seal::{SEALED_FACTORS_BYTES, SEALED_OVERHEAD_BYTES};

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
            &[0xab; SEALED_FACTORS_BYTES],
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
        use keys_pairing::vault_seal::SEALED_FACTORS_BYTES;

        use super::*;
        use crate::fleet::record::VAULT_ID_BYTES;
        use crate::fleet::secrets::layout::{
            DOC_ID_AT, EPOCH_AT, MEMBER_AT, SEALED_FACTORS_AT as KEYFILE_AT,
            SEALED_TICKET_AT as TICKET_AT,
        };
        use crate::fleet::{EpochBinding, KeyfileKeyRefused, SealSecretsError};

        const TICKET: &[u8] = b"docaaaaticketforavaultdocument";
        /// A ticket that opens as well, but for another document.
        const OTHER_DOCUMENT_TICKET: &[u8] = b"docaaaaticketforanotherdocument";

        fn epoch(fleet: &Fleet, vault: &VaultId, doc: &[u8; 32], number: u64) -> VaultEpoch {
            sign_epoch(&fleet.account, vault, doc, number, &KEYFILE_KEY, &[])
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
            seal_secrets(
                &sealer.enrolment.device_id(),
                &at,
                &checks(keyfile_key, &VAULT, &VAULT_DOC, 1),
                &member.enrolment,
                ticket,
                keyfile_key,
                &[],
            )
            .expect("seals")
        }

        /// The document a ticket gives write access to, as the document
        /// layer would read these stand-ins.
        fn write_access(ticket: &[u8]) -> Option<WriteAccess> {
            match ticket {
                TICKET => Some(access(&VAULT_DOC)),
                OTHER_DOCUMENT_TICKET => Some(access(&[0xd9; 32])),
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
            let checks = at.checks();
            let at = &EpochBinding::from(at);
            let sealer = sealer.enrolment.device_id();
            let me = member.enrolment.device_id();
            let vault_key = member.keys.vault_key();
            let keyfile_key = secrets
                .open_keyfile_key(&me, vault_key, &sealer, at, &checks)
                .map(|key| *key);
            let doc_secret = access(&at.doc_id).secret;
            let factors = secrets.open_factors(&me, vault_key, &sealer, at, &checks, &doc_secret);
            assert_eq!(factors.map(|factors| *factors.keyfile_key), keyfile_key);
            (
                secrets
                    .open_ticket(member.keys.sync_keys(), &sealer, at)
                    .map(|ticket| ticket.to_vec()),
                keyfile_key,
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
                        &at.checks(),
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
            for (key, commitment) in [(OTHER_KEY, at.checks()), (KEYFILE_KEY, later.checks())] {
                assert_eq!(
                    seal_secrets(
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
                        &later.checks(),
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
            // A ticket as long as the factors, so the envelopes are the same
            // length and can trade places.
            let ticket = [b'k'; SEALED_FACTORS_BYTES - SEALED_OVERHEAD_BYTES];
            let mut bytes = bytes_of(&sealed_for(&fleet, &fleet.bob, &ticket));
            let keyfile = bytes[KEYFILE_AT..KEYFILE_AT + SEALED_FACTORS_BYTES].to_vec();
            let sealed_ticket = bytes[TICKET_AT..].to_vec();
            assert_eq!(keyfile.len(), sealed_ticket.len());
            bytes[KEYFILE_AT..KEYFILE_AT + SEALED_FACTORS_BYTES].copy_from_slice(&sealed_ticket);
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
                    seal_secrets(
                        &fleet.alice.enrolment.device_id(),
                        &(&at).into(),
                        &at.checks(),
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
            let ticket = vault.open_ticket(devices, fleet.bob.keys.sync_keys(), write_access);
            assert_eq!(ticket.as_deref().map(Vec::as_slice), Some(TICKET));
            let bob = fleet.bob.enrolment.device_id();
            let key = vault.open_keyfile_key(devices, &bob, fleet.bob.keys.vault_key());
            assert_eq!(key.as_deref(), Ok(&KEYFILE_KEY));
            // A non-member opens nothing.
            assert!(
                vault
                    .open_ticket(devices, carol.keys.sync_keys(), write_access)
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
                    .open_ticket(devices, fleet.bob.keys.sync_keys(), write_access)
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
            let ticket = vault.open_ticket(devices, fleet.bob.keys.sync_keys(), write_access);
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
                let ticket =
                    vault.open_ticket(&read.view.devices, fleet.bob.keys.sync_keys(), write_access);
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
                    .open_ticket(&read.view.devices, fleet.bob.keys.sync_keys(), write_access)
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

        /// The secrets of a device that has the vault's keyfile key but not
        /// its document's secret, or not its password key: an envelope with
        /// either wrong is dropped whole, and another sealer's taken.
        #[test]
        fn a_planted_password_key_beside_the_committed_keyfile_key_is_dropped() {
            for _ in 0..FLEETS_AGAINST_CHANCE_ORDER {
                let fleet = Fleet::new();
                let carol = Fleet::device(&fleet.account);
                let at = EpochBinding {
                    vault_id: VAULT,
                    doc_id: VAULT_DOC,
                    epoch: 1,
                };
                let planted = VaultFactors {
                    password_key: PasswordKey::mint().expect("rng"),
                    ..factors(&KEYFILE_KEY)
                };
                let doc_secret = access(&VAULT_DOC).secret;
                let carols = VaultSecrets::seal(
                    &carol.enrolment.device_id(),
                    &at,
                    &at.checks(&planted, &doc_secret),
                    &fleet.bob.enrolment,
                    &HeldSecrets {
                        ticket: TICKET,
                        doc_secret: &doc_secret,
                        factors: &planted,
                        move_keys: &[],
                    },
                )
                .expect("seals");
                let read = sealed_by_alice_and_carol(&fleet, &carol, carols);
                let vault = &read.view.vaults[0];
                assert_eq!(sealers(&read, &fleet.bob).len(), 2);
                let opened: Vec<DeviceId> = vault
                    .opened_by_sealer(
                        &read.view.devices,
                        fleet.bob.keys.sync_keys(),
                        fleet.bob.keys.vault_key(),
                        write_access,
                    )
                    .map(|(sealer, _)| sealer)
                    .collect();
                assert_eq!(opened, [fleet.alice.enrolment.device_id()]);
            }
        }

        /// The account identity key and the vault's keyfile key sign it a
        /// higher epoch on the document it is on, whose write secret they
        /// don't have: its secrets open for nobody, so nobody takes a password
        /// key from them.
        #[test]
        fn an_epoch_made_without_the_documents_secret_opens_for_nobody() {
            let fleet = Fleet::new();
            let at = EpochBinding {
                vault_id: VAULT,
                doc_id: VAULT_DOC,
                epoch: 2,
            };
            let theirs = factors(&KEYFILE_KEY);
            let guessed = [0x77; 32];
            let checks = at.checks(&theirs, &guessed);
            let forged = VaultEpoch::sign_checked(&fleet.account, &at, &checks, vec![]);
            assert!(forged.commits_to(&KEYFILE_KEY));
            let secrets = VaultSecrets::seal(
                &fleet.alice.enrolment.device_id(),
                &at,
                &checks,
                &fleet.bob.enrolment,
                &HeldSecrets {
                    ticket: TICKET,
                    doc_secret: &guessed,
                    factors: &theirs,
                    move_keys: &[],
                },
            )
            .expect("seals");
            let mut entries = fleet.enrolled();
            entries.push(fleet.own(&fleet.alice, 2, &fleet.epoch(1, VAULT_DOC)));
            entries.push(fleet.own(&fleet.alice, 3, &FleetRecord::VaultSecrets(secrets)));
            entries.push(fleet.own(&fleet.alice, 4, &FleetRecord::VaultEpoch(forged)));
            let read = fleet.read(entries);
            assert_eq!(read.view.vaults[0].epoch, 2);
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

        /// Bob's record for himself, from when he last held the vault, has a
        /// ticket that names only his own device: whichever sorts first,
        /// Alice's comes before it.
        #[test]
        fn a_device_opens_what_others_sealed_it_before_its_own() {
            for _ in 0..FLEETS_AGAINST_CHANCE_ORDER {
                let fleet = Fleet::new();
                let bobs = sealed_by(&fleet, &fleet.bob, &fleet.bob, TICKET, &KEYFILE_KEY);
                let alices = sealed_for(&fleet, &fleet.bob, TICKET);
                let mut entries = fleet.enrolled();
                entries.push(fleet.own(&fleet.alice, 2, &fleet.epoch(1, VAULT_DOC)));
                entries.push(fleet.own(&fleet.alice, 3, &FleetRecord::VaultSecrets(alices)));
                entries.push(fleet.own(&fleet.bob, 2, &FleetRecord::VaultSecrets(bobs)));
                let read = fleet.read(entries);
                let opened: Vec<DeviceId> = read.view.vaults[0]
                    .opened_by_sealer(
                        &read.view.devices,
                        fleet.bob.keys.sync_keys(),
                        fleet.bob.keys.vault_key(),
                        write_access,
                    )
                    .map(|(sealer, _)| sealer)
                    .collect();
                assert_eq!(
                    opened,
                    [&fleet.alice, &fleet.bob].map(|device| device.enrolment.device_id())
                );
            }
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
                    write_access,
                )
                .map(|opened| (opened.ticket.to_vec(), *opened.factors.keyfile_key))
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
                    .open_ticket(&read.view.devices, fleet.bob.keys.sync_keys(), write_access)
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
    fn write_access(ticket: &[u8]) -> Option<WriteAccess> {
        match ticket {
            TICKET => Some(access(&VAULT_DOC)),
            OTHER_DOCUMENT_TICKET => Some(access(&OTHER_DOC)),
            _ => None,
        }
    }

    fn held(ticket: &[u8]) -> HeldVault<'_> {
        held_as(VAULT, ticket)
    }

    fn held_as(vault_id: VaultId, ticket: &[u8]) -> HeldVault<'_> {
        HeldVault {
            vault_id,
            ticket,
            keyfile_key: &KEYFILE_KEY,
            password: PASSWORD,
        }
    }

    fn plan(fleet: &Fleet, read: &FleetRead) -> Result<Vec<FleetRecord>, IndexRefused> {
        plan_index(
            &read.view,
            &fleet.account,
            &fleet.alice.enrolment,
            fleet.alice.keys.vault_key(),
            &held(TICKET),
            &VAULT_DOC,
            Heads::default(),
            write_access,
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
                FleetKind::VaultSecrets,
                FleetKind::VaultPassword,
                FleetKind::VaultEpoch,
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
                write_access
            ),
            Some(zeroize::Zeroizing::new(TICKET.to_vec()))
        );
        assert!(vault.may_hold(&alice));
        assert!(!vault.may_hold(&fleet.bob.enrolment.device_id()));
        assert_eq!(password_for(&read, &fleet.alice), Some(PASSWORD.to_vec()));
    }

    /// The vault's password as `device` reads it from what it is sealed.
    fn password_for(read: &FleetRead, device: &Device) -> Option<Vec<u8>> {
        let vault = &read.view.vaults[0];
        let opened = vault.open_secrets(
            &read.view.devices,
            device.keys.sync_keys(),
            device.keys.vault_key(),
            write_access,
        );
        vault
            .open_password(&opened.ok()?.factors.password_key)
            .map(|opened| opened.password.to_vec())
    }

    #[test]
    fn indexing_again_plans_only_what_the_read_lacks() {
        let fleet = Fleet::new();
        let read = fleet.read(fleet.enrolled());
        let records = plan(&fleet, &read).expect("plans");
        // Until the epoch is in, nothing is indexed, and all of it is written
        // again under another password key.
        for cut_short in 1..3 {
            let read = written(&fleet, &read, &fleet.alice, 2, &records[..cut_short]);
            assert_eq!(read.view.vaults.len(), 0);
            let again = plan(&fleet, &read).expect("plans");
            assert_eq!(kinds(&again), kinds(&records));
            let read = written(&fleet, &read, &fleet.alice, 6, &again);
            assert_eq!(password_for(&read, &fleet.alice), Some(PASSWORD.to_vec()));
        }
        let indexed = written(&fleet, &read, &fleet.alice, 2, &records[..3]);
        assert_eq!(
            kinds(&plan(&fleet, &indexed).expect("plans")),
            [FleetKind::Holding]
        );
        let whole = written(&fleet, &read, &fleet.alice, 2, &records);
        assert_eq!(plan(&fleet, &whole), Ok(vec![]));
    }

    /// Epochs for `count` vaults other than [`VAULT`], each on a document of
    /// its own.
    fn other_vaults(fleet: &Fleet, count: usize) -> Vec<FleetRecord> {
        (0..count)
            .map(|n| {
                let n = u8::try_from(n).expect("few enough");
                FleetRecord::VaultEpoch(sign_epoch(
                    &fleet.account,
                    &[n; 16],
                    &[n; 32],
                    FIRST_VAULT_EPOCH,
                    &KEYFILE_KEY,
                    &[],
                ))
            })
            .collect()
    }

    #[test]
    fn a_vault_past_the_most_an_account_indexes_is_refused_and_one_indexed_still_finishes() {
        let fleet = Fleet::new();
        let read = fleet.read(fleet.enrolled());
        let almost = written(
            &fleet,
            &read,
            &fleet.alice,
            2,
            &other_vaults(&fleet, MAX_ACCOUNT_VAULTS - 1),
        );
        assert_eq!(almost.view.room_for_vault(), Ok(()));
        assert!(plan(&fleet, &almost).is_ok());

        let full = written(
            &fleet,
            &read,
            &fleet.alice,
            2,
            &other_vaults(&fleet, MAX_ACCOUNT_VAULTS),
        );
        assert_eq!(full.view.room_for_vault(), Err(AccountFull::Vaults));
        assert_eq!(
            plan(&fleet, &full),
            Err(IndexRefused::Full(AccountFull::Vaults))
        );

        // The 50th, written up to its epoch before the account filled: what
        // is left of it is still planned.
        let mut records = plan(&fleet, &read).expect("plans");
        assert_eq!(kinds(&records).last(), Some(&FleetKind::Holding));
        records.pop();
        records.extend(other_vaults(&fleet, MAX_ACCOUNT_VAULTS - 1));
        let no_holding = written(&fleet, &read, &fleet.alice, 2, &records);
        assert_eq!(no_holding.view.room_for_vault(), Err(AccountFull::Vaults));
        assert_eq!(
            kinds(&plan(&fleet, &no_holding).expect("plans")),
            [FleetKind::Holding]
        );
    }

    #[test]
    fn indexing_is_refused_where_it_would_mislead() {
        let fleet = Fleet::new();
        let read = fleet.read(fleet.enrolled());
        let (stranger, _) = AccountKeys::generate().expect("rng");
        let refused =
            |account: &AccountKeys, me: &Device, read: &FleetRead, vault: &HeldVault<'_>| {
                plan_index(
                    &read.view,
                    account,
                    &me.enrolment,
                    me.keys.vault_key(),
                    vault,
                    &VAULT_DOC,
                    Heads::default(),
                    write_access,
                )
                .expect_err("refused")
            };
        let alice = &fleet.alice;
        let account = &fleet.account;
        assert_eq!(
            refused(&stranger, alice, &read, &held(TICKET)),
            IndexRefused::NotTheAccount
        );
        assert_eq!(
            refused(account, alice, &read, &held(OTHER_DOCUMENT_TICKET)),
            IndexRefused::TicketNotForDocument
        );
        let outsider = Fleet::device(&fleet.account);
        assert_eq!(
            refused(account, &outsider, &read, &held(TICKET)),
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
            refused(account, alice, &indexed, &held_as(OTHER_VAULT, TICKET)),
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
            refused(account, alice, &elsewhere, &held(TICKET)),
            IndexRefused::IndexedElsewhere
        );

        // Another vault the account identity key signs onto the document
        // changes neither: an indexed vault is finished where it is, or
        // refused naming nothing, and never told the other vault's id to
        // be renamed to.
        let other_on_doc = FleetRecord::VaultEpoch(sign_epoch(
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
            [FleetKind::Holding]
        );
        let elsewhere_beside = written(
            &fleet,
            &read,
            alice,
            2,
            &[fleet.epoch(FIRST_VAULT_EPOCH, OTHER_DOC), other_on_doc],
        );
        assert_eq!(
            refused(account, alice, &elsewhere_beside, &held(TICKET)),
            IndexRefused::IndexedElsewhere
        );
    }

    /// Bob taking his part in the vault, held as `held`, as read in `read`.
    fn bob_takes_part(fleet: &Fleet, read: &FleetRead, held: HeldVault<'_>) -> TakenPart {
        plan_take_part(
            &read.view,
            &fleet.bob.enrolment,
            fleet.bob.keys.vault_key(),
            &[(
                held,
                Heads {
                    own: Some(HEAD),
                    peers: vec![],
                    claims_void: false,
                },
            )],
            write_access,
        )
        .expect("plans")
    }

    #[test]
    fn a_holder_sealed_the_vault_takes_its_part_once() {
        let fleet = Fleet::new();
        let sealed = sealed_to_bob(&fleet);
        let bob = fleet.bob.enrolment.device_id();
        assert!(sealed.view.vaults[0].sealed_by_itself(&bob).is_none());
        let taken = bob_takes_part(&fleet, &sealed, held(TICKET));
        assert_eq!(
            kinds(&taken.records),
            [
                FleetKind::VaultSecrets,
                FleetKind::VaultPassword,
                FleetKind::Holding
            ]
        );
        assert_eq!(taken.skipped, Vec::<VaultId>::new());
        assert_eq!(taken.without_password_key, Vec::<VaultId>::new());
        let joined = written(&fleet, &sealed, &fleet.bob, 2, &taken.records);
        let vault = &joined.view.vaults[0];
        assert!(vault.may_hold(&bob));
        assert!(vault.sealed_by_itself(&bob).is_some());
        let opened = vault
            .open_keyfile_key(&joined.view.devices, &bob, fleet.bob.keys.vault_key())
            .expect("opens");
        assert_eq!(*opened, KEYFILE_KEY);
        let again = bob_takes_part(&fleet, &joined, held(TICKET));
        assert_eq!(again.records, Vec::<FleetRecord>::new());
        // His own word outlives alice's: with her records of it gone, he
        // still opens the vault, password and all.
        let bobs: Vec<FleetRecord> = taken.records;
        let mut entries = fleet.enrolled();
        entries.push(fleet.own(&fleet.alice, 2, &joined_epoch(&fleet, &joined)));
        entries.extend(
            bobs.iter()
                .zip(2..)
                .map(|(r, at)| fleet.own(&fleet.bob, at, r)),
        );
        assert_eq!(
            password_for(&fleet.read(entries), &fleet.bob),
            Some(PASSWORD.to_vec())
        );
    }

    /// The vault's epoch as `read` has it, signed again.
    fn joined_epoch(fleet: &Fleet, read: &FleetRead) -> FleetRecord {
        let vault = &read.view.vaults[0];
        FleetRecord::VaultEpoch(VaultEpoch::sign_checked(
            &fleet.account,
            &vault.binding(),
            &vault.checks,
            vault.moved_from.clone(),
        ))
    }

    /// A device that holds the vault but was never sealed its password key
    /// says that it holds it, and seals itself nothing: it is no member until
    /// one switches the vault on for it.
    #[test]
    fn a_holder_nobody_sealed_the_password_key_writes_only_what_it_holds() {
        let fleet = Fleet::new();
        let indexed = indexed_by_alice(&fleet);
        let bob = fleet.bob.enrolment.device_id();
        assert!(!indexed.view.vaults[0].may_hold(&bob));
        let taken = bob_takes_part(&fleet, &indexed, held(TICKET));
        assert_eq!(kinds(&taken.records), [FleetKind::Holding]);
        assert_eq!(taken.without_password_key, [VAULT]);
        let holding = written(&fleet, &indexed, &fleet.bob, 2, &taken.records);
        let vault = &holding.view.vaults[0];
        assert!(vault.may_hold(&bob));
        assert_eq!(vault.member_state(&bob), None);
    }

    /// A password that isn't the vault's current one is never written over
    /// it, nor handed on.
    #[test]
    fn a_password_other_than_the_vaults_is_reported_and_never_written() {
        let fleet = Fleet::new();
        let other = |vault| HeldVault {
            password: b"another password",
            ..vault
        };
        let sealed = sealed_to_bob(&fleet);
        let taken = bob_takes_part(&fleet, &sealed, other(held(TICKET)));
        assert_eq!(
            kinds(&taken.records),
            [FleetKind::VaultSecrets, FleetKind::Holding]
        );
        assert_eq!(taken.password_differs, [VAULT]);
        assert_eq!(
            plan_index(
                &sealed.view,
                &fleet.account,
                &fleet.alice.enrolment,
                fleet.alice.keys.vault_key(),
                &other(held(TICKET)),
                &VAULT_DOC,
                Heads::default(),
                write_access,
            ),
            Err(IndexRefused::PasswordDiffers)
        );
        assert_eq!(
            plan_switch_on(
                &sealed.view,
                &fleet.alice.enrolment,
                fleet.alice.keys.vault_key(),
                &other(held(TICKET)),
                &fleet.bob.enrolment.device_id(),
                write_access,
            ),
            Err(SwitchRefused::PasswordDiffers)
        );
    }

    #[test]
    fn a_vault_whose_password_is_too_long_to_send_isnt_indexed() {
        let fleet = Fleet::new();
        let read = fleet.read(fleet.enrolled());
        let password = [b'x'; MAX_VAULT_PASSWORD_BYTES + 1];
        let refused = plan_index(
            &read.view,
            &fleet.account,
            &fleet.alice.enrolment,
            fleet.alice.keys.vault_key(),
            &HeldVault {
                password: &password,
                ..held(TICKET)
            },
            &VAULT_DOC,
            Heads::default(),
            write_access,
        );
        assert_eq!(
            refused,
            Err(IndexRefused::Seal(SealSecretsError::PasswordTooLong))
        );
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
                write_access,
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
            &held(TICKET),
            &VAULT_DOC,
            Heads {
                own: Some(HEAD),
                peers: peers.clone(),
                claims_void: false,
            },
            write_access,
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
                &HeldVault {
                    keyfile_key: &OTHER_KEYFILE_KEY,
                    ..held(TICKET)
                },
                &VAULT_DOC,
                Heads::default(),
                write_access,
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
                write_access,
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
    /// way: only the account's commitment does. Carol seals bob a key the
    /// epoch doesn't commit to (as any device can, base mode naming no
    /// sender), beside alice's seal; bob, holding the committed key, takes
    /// part as ever, and bob holding the sealed key instead is skipped, though
    /// a sealer "agrees" with it.
    #[test]
    fn a_keyfile_key_another_device_seals_a_holder_neither_sways_nor_stops_it() {
        const PLANTED_KEY: [u8; KEYFILE_KEY_BYTES] = [0xa5; KEYFILE_KEY_BYTES];
        for _ in 0..FLEETS_AGAINST_CHANCE_ORDER {
            let fleet = Fleet::new();
            let sealed = sealed_to_bob(&fleet);
            let carol = Fleet::device(&fleet.account);
            let binding = sealed.view.vaults[0].binding();
            let secrets = seal_secrets(
                &carol.enrolment.device_id(),
                &binding,
                &checks(&PLANTED_KEY, &VAULT, &VAULT_DOC, binding.epoch),
                &fleet.bob.enrolment,
                TICKET,
                &PLANTED_KEY,
                &[],
            )
            .expect("seals");
            let with_planted = written(
                &fleet,
                &sealed,
                &carol,
                1,
                &[
                    FleetRecord::Enrolment(carol.enrolment.clone()),
                    FleetRecord::VaultSecrets(secrets),
                ],
            );
            let committed = bob_takes_part(&fleet, &with_planted, held(TICKET));
            assert_eq!(
                kinds(&committed.records),
                [
                    FleetKind::VaultSecrets,
                    FleetKind::VaultPassword,
                    FleetKind::Holding
                ]
            );
            assert_eq!(committed.keyfile_differs, Vec::<VaultId>::new());
            assert_eq!(committed.skipped, Vec::<VaultId>::new());
            let taken = bob_takes_part(
                &fleet,
                &with_planted,
                HeldVault {
                    keyfile_key: &PLANTED_KEY,
                    ..held(TICKET)
                },
            );
            assert_eq!(taken.records, Vec::<FleetRecord>::new());
            assert_eq!(taken.keyfile_differs, [VAULT]);
        }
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
                write_access,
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
                write_access,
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
                    claims_void: false,
                },
            ),
        );
        // Nothing merged since (a restart), its own copy kept: nothing
        // taken back, nothing written.
        let own = || Heads {
            own: Some(HEAD),
            peers: vec![],
            claims_void: false,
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
        // Its file replaced since: it claims only what it has merged again.
        let replaced = Heads {
            claims_void: true,
            ..own()
        };
        let records = take_part(&moved_on, replaced);
        let taken_back = written(&fleet, &moved_on, &fleet.bob, 5, &records);
        assert_eq!(bobs(&taken_back), Some((Some(HEAD), vec![])));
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
                keyfile_key,
                ..held(ticket)
            },
            member,
            write_access,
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
            6,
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
                write_access,
            )
            .expect("opens");
        assert_eq!(*opened.ticket, TICKET);
        assert_eq!(*opened.factors.keyfile_key, KEYFILE_KEY);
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
            6,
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
            6,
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
            7,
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
            9,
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
            7,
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
            6,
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

mod passwords {
    use super::*;

    const HIS: &[u8] = b"his password";

    /// Alice and Bob enrolled, and the vault at epoch 1.
    fn indexed(fleet: &Fleet) -> Vec<FleetEntry> {
        let mut entries = fleet.enrolled();
        entries.push(fleet.own(&fleet.alice, 2, &fleet.epoch(1, VAULT_DOC)));
        entries
    }

    fn at(epoch: u64, doc_id: [u8; 32]) -> EpochBinding {
        EpochBinding {
            vault_id: VAULT,
            doc_id,
            epoch,
        }
    }

    /// `by`'s record at epoch 1 of `password`, as `version` with change id
    /// `change`, under `key`.
    fn password(
        by: &Device,
        slot: PasswordSlot,
        (version, change): (u64, u8),
        key: &PasswordKey,
        password: &[u8],
    ) -> FleetRecord {
        let by = by.enrolment.device_id();
        let version = PasswordVersion {
            version,
            change_id: [change; CHANGE_ID_BYTES],
        };
        let sealed = VaultPassword::seal(&by, &at(1, VAULT_DOC), slot, version, key, password);
        FleetRecord::VaultPassword(Box::new(sealed.expect("seals")))
    }

    fn opened(read: &FleetRead) -> Option<(u64, Vec<u8>)> {
        read.view.vaults[0]
            .open_password(&PASSWORD_KEY)
            .map(|opened| (opened.version.version, opened.password.to_vec()))
    }

    #[test]
    fn the_highest_version_that_opens_is_the_vaults_password() {
        use PasswordSlot::{A, B};
        let fleet = Fleet::new();
        let mut entries = indexed(&fleet);
        assert_eq!(opened(&fleet.read(entries.clone())), None);
        let alices = |sequence, record| fleet.own(&fleet.alice, sequence, &record);
        let bobs = |sequence, record| fleet.own(&fleet.bob, sequence, &record);
        entries.push(alices(
            3,
            password(&fleet.alice, A, (1, 9), &PASSWORD_KEY, PASSWORD),
        ));
        assert_eq!(
            opened(&fleet.read(entries.clone())),
            Some((1, PASSWORD.to_vec()))
        );
        entries.push(bobs(3, password(&fleet.bob, A, (2, 1), &PASSWORD_KEY, HIS)));
        assert_eq!(
            opened(&fleet.read(entries.clone())),
            Some((2, HIS.to_vec()))
        );
        // Two of one version: the higher change id, whoever wrote it.
        let mut two_at_once = entries.clone();
        two_at_once.push(alices(
            4,
            password(&fleet.alice, A, (2, 2), &PASSWORD_KEY, PASSWORD),
        ));
        assert_eq!(
            opened(&fleet.read(two_at_once)),
            Some((2, PASSWORD.to_vec()))
        );
        // One under another key, or an older version put back, changes nothing.
        let stranger = PasswordKey::mint().expect("rng");
        entries.push(alices(
            5,
            password(&fleet.alice, B, (u64::MAX, 9), &stranger, b"planted"),
        ));
        entries.push(alices(
            6,
            password(&fleet.alice, A, (1, 9), &PASSWORD_KEY, PASSWORD),
        ));
        assert_eq!(
            opened(&fleet.read(entries.clone())),
            Some((2, HIS.to_vec()))
        );
        // Nor does what a removed device wrote.
        let bob = fleet.bob.enrolment.device_id();
        entries.push(fleet.own(
            &fleet.alice,
            7,
            &FleetRecord::Tombstone(Tombstone::sign(&fleet.account, &bob)),
        ));
        assert_eq!(opened(&fleet.read(entries)), Some((1, PASSWORD.to_vec())));
    }

    /// A record copied under another writer's name doesn't open.
    #[test]
    fn a_password_signed_by_another_device_doesnt_open() {
        let fleet = Fleet::new();
        let mut entries = indexed(&fleet);
        let alices = password(&fleet.alice, PasswordSlot::A, (3, 3), &PASSWORD_KEY, HIS);
        entries.push(fleet.own(&fleet.bob, 3, &alices));
        assert_eq!(opened(&fleet.read(entries)), None);
    }

    /// A vault's password at an epoch it moved on from isn't its password,
    /// and isn't kept.
    #[test]
    fn a_password_of_an_earlier_epoch_goes_with_it() {
        let fleet = Fleet::new();
        let mut entries = indexed(&fleet);
        let first = password(&fleet.alice, PasswordSlot::A, (9, 9), &PASSWORD_KEY, HIS);
        entries.push(fleet.own(&fleet.alice, 3, &first));
        entries.push(fleet.own(&fleet.alice, 4, &fleet.epoch(2, [0xd3; 32])));
        let read = fleet.read(entries.clone());
        assert_eq!(opened(&read), None);
        let kept = read.kept.len();
        entries.retain(|entry| *entry != fleet.own(&fleet.alice, 3, &first));
        assert!(kept <= entries.len());
        // One written ahead of its epoch counts once the epoch arrives.
        let ahead = VaultPassword::seal(
            &fleet.bob.enrolment.device_id(),
            &at(3, [0xd4; 32]),
            PasswordSlot::A,
            PasswordVersion::first().expect("rng"),
            &PASSWORD_KEY,
            PASSWORD,
        )
        .expect("seals");
        entries.push(fleet.own(&fleet.bob, 3, &FleetRecord::VaultPassword(Box::new(ahead))));
        let read = fleet.read(entries);
        assert_eq!(opened(&read), None);
        let mut entries = read.kept;
        entries.push(fleet.own(&fleet.alice, 5, &fleet.epoch(3, [0xd4; 32])));
        assert_eq!(opened(&fleet.read(entries)), Some((1, PASSWORD.to_vec())));
    }

    const TICKET: &[u8] = b"docaaaaticketforavaultdocument";

    fn ticket_access(ticket: &[u8]) -> Option<WriteAccess> {
        (ticket == TICKET).then(|| access(&VAULT_DOC))
    }

    /// The vault's secrets at epoch 1, as Alice seals them to `member`.
    fn sealed_to(fleet: &Fleet, member: &Device) -> FleetRecord {
        let secrets = seal_secrets(
            &fleet.alice.enrolment.device_id(),
            &at(1, VAULT_DOC),
            &checks(&KEYFILE_KEY, &VAULT, &VAULT_DOC, 1),
            &member.enrolment,
            TICKET,
            &KEYFILE_KEY,
            &[],
        );
        FleetRecord::VaultSecrets(secrets.expect("seals"))
    }

    fn held(password: &[u8]) -> HeldVault<'_> {
        HeldVault {
            vault_id: VAULT,
            ticket: TICKET,
            keyfile_key: &KEYFILE_KEY,
            password,
        }
    }

    /// The vault indexed by Alice, switched on for Bob, its password PASSWORD.
    fn shared(fleet: &Fleet) -> Vec<FleetEntry> {
        let mut entries = indexed(fleet);
        for (sequence, member) in [(3, &fleet.alice), (4, &fleet.bob)] {
            entries.push(fleet.own(&fleet.alice, sequence, &sealed_to(fleet, member)));
        }
        let first = password(
            &fleet.alice,
            PasswordSlot::A,
            (1, 9),
            &PASSWORD_KEY,
            PASSWORD,
        );
        entries.push(fleet.own(&fleet.alice, 5, &first));
        entries
    }

    fn change(
        fleet: &Fleet,
        entries: &[FleetEntry],
        by: &Device,
        opens_with: &[u8],
        new: &[u8],
    ) -> Result<Vec<FleetRecord>, PasswordRefused> {
        let view = fleet.read(entries.to_vec()).view;
        let key = by.keys.vault_key();
        let vault = held(opens_with);
        plan_password_change(&view, &by.enrolment, key, &vault, new, ticket_access)
    }

    fn current(
        fleet: &Fleet,
        entries: &[FleetEntry],
        by: &Device,
        opens_with: &[u8],
    ) -> CurrentPassword {
        let view = fleet.read(entries.to_vec()).view;
        let key = by.keys.vault_key();
        current_password(&view, &by.enrolment, key, &held(opens_with), ticket_access)
            .expect("opens")
    }

    /// `entries` with `records`, which `by` writes from `sequence` on.
    fn with(
        fleet: &Fleet,
        entries: &[FleetEntry],
        (by, sequence): (&Device, u64),
        records: &[FleetRecord],
    ) -> Vec<FleetEntry> {
        let written = (sequence..).zip(records);
        entries
            .iter()
            .cloned()
            .chain(written.map(|(sequence, record)| fleet.own(by, sequence, record)))
            .collect()
    }

    #[test]
    fn a_change_is_one_record_that_the_other_device_follows() {
        let fleet = Fleet::new();
        let entries = shared(&fleet);
        let (alice, bob) = (&fleet.alice, &fleet.bob);
        let records = change(&fleet, &entries, alice, PASSWORD, HIS).expect("plans");
        assert_eq!(records.len(), 1);
        let changed = with(&fleet, &entries, (alice, 6), &records);
        assert_eq!(
            opened(&fleet.read(changed.clone())),
            Some((2, HIS.to_vec()))
        );
        // Asked again, nothing more is written.
        assert_eq!(change(&fleet, &changed, alice, PASSWORD, HIS), Ok(vec![]));

        let hers = current(&fleet, &changed, bob, PASSWORD);
        assert_eq!(hers.password.as_deref().map(Vec::as_slice), Some(HIS));
        assert_eq!(hers.had_by, [alice.enrolment.device_id()]);
        // His own word has it before his file does, at the version it has,
        // so he can't go back.
        let records = change(&fleet, &changed, bob, PASSWORD, HIS).expect("plans");
        assert_eq!(records.len(), 1);
        let followed = with(&fleet, &changed, (bob, 3), &records);
        assert_eq!(
            opened(&fleet.read(followed.clone())),
            Some((2, HIS.to_vec()))
        );
        assert_eq!(change(&fleet, &followed, bob, PASSWORD, HIS), Ok(vec![]));
        let again = current(&fleet, &followed, bob, PASSWORD);
        assert_eq!(again.password.as_deref().map(Vec::as_slice), Some(HIS));
        assert!(again.had_by.contains(&bob.enrolment.device_id()));
        assert!(current(&fleet, &followed, bob, HIS).password.is_none());
    }

    #[test]
    fn of_two_changes_at_once_both_devices_take_the_same_one() {
        let fleet = Fleet::new();
        let entries = shared(&fleet);
        let (alice, bob) = (&fleet.alice, &fleet.bob);
        let hers = change(&fleet, &entries, alice, PASSWORD, b"hers").expect("plans");
        let his = change(&fleet, &entries, bob, PASSWORD, HIS).expect("plans");
        let both = with(&fleet, &entries, (alice, 6), &hers);
        let both = with(&fleet, &both, (bob, 3), &his);
        let (version, won) = opened(&fleet.read(both.clone())).expect("opens");
        assert_eq!(version, 2);
        let told = [(alice, b"hers".as_slice()), (bob, HIS)].map(|(by, its_own)| {
            let won = current(&fleet, &both, by, its_own);
            won.password.map(|password| password.to_vec())
        });
        let told: Vec<_> = told.into_iter().flatten().collect();
        assert_eq!(told, [won], "only the one that lost is told");
    }

    #[test]
    fn a_version_copied_onto_another_password_isnt_the_one_it_was_copied_from() {
        let fleet = Fleet::new();
        let entries = shared(&fleet);
        let ids = [&fleet.alice, &fleet.bob].map(|by| by.enrolment.device_id());
        // The later id is the one of two readers take.
        let (first, later, last) = if ids[0] < ids[1] {
            (&fleet.alice, (&fleet.bob, 3), 6)
        } else {
            (&fleet.bob, (&fleet.alice, 6), 3)
        };
        let word = |by, its: &[u8]| password(by, PasswordSlot::B, (2, 9), &PASSWORD_KEY, its);
        let both = with(&fleet, &entries, (first, last), &[word(first, b"chosen")]);
        let both = with(&fleet, &both, later, &[word(later.0, b"copied")]);
        let won = current(&fleet, &both, first, b"chosen");
        assert_eq!(
            won.password.as_deref().map(Vec::as_slice),
            Some(&b"copied"[..])
        );
        assert_eq!(won.had_by, [later.0.enrolment.device_id()]);
        // Following it puts it in this device's own word.
        let records = change(&fleet, &both, first, b"chosen", b"copied").expect("plans");
        assert_eq!(records.len(), 1);
    }

    #[test]
    fn a_device_behind_changes_nothing_but_passes_on_what_its_file_opens_with() {
        let fleet = Fleet::new();
        let entries = shared(&fleet);
        let alice = &fleet.alice;
        assert_eq!(
            change(&fleet, &entries, alice, b"outside", HIS),
            Err(PasswordRefused::PasswordDiffers)
        );
        let passed_on = change(&fleet, &entries, alice, b"outside", b"outside").expect("plans");
        let passed_on = with(&fleet, &entries, (alice, 6), &passed_on);
        assert_eq!(
            opened(&fleet.read(passed_on)),
            Some((2, b"outside".to_vec()))
        );
    }

    #[test]
    fn a_change_that_cant_be_made_is_refused() {
        let fleet = Fleet::new();
        let entries = shared(&fleet);
        let alice = &fleet.alice;
        let too_long = [b'x'; MAX_VAULT_PASSWORD_BYTES + 1];
        assert_eq!(
            change(&fleet, &entries, alice, PASSWORD, &too_long),
            Err(PasswordRefused::Seal(SealSecretsError::PasswordTooLong))
        );
        // Not switched on for him, or no password there to change.
        let own = |entries: &[FleetEntry], keep: usize| entries[..keep].to_vec();
        assert_eq!(
            change(
                &fleet,
                &own(&entries, entries.len() - 2),
                &fleet.bob,
                PASSWORD,
                HIS
            ),
            Err(PasswordRefused::NotSwitchedOn)
        );
        assert_eq!(
            change(
                &fleet,
                &own(&entries, entries.len() - 1),
                alice,
                PASSWORD,
                HIS
            ),
            Err(PasswordRefused::PasswordUnread)
        );
        let last = password(
            alice,
            PasswordSlot::A,
            (u64::MAX, 9),
            &PASSWORD_KEY,
            PASSWORD,
        );
        let last = with(&fleet, &entries, (alice, 6), &[last]);
        assert_eq!(
            change(&fleet, &last, alice, PASSWORD, HIS),
            Err(PasswordRefused::VersionsExhausted)
        );
    }
}
