//! Tests of removing a device: the successor and its secrets, the removal's
//! plan, following it, and carrying a device's own word over.

use keys_pairing::vault_seal::{KEYFILE_KEY_BYTES, SEALED_FLEET_SUCCESSOR_OVERHEAD_BYTES};
use keys_pairing::{AccountKeys, AccountPublicKeys, DeviceKeys, FleetKey, RecoverySecret};

use super::read::FleetRefused;
use super::*;
use crate::enrolment::{DeviceEnrolment, EnrolmentRequest};
use crate::statement::FleetKind;
use crate::test_support::{
    PASSWORD, access, checks, factors, left, rekey_proof, seal_secrets, sign_epoch,
    stand_in_device_id, usable_ed25519, usable_signing_key,
};
use crate::ticket::WriteAccess;
use keys_pairing::keys::SIGNING_PUBLIC_KEY_BYTES;
use std::collections::{BTreeMap, BTreeSet};

mod people;
mod rekey;

const OLD_DOC: [u8; 32] = [0xa1; 32];
const NEW_DOC: [u8; 32] = [0xb2; 32];
/// A document of someone else's choosing.
const ROGUE_DOC: [u8; 32] = [0xe5; 32];
const SHARED: VaultId = [0x51; 16];
const MINE: VaultId = [0x52; 16];
const SHARED_DOC: [u8; 32] = [0xd4; 32];
const SHARED_NEXT_DOC: [u8; 32] = [0xdc; 32];
const MINE_DOC: [u8; 32] = [0x2d; 32];
const MINE_NEXT_DOC: [u8; 32] = [0xbb; 32];
const SHARED_THIRD_DOC: [u8; 32] = [0xd5; 32];
const THIRD_DOC: [u8; 32] = [0xb3; 32];

/// Where the device running a removal holds a vault: `doc_id`, whose
/// epoch's keyfile key is `keyfile_key`.
fn held_at(doc_id: [u8; 32], keyfile_key: &'static [u8; KEYFILE_KEY_BYTES]) -> MovedFrom<'static> {
    MovedFrom {
        access: kept(access(&doc_id)),
        keyfile_key,
    }
}

/// `value` for the rest of the tests' run, for the planners' inputs, which
/// borrow what they are given.
fn kept<T>(value: T) -> &'static T {
    Box::leak(Box::new(value))
}

const OLD_FLEET_TICKET: &[u8] = b"ticket-old-fleet";
const NEW_FLEET_TICKET: &[u8] = b"ticket-new-fleet";
const ROGUE_TICKET: &[u8] = b"ticket-rogue";
const SHARED_TICKET: &[u8] = b"ticket-shared";
const SHARED_NEXT_TICKET: &[u8] = b"ticket-shared-next";
const MINE_TICKET: &[u8] = b"ticket-mine";
const MINE_NEXT_TICKET: &[u8] = b"ticket-mine-next";
const SHARED_THIRD_TICKET: &[u8] = b"ticket-shared-third";
const THIRD_FLEET_TICKET: &[u8] = b"ticket-third-fleet";
const OLD_KEYFILE_KEY: [u8; KEYFILE_KEY_BYTES] = [0x0a; KEYFILE_KEY_BYTES];
const NEW_KEYFILE_KEY: [u8; KEYFILE_KEY_BYTES] = [0x0b; KEYFILE_KEY_BYTES];
/// The keyfile key of a second re-key, past `NEW_KEYFILE_KEY`'s.
const THIRD_KEYFILE_KEY: [u8; KEYFILE_KEY_BYTES] = [0x0c; KEYFILE_KEY_BYTES];

/// What each stand-in ticket gives.
fn write_access(ticket: &[u8]) -> Option<WriteAccess> {
    let doc = match ticket {
        OLD_FLEET_TICKET => OLD_DOC,
        NEW_FLEET_TICKET => NEW_DOC,
        ROGUE_TICKET => ROGUE_DOC,
        SHARED_TICKET => SHARED_DOC,
        SHARED_NEXT_TICKET => SHARED_NEXT_DOC,
        MINE_TICKET => MINE_DOC,
        MINE_NEXT_TICKET => MINE_NEXT_DOC,
        SHARED_THIRD_TICKET => SHARED_THIRD_DOC,
        THIRD_FLEET_TICKET => THIRD_DOC,
        CAROLS_TICKET => CAROLS_DOC,
        _ => return None,
    };
    Some(access(&doc))
}

struct Device {
    keys: DeviceKeys,
    author: [u8; 32],
    enrolment: DeviceEnrolment,
}

impl Device {
    fn new(account: &AccountKeys) -> Self {
        let keys = DeviceKeys::generate().expect("rng");
        let author = usable_ed25519();
        let enrolment = DeviceEnrolment::sign(
            account,
            &EnrolmentRequest::sign(&keys, usable_ed25519(), author),
        )
        .expect("usable keys");
        Self {
            keys,
            author,
            enrolment,
        }
    }

    fn id(&self) -> DeviceId {
        self.enrolment.device_id()
    }
}

/// An account of three devices: Alice runs the removal, Bob remains, Carol
/// is removed. Carol is a member of the shared vault, not of Alice's and
/// Bob's own.
struct World {
    account: AccountKeys,
    recovery: RecoverySecret,
    old_key: FleetKey,
    new_key: FleetKey,
    alice: Device,
    bob: Device,
    carol: Device,
    sequence: std::cell::Cell<u64>,
}

impl World {
    fn new() -> Self {
        let (account, recovery) = AccountKeys::generate().expect("rng");
        Self {
            recovery,
            alice: Device::new(&account),
            bob: Device::new(&account),
            carol: Device::new(&account),
            account,
            old_key: FleetKey::generate().expect("rng"),
            new_key: FleetKey::generate().expect("rng"),
            sequence: std::cell::Cell::new(0),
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

    /// `writer`'s record in document `doc` under `key`, at its next
    /// sequence, under its own author.
    fn write(
        &self,
        key: &FleetKey,
        doc: &[u8; 32],
        writer: &Device,
        record: &FleetRecord,
    ) -> FleetEntry {
        self.sequence.set(self.sequence.get() + 1);
        let sealed = seal_record(
            key,
            doc,
            writer.keys.sync_keys(),
            self.sequence.get(),
            record,
        )
        .expect("seals");
        FleetEntry {
            author: writer.author,
            key: sealed.key.to_vec(),
            value: sealed.value,
        }
    }

    fn old(&self, writer: &Device, record: &FleetRecord) -> FleetEntry {
        self.write(&self.old_key, &OLD_DOC, writer, record)
    }

    fn new_doc(&self, writer: &Device, record: &FleetRecord) -> FleetEntry {
        self.write(&self.new_key, &NEW_DOC, writer, record)
    }

    fn read_old(&self, entries: &[FleetEntry]) -> FleetRead {
        read_fleet(
            &self.anchor(),
            &self.old_key,
            &OLD_DOC,
            Vec::new(),
            entries.to_vec(),
        )
    }

    fn read_new(&self, entries: &[FleetEntry]) -> FleetRead {
        read_fleet(
            &self.anchor(),
            &self.new_key,
            &NEW_DOC,
            Vec::new(),
            entries.to_vec(),
        )
    }

    fn secrets(
        sealer: &Device,
        member: &Device,
        epoch: &VaultEpoch,
        ticket: &[u8],
        key: &[u8; KEYFILE_KEY_BYTES],
    ) -> FleetRecord {
        FleetRecord::VaultSecrets(
            seal_secrets(
                &sealer.id(),
                &epoch.into(),
                &epoch.checks(),
                &member.enrolment,
                ticket,
                key,
                &[],
            )
            .expect("seals"),
        )
    }

    /// The old document before the removal: three devices, each named and
    /// saying what it is; the shared vault at epoch 1 with all three as
    /// members, switched off for Bob from Alice, on for Carol from Bob and
    /// off for Alice from Carol, and Alice's and Bob's own vault with just them; Bob holding both.
    fn before(&self) -> Vec<FleetEntry> {
        let shared = sign_epoch(
            &self.account,
            &SHARED,
            &SHARED_DOC,
            1,
            &OLD_KEYFILE_KEY,
            &[],
        );
        let mine = sign_epoch(&self.account, &MINE, &MINE_DOC, 1, &OLD_KEYFILE_KEY, &[]);
        let mut entries = Vec::new();
        for (device, name) in [
            (&self.alice, "Mac"),
            (&self.bob, "Phone"),
            (&self.carol, "iPad"),
        ] {
            entries.push(self.old(device, &FleetRecord::Enrolment(device.enrolment.clone())));
            entries.push(self.old(
                &self.alice,
                &FleetRecord::DeviceName(DeviceName {
                    device_id: device.id(),
                    name: name.to_owned(),
                }),
            ));
            entries.push(self.old(
                device,
                &FleetRecord::DeviceInfo(DeviceInfo {
                    platform: "macos".to_owned(),
                    paired_at: 1,
                    last_seen: 2,
                }),
            ));
        }
        entries.push(self.old(&self.alice, &FleetRecord::VaultEpoch(shared.clone())));
        entries.push(self.old(&self.alice, &FleetRecord::VaultEpoch(mine.clone())));
        entries.push(self.old(
            &self.alice,
            &FleetRecord::VaultLook(VaultLook {
                vault_id: SHARED,
                name: "Family".to_owned(),
                icon: "house".to_owned(),
                colour: [1, 2, 3],
            }),
        ));
        for (writer, device, on) in [
            (&self.alice, &self.bob, false),
            (&self.bob, &self.carol, true),
            (&self.carol, &self.alice, false),
        ] {
            entries.push(self.old(
                writer,
                &FleetRecord::SwitchIntent(SwitchIntent {
                    vault_id: SHARED,
                    device_id: device.id(),
                    on,
                }),
            ));
        }
        for member in [&self.alice, &self.bob, &self.carol] {
            entries.push(self.old(
                &self.alice,
                &Self::secrets(
                    &self.alice,
                    member,
                    &shared,
                    SHARED_TICKET,
                    &OLD_KEYFILE_KEY,
                ),
            ));
        }
        for member in [&self.alice, &self.bob] {
            entries.push(self.old(
                &self.alice,
                &Self::secrets(&self.alice, member, &mine, MINE_TICKET, &OLD_KEYFILE_KEY),
            ));
        }
        for (vault, doc_id) in [(SHARED, SHARED_DOC), (MINE, MINE_DOC)] {
            entries.push(self.old(
                &self.bob,
                &FleetRecord::Holding(Holding {
                    vault_id: vault,
                    epoch: 1,
                    doc_id,
                    has_secrets: true,
                    own_head: None,
                    peer_heads: Vec::new(),
                    released: false,
                }),
            ));
        }
        entries
    }

    /// The old document with Bob's only enrolment copy under Carol's
    /// author (as where Carol ran the last move), read once; then the
    /// document once whoever has Carol replaced that copy and enrolled, with
    /// the account identity key, a device of its own on Bob's endpoint and
    /// author ids (it can't name Bob's device id with other keys: that needs
    /// Bob's own signature): the first read, the document after, and the
    /// squatting enrolment, which clashes with Bob's.
    fn bob_squatted(&self) -> (FleetRead, Vec<FleetEntry>, DeviceEnrolment) {
        let mut old = self.before();
        let carols_copy = self.old(
            &self.carol,
            &FleetRecord::Enrolment(self.bob.enrolment.clone()),
        );
        old.retain(|e| !(e.author == self.bob.author && e.key == carols_copy.key));
        old.push(carols_copy.clone());
        let first = self.read_old(&old);
        assert!(
            first
                .view
                .devices
                .iter()
                .any(|d| d.enrolment == self.bob.enrolment)
        );

        let thief = DeviceKeys::generate().expect("rng");
        let squatter = DeviceEnrolment::sign(
            &self.account,
            &EnrolmentRequest::sign(
                &thief,
                self.bob.enrolment.endpoint_id(),
                self.bob.enrolment.author_id(),
            ),
        )
        .expect("signs");
        let mut after: Vec<FleetEntry> = old.into_iter().filter(|e| *e != carols_copy).collect();
        after.push(self.old(&self.carol, &FleetRecord::Enrolment(squatter.clone())));
        (first, after, squatter)
    }

    /// `entries` read as a reader that kept `last`'s entries reads them.
    fn read_old_after(&self, last: &FleetRead, entries: &[FleetEntry]) -> FleetRead {
        read_fleet(
            &self.anchor(),
            &self.old_key,
            &OLD_DOC,
            last.kept.clone(),
            entries.to_vec(),
        )
    }

    fn remover(&self) -> Remover<'_> {
        Remover {
            account: &self.account,
            enrolment: &self.alice.enrolment,
        }
    }

    fn new_fleet(&self) -> NewFleet<'_> {
        NewFleet {
            key: &self.new_key,
            doc_id: NEW_DOC,
            ticket: NEW_FLEET_TICKET,
        }
    }

    fn rekeyed_shared(&self) -> RekeyedVault<'_> {
        RekeyedVault {
            vault_id: SHARED,
            doc_id: SHARED_NEXT_DOC,
            ticket: SHARED_NEXT_TICKET,
            factors: kept(factors(&NEW_KEYFILE_KEY)),
            password: PASSWORD,
            members: vec![self.alice.id(), self.bob.id()],
            from: held_at(SHARED_DOC, &OLD_KEYFILE_KEY),
        }
    }

    /// Alice removes Carol: the old document's entries afterwards, and the
    /// new document's as Alice writes it.
    fn removed(&self) -> (Vec<FleetEntry>, Vec<FleetEntry>, RemovalPlan) {
        let mut old = self.before();
        let read = self.read_old(&old);
        let plan = plan_removal(
            &read.view,
            0,
            &self.carol.id(),
            &self.remover(),
            &self.new_fleet(),
            &[self.rekeyed_shared()],
            &[],
            write_access,
        )
        .expect("plans");
        old.extend(plan.old_doc.iter().map(|r| self.old(&self.alice, r)));
        let new = plan
            .new_doc
            .iter()
            .map(|r| self.new_doc(&self.alice, r))
            .collect();
        (old, new, plan)
    }
}

fn ids(devices: &[FleetDevice]) -> Vec<DeviceId> {
    devices.iter().map(|d| d.enrolment.device_id()).collect()
}

fn sorted(mut ids: Vec<DeviceId>) -> Vec<DeviceId> {
    ids.sort_unstable();
    ids
}

fn members(view: &FleetView, vault: &VaultId) -> Vec<DeviceId> {
    view.vaults
        .iter()
        .find(|v| v.vault_id == *vault)
        .expect("the vault")
        .members
        .iter()
        .map(|m| m.device_id)
        .collect()
}

#[test]
fn a_successor_is_the_accounts_and_names_one_document_under_one_key() {
    let w = World::new();
    let successor =
        FleetSuccessor::sign(&w.account, &OLD_DOC, 1, &w.new_key, &NEW_DOC).expect("signs");
    assert!(successor.names(&w.new_key, &NEW_DOC));
    assert!(!successor.names(&w.new_key, &ROGUE_DOC));
    assert!(!successor.names(&w.old_key, &NEW_DOC));
    assert_eq!(
        FleetSuccessor::sign(&w.account, &OLD_DOC, 0, &w.new_key, &NEW_DOC),
        Err(RecordError::Invalid)
    );
    assert_eq!(
        FleetSuccessor::sign(&w.account, &NEW_DOC, 1, &w.new_key, &NEW_DOC),
        Err(RecordError::Invalid)
    );
    assert!(successor.leaves(&OLD_DOC));
    assert!(!successor.leaves(&NEW_DOC));
    let record = FleetRecord::FleetSuccessor(successor);
    assert!(record.is_the_accounts());
    let bytes = record.encode().expect("encodes");
    assert_eq!(
        FleetRecord::decode(FleetKind::FleetSuccessor, &bytes, &w.identity()),
        Ok(record)
    );
    let (other, _) = AccountKeys::generate().expect("rng");
    assert_eq!(
        FleetRecord::decode(
            FleetKind::FleetSuccessor,
            &bytes,
            &other.identity_public_key()
        ),
        Err(RecordError::NotAccountSigned)
    );
    for index in 0..bytes.len() {
        let mut altered = bytes.clone();
        altered[index] ^= 1;
        assert!(
            FleetRecord::decode(FleetKind::FleetSuccessor, &altered, &w.identity()).is_err(),
            "byte {index}"
        );
    }
    for length in 0..bytes.len() {
        assert_eq!(
            FleetRecord::decode(FleetKind::FleetSuccessor, &bytes[..length], &w.identity()),
            Err(RecordError::Malformed),
            "cut to {length}"
        );
    }
}

#[test]
fn successor_secrets_open_only_for_their_member_as_from_their_sealer() {
    let w = World::new();
    let successor =
        FleetSuccessor::sign(&w.account, &OLD_DOC, 1, &w.new_key, &NEW_DOC).expect("signs");
    let seal = |sealer: &Device, member: &Device| {
        SuccessorSecrets::seal(
            &OLD_DOC,
            &successor,
            &sealer.id(),
            &member.enrolment,
            &w.new_key,
            NEW_FLEET_TICKET,
        )
        .expect("seals")
    };
    let for_bob = seal(&w.alice, &w.bob);
    let (key, ticket) = for_bob
        .open(&OLD_DOC, &successor, w.bob.keys.sync_keys(), &w.alice.id())
        .expect("opens");
    assert!(successor.names(&key, &NEW_DOC));
    assert_eq!(ticket.as_slice(), NEW_FLEET_TICKET);

    // Not for another member, sealer, old document or successor.
    let opens = |secrets: &SuccessorSecrets,
                 doc: &[u8; 32],
                 s: &FleetSuccessor,
                 me: &Device,
                 sealer: &Device| {
        secrets
            .open(doc, s, me.keys.sync_keys(), &sealer.id())
            .is_some()
    };
    assert!(!opens(&for_bob, &OLD_DOC, &successor, &w.carol, &w.alice));
    assert!(!opens(&for_bob, &OLD_DOC, &successor, &w.bob, &w.carol));
    assert!(!opens(&for_bob, &ROGUE_DOC, &successor, &w.bob, &w.alice));
    let later = FleetSuccessor::sign(&w.account, &OLD_DOC, 2, &w.new_key, &NEW_DOC).expect("signs");
    assert!(!opens(&for_bob, &OLD_DOC, &later, &w.bob, &w.alice));
    // A record rewritten to name Carol opens for nobody.
    let bytes = FleetRecord::SuccessorSecrets(for_bob.clone())
        .encode()
        .expect("encodes");
    let member_at = 8 + 32;
    let mut renamed = bytes.clone();
    renamed[member_at..member_at + 32].copy_from_slice(w.carol.id().as_bytes());
    let FleetRecord::SuccessorSecrets(renamed) =
        FleetRecord::decode(FleetKind::SuccessorSecrets, &renamed, &w.identity()).expect("decodes")
    else {
        panic!("not successor secrets");
    };
    assert!(!opens(&renamed, &OLD_DOC, &successor, &w.carol, &w.alice));
    assert!(!opens(&renamed, &OLD_DOC, &successor, &w.bob, &w.alice));

    // Sealing refuses a ticket that isn't one.
    assert_eq!(
        SuccessorSecrets::seal(
            &OLD_DOC,
            &successor,
            &w.alice.id(),
            &w.bob.enrolment,
            &w.new_key,
            b""
        ),
        Err(SealSecretsError::Ticket)
    );
    // The envelope names no sender, so anyone holding Bob's public keys
    // (Carol here) can seal him a key and ticket of their own under
    // Alice's id, and it opens as from her: what makes it the account's is
    // only that the account-signed successor names it, which it doesn't.
    let rogue_key = FleetKey::generate().expect("rng");
    let planted = SuccessorSecrets::seal(
        &OLD_DOC,
        &successor,
        &w.alice.id(),
        &w.bob.enrolment,
        &rogue_key,
        ROGUE_TICKET,
    )
    .expect("seals");
    let (key, ticket) = planted
        .open(&OLD_DOC, &successor, w.bob.keys.sync_keys(), &w.alice.id())
        .expect("opens");
    let doc = write_access(&ticket).expect("a ticket").doc_id;
    assert!(!successor.names(&key, &doc));
}

#[test]
fn successor_secrets_decode_only_in_their_one_canonical_form() {
    let w = World::new();
    let check = [7; 32];
    // The envelope's overhead and the fleet key, before the ticket.
    let key_sealed = SEALED_FLEET_SUCCESSOR_OVERHEAD_BYTES;
    let good = SuccessorSecrets::from_parts(1, check, w.bob.id(), vec![0; key_sealed + 1]);
    let bytes = FleetRecord::SuccessorSecrets(good.clone())
        .encode()
        .expect("encodes");
    assert_eq!(
        FleetRecord::decode(FleetKind::SuccessorSecrets, &bytes, &w.identity()),
        Ok(FleetRecord::SuccessorSecrets(good))
    );
    let bad = SuccessorSecrets::from_parts(0, check, w.bob.id(), vec![0; key_sealed + 1]);
    let mut out = Vec::new();
    bad.encode(&mut out).expect("encodes");
    assert_eq!(
        FleetRecord::decode(FleetKind::SuccessorSecrets, &out, &w.identity()),
        Err(RecordError::Malformed)
    );
    // A sealed field with no ticket after the key, or too long, can't be
    // written or read.
    for length in [key_sealed, key_sealed + MAX_FLEET_TICKET_BYTES + 1] {
        let record = FleetRecord::SuccessorSecrets(SuccessorSecrets::from_parts(
            1,
            check,
            w.bob.id(),
            vec![0; length],
        ));
        assert_eq!(record.encode(), Err(RecordError::Invalid), "{length}");
    }
    let mut longer = bytes.clone();
    longer.push(0);
    assert_eq!(
        FleetRecord::decode(FleetKind::SuccessorSecrets, &longer, &w.identity()),
        Err(RecordError::Malformed)
    );
}

#[test]
fn a_removal_moves_the_remaining_devices_to_the_new_document() {
    let w = World::new();
    let (old, new, plan) = w.removed();
    assert_eq!(plan.epoch, 1);

    // Bob reads the old document: Carol removed, the account moved on.
    let at_old = w.read_old(&old).view;
    assert_eq!(at_old.epoch, None);
    // The first document came from none.
    assert_eq!(at_old.previous, None);
    assert!(at_old.is_removed(&w.carol.id()));
    assert_eq!(
        sorted(ids(&at_old.devices)),
        sorted(vec![w.alice.id(), w.bob.id()])
    );
    let followed = at_old
        .open_successor(0, w.bob.keys.sync_keys(), write_access)
        .expect("Bob follows");
    assert_eq!((followed.epoch, followed.doc_id), (1, NEW_DOC));
    assert_eq!(followed.ticket.as_slice(), NEW_FLEET_TICKET);
    assert!(
        at_old
            .successor
            .as_deref()
            .expect("a successor")
            .names(&followed.key, &NEW_DOC)
    );

    // Alice sealed herself the same, so she can follow too.
    let alice_followed = at_old
        .open_successor(0, w.alice.keys.sync_keys(), write_access)
        .expect("Alice follows");
    assert_eq!(alice_followed.doc_id, NEW_DOC);

    // Carol, removed, is sealed nothing.
    assert_eq!(
        at_old
            .open_successor(0, w.carol.keys.sync_keys(), write_access)
            .unwrap_err(),
        SuccessorRefused::NothingOpens
    );

    // The new document, read under the key Bob opened.
    let at_new = read_fleet(
        &w.anchor(),
        &followed.key,
        &NEW_DOC,
        Vec::new(),
        new.clone(),
    )
    .view;
    assert_eq!(at_new.epoch, Some(1));
    // It names the document it came from, which its devices keep serving.
    assert_eq!(at_new.previous, Some(OLD_DOC));
    assert!(at_new.successor.is_none());
    assert!(at_new.is_removed(&w.carol.id()));
    assert_eq!(
        sorted(ids(&at_new.devices)),
        sorted(vec![w.alice.id(), w.bob.id()])
    );
    assert!(at_new.devices.iter().all(|d| d.name.is_some()));
    let shared = at_new
        .vaults
        .iter()
        .find(|v| v.vault_id == SHARED)
        .expect("shared");
    assert_eq!((shared.epoch, shared.doc_id), (2, SHARED_NEXT_DOC));
    assert_eq!(
        sorted(members(&at_new, &SHARED)),
        sorted(vec![w.alice.id(), w.bob.id()])
    );
    assert_eq!(
        shared.look.as_ref().map(|l| l.name.as_str()),
        Some("Family")
    );
    // Bob's switch-off stands at the new epoch, signed by Alice, who ran
    // the removal and so is its writer there; Carol's switch-on, about a
    // removed device, goes, as does Alice's switch-off, a removed device's
    // word.
    assert_eq!(
        shared
            .switches
            .iter()
            .map(|s| (s.device_id, s.on, s.by))
            .collect::<Vec<_>>(),
        [(w.bob.id(), false, w.alice.id())]
    );
    let opened = shared
        .open_keyfile_key(&at_new.devices, &w.bob.id(), w.bob.keys.vault_key())
        .expect("opens");
    assert_eq!(*opened, NEW_KEYFILE_KEY);
    assert_eq!(
        shared
            .open_ticket(&at_new.devices, w.bob.keys.sync_keys(), write_access)
            .as_deref()
            .map(Vec::as_slice),
        Some(SHARED_NEXT_TICKET)
    );
    // Alice's and Bob's own vault keeps its epoch, members to come.
    let mine = at_new
        .vaults
        .iter()
        .find(|v| v.vault_id == MINE)
        .expect("mine");
    assert_eq!((mine.epoch, mine.doc_id), (1, MINE_DOC));
    assert_eq!(mine.members, []);
    // Of the removed device, only its tombstone is in the new document.
    assert!(!at_new.account_records.iter().any(|r| matches!(
        r,
        FleetRecord::Enrolment(e) if e.device_id() == w.carol.id()
    )));
    assert!(
        read_fleet(&w.anchor(), &followed.key, &NEW_DOC, Vec::new(), new)
            .refused
            .iter()
            .all(|r| r.reason == FleetRefused::Removed)
    );
}

/// Each removal's new document has the remaining devices' enrolments and that
/// removal's tombstone: nothing of a device an earlier one removed, so an
/// account can remove devices for good.
#[test]
fn a_removal_carries_nothing_of_a_device_removed_before() {
    let w = World::new();
    let old: Vec<FleetEntry> = [&w.alice, &w.bob, &w.carol]
        .into_iter()
        .map(|device| FleetRecord::Enrolment(device.enrolment.clone()))
        .chain([FleetRecord::Tombstone(Tombstone::sign(
            &w.account,
            &w.carol.id(),
        ))])
        .map(|record| w.old(&w.alice, &record))
        .collect();
    let view = w.read_old(&old).view;
    assert!(view.is_removed(&w.carol.id()));
    let second = plan_removal(
        &view,
        0,
        &w.bob.id(),
        &w.remover(),
        &w.new_fleet(),
        &[],
        &[],
        write_access,
    )
    .expect("plans");
    let of_devices: Vec<(FleetKind, DeviceId)> = second
        .new_doc
        .iter()
        .filter_map(|record| match record {
            FleetRecord::Enrolment(e) => Some((FleetKind::Enrolment, e.device_id())),
            FleetRecord::Tombstone(t) => Some((FleetKind::Tombstone, t.device_id())),
            _ => None,
        })
        .collect();
    assert_eq!(
        of_devices,
        [
            (FleetKind::Tombstone, w.bob.id()),
            (FleetKind::Enrolment, w.alice.id()),
        ]
    );
}

/// A document a re-key moved a vault off, as the vault's current epoch
/// says, isn't indexed again as a new vault: it is abandoned, and the
/// removed device still holds its ticket and old keyfile. That holds for a
/// copy that opens with another keyfile than the epoch moved from too,
/// which couldn't check the move's proof.
#[test]
fn a_document_a_rekey_moved_a_vault_off_isnt_indexed_as_a_new_vault() {
    let w = World::new();
    let (_, new, _) = w.removed();
    let at_new = w.read_new(&new).view;
    assert_eq!(moved_off(&at_new, &SHARED_DOC), Some(SHARED));
    assert_eq!(moved_off(&at_new, &MINE_DOC), None);
    for keyfile_key in [&OLD_KEYFILE_KEY, &THIRD_KEYFILE_KEY] {
        assert_eq!(
            plan_index(
                &at_new,
                &w.account,
                &w.alice.enrolment,
                w.alice.keys.vault_key(),
                &HeldVault {
                    vault_id: [0x99; 16],
                    ticket: SHARED_TICKET,
                    keyfile_key,
                    password: PASSWORD,
                },
                &SHARED_DOC,
                Heads::default(),
                write_access,
            ),
            Err(IndexRefused::DocMovedOff(SHARED))
        );
    }
}

/// The secrets a device sealed for a vault the removal keeps at the same
/// epoch and document are carried over as they are, locked or not, so a
/// member that hasn't opened them yet finds them in the new document; those
/// of a vault the removal re-keyed aren't, nor those for the removed device.
#[test]
fn a_device_carries_the_secrets_it_sealed_for_a_vault_kept_as_it_was() {
    let w = World::new();
    let (mut old, mut new, _) = w.removed();
    // Alice had also sealed her and Bob's vault for Carol, now removed.
    let mine_epoch = sign_epoch(&w.account, &MINE, &MINE_DOC, 1, &OLD_KEYFILE_KEY, &[]);
    old.push(w.old(
        &w.alice,
        &World::secrets(
            &w.alice,
            &w.carol,
            &mine_epoch,
            MINE_TICKET,
            &OLD_KEYFILE_KEY,
        ),
    ));
    let at_old = w.read_old(&old).view;
    let at_new = w.read_new(&new).view;
    let carried = carry_over(&at_old, &at_new, &w.alice.enrolment);
    let sealed: Vec<_> = carried
        .iter()
        .filter_map(|r| match r {
            FleetRecord::VaultSecrets(secrets) => Some(secrets),
            _ => None,
        })
        .collect();
    // Only her own vault's, at the binding it kept, for the members left:
    // none for the re-keyed vault's superseded binding, none for Carol.
    assert!(
        sealed
            .iter()
            .all(|s| (s.vault_id(), s.doc_id(), s.epoch()) == (MINE, MINE_DOC, 1))
    );
    assert_eq!(
        sorted(sealed.iter().map(|s| s.member()).collect()),
        sorted(vec![w.alice.id(), w.bob.id()])
    );
    new.extend(carried.iter().map(|r| w.new_doc(&w.alice, r)));
    let after = w.read_new(&new).view;
    assert_eq!(
        sorted(members(&after, &MINE)),
        sorted(vec![w.alice.id(), w.bob.id()])
    );
    let mine = after
        .vaults
        .iter()
        .find(|v| v.vault_id == MINE)
        .expect("mine");
    let opened = mine
        .open_secrets(
            &after.devices,
            w.bob.keys.sync_keys(),
            w.bob.keys.vault_key(),
            write_access,
        )
        .expect("opens");
    assert_eq!(opened.ticket.as_slice(), MINE_TICKET);
    assert_eq!(*opened.factors.keyfile_key, OLD_KEYFILE_KEY);
}

/// A vault's password goes to the new fleet document whether the removal
/// re-keys the vault or leaves it: the remover writes a re-keyed one's, and
/// each device carries over the ones it wrote.
#[test]
fn a_removal_takes_each_vaults_password_to_the_new_document() {
    let w = World::new();
    let mut old = w.before();
    let at = |vault_id, doc_id| EpochBinding {
        vault_id,
        doc_id,
        epoch: 1,
    };
    let key = &factors(&OLD_KEYFILE_KEY).password_key;
    for at in [at(SHARED, SHARED_DOC), at(MINE, MINE_DOC)] {
        let version = PasswordVersion::first().expect("rng");
        let password =
            VaultPassword::seal(&w.bob.id(), &at, PasswordSlot::A, version, key, PASSWORD)
                .expect("seals");
        old.push(w.old(&w.bob, &FleetRecord::VaultPassword(Box::new(password))));
    }
    let at_old = w.read_old(&old).view;
    let plan = |password: &'static [u8]| {
        plan_removal(
            &at_old,
            0,
            &w.carol.id(),
            &w.remover(),
            &w.new_fleet(),
            &[RekeyedVault {
                password,
                ..w.rekeyed_shared()
            }],
            &[],
            write_access,
        )
    };
    assert_eq!(
        plan(kept([b'x'; MAX_VAULT_PASSWORD_BYTES + 1])).map(|_| ()),
        Err(RemovalRefused::PasswordTooLong(SHARED))
    );
    let mut new: Vec<FleetEntry> = plan(PASSWORD)
        .expect("plans")
        .new_doc
        .iter()
        .map(|record| w.new_doc(&w.alice, record))
        .collect();
    let password_of = |new: &[FleetEntry], vault_id| {
        let view = w.read_new(new).view;
        let vault = view.vaults.iter().find(|v| v.vault_id == vault_id);
        vault
            .expect("indexed")
            .open_password(key)
            .map(|opened| opened.password.to_vec())
    };
    assert_eq!(password_of(&new, SHARED).as_deref(), Some(PASSWORD));
    assert_eq!(password_of(&new, MINE), None);
    let carried = carry_over(&at_old, &w.read_new(&new).view, &w.bob.enrolment);
    new.extend(carried.iter().map(|record| w.new_doc(&w.bob, record)));
    assert_eq!(password_of(&new, SHARED).as_deref(), Some(PASSWORD));
    assert_eq!(password_of(&new, MINE).as_deref(), Some(PASSWORD));
}

/// What a device says about itself and what it holds goes over with the app
/// locked; it seals itself nothing until it takes its part unlocked, and then
/// only with the keyfile key the vault's epoch there commits to.
#[test]
fn a_device_carries_its_own_word_over_and_takes_its_part_once_unlocked() {
    let w = World::new();
    let (old, mut new, _) = w.removed();
    let at_old = w.read_old(&old).view;
    let at_new = w.read_new(&new).view;
    let carried = carry_over(&at_old, &at_new, &w.bob.enrolment);
    let count = |which: fn(&FleetRecord) -> bool| carried.iter().filter(|r| which(r)).count();
    assert_eq!(count(|r| matches!(r, FleetRecord::DeviceInfo(_))), 1);
    assert_eq!(count(|r| matches!(r, FleetRecord::Holding(_))), 2);
    assert_eq!(count(|r| matches!(r, FleetRecord::VaultSecrets(_))), 0);
    new.extend(carried.iter().map(|r| w.new_doc(&w.bob, r)));
    // His copy of the record naming the document is enough without Alice's,
    // which she writes first.
    assert_eq!(w.read_new(&new[1..]).view.epoch, Some(1));
    // Alice's word brings the secrets she had sealed him.
    let alices = carry_over(&at_old, &at_new, &w.alice.enrolment);
    new.extend(alices.iter().map(|r| w.new_doc(&w.alice, r)));

    let held = |vault_id, ticket, keyfile_key| HeldVault {
        vault_id,
        ticket,
        keyfile_key,
        password: PASSWORD,
    };
    let take_part = |new: &[FleetEntry], keyfile_key: &'static [u8; KEYFILE_KEY_BYTES]| {
        plan_take_part(
            &w.read_new(new).view,
            &w.bob.enrolment,
            w.bob.keys.vault_key(),
            &[
                (held(MINE, MINE_TICKET, keyfile_key), Heads::default()),
                (held(SHARED, SHARED_TICKET, keyfile_key), Heads::default()),
            ],
            write_access,
        )
        .expect("plans")
    };
    let seals = |taken: &TakenPart| {
        let sealed = |r: &&FleetRecord| matches!(r, FleetRecord::VaultSecrets(_));
        taken.records.iter().filter(sealed).count()
    };
    // A key the epoch doesn't commit to is never passed on, not even to
    // itself. The shared vault was re-keyed, so what it holds there isn't the
    // current epoch's.
    let wrong = take_part(&new, &NEW_KEYFILE_KEY);
    assert_eq!(
        (wrong.keyfile_differs.as_slice(), seals(&wrong)),
        (&[MINE][..], 0)
    );
    let taken = take_part(&new, &OLD_KEYFILE_KEY);
    assert_eq!(
        (taken.skipped.as_slice(), seals(&taken)),
        (&[SHARED][..], 1)
    );
    new.extend(taken.records.iter().map(|r| w.new_doc(&w.bob, r)));
    let after = w.read_new(&new).view;
    let mine = after
        .vaults
        .iter()
        .find(|v| v.vault_id == MINE)
        .expect("mine");
    assert!(mine.sealed_by_itself(&w.bob.id()).is_some());
    assert_eq!(mine.holdings.len(), 1);
    assert!(
        after
            .devices
            .iter()
            .find(|d| d.enrolment.device_id() == w.bob.id())
            .expect("Bob")
            .info
            .is_some()
    );
}

#[test]
fn a_removal_refuses_to_leave_a_vault_the_removed_device_holds() {
    let w = World::new();
    let read = w.read_old(&w.before());
    let plan = |removed: &Device, rekeyed: &[RekeyedVault<'_>]| {
        plan_removal(
            &read.view,
            0,
            &removed.id(),
            &w.remover(),
            &w.new_fleet(),
            rekeyed,
            &[],
            write_access,
        )
    };
    assert_eq!(
        plan(&w.carol, &[]).unwrap_err(),
        RemovalRefused::VaultsNotRekeyed(vec![SHARED])
    );
    assert_eq!(plan(&w.alice, &[]).unwrap_err(), RemovalRefused::Itself);
    let mut to_carol = w.rekeyed_shared();
    to_carol.members.push(w.carol.id());
    assert_eq!(
        plan(&w.carol, &[to_carol]).unwrap_err(),
        RemovalRefused::MemberNotCurrent(w.carol.id())
    );
    assert_eq!(
        plan(&w.carol, &[w.rekeyed_shared(), w.rekeyed_shared()]).unwrap_err(),
        RemovalRefused::GivenTwice(SHARED)
    );
    let mut wrong_ticket = w.rekeyed_shared();
    wrong_ticket.ticket = SHARED_TICKET;
    assert_eq!(
        plan(&w.carol, &[wrong_ticket]).unwrap_err(),
        RemovalRefused::VaultTicketNotForDocument(SHARED)
    );
    let mut not_rekeyed = w.rekeyed_shared();
    not_rekeyed.doc_id = SHARED_DOC;
    not_rekeyed.ticket = SHARED_TICKET;
    assert_eq!(
        plan(&w.carol, &[not_rekeyed]).unwrap_err(),
        RemovalRefused::SameDocument
    );
    // A document and its keyfile key belong to one epoch: a re-key keeps
    // neither the keyfile it moves off nor the document.
    let mut same_keyfile = w.rekeyed_shared();
    same_keyfile.factors = kept(factors(same_keyfile.from.keyfile_key));
    assert_eq!(
        plan(&w.carol, &[same_keyfile]).unwrap_err(),
        RemovalRefused::SameKeyfile(SHARED)
    );
    let rogue = NewFleet {
        key: &w.new_key,
        doc_id: NEW_DOC,
        ticket: ROGUE_TICKET,
    };
    assert_eq!(
        plan_removal(
            &read.view,
            0,
            &w.carol.id(),
            &w.remover(),
            &rogue,
            &[w.rekeyed_shared()],
            &[],
            write_access
        )
        .unwrap_err(),
        RemovalRefused::FleetTicketNotForDocument
    );
    let same = NewFleet {
        key: &w.new_key,
        doc_id: OLD_DOC,
        ticket: OLD_FLEET_TICKET,
    };
    assert_eq!(
        plan_removal(
            &read.view,
            0,
            &w.carol.id(),
            &w.remover(),
            &same,
            &[w.rekeyed_shared()],
            &[],
            write_access
        )
        .unwrap_err(),
        RemovalRefused::SameDocument
    );
    let stranger = Device::new(&w.account);
    assert_eq!(
        plan(&stranger, &[]).unwrap_err(),
        RemovalRefused::NotCurrent
    );
}

#[test]
fn a_removed_device_writes_nothing_that_counts() {
    let w = World::new();
    let (mut old, _, _) = w.removed();
    old.push(w.old(
        &w.carol,
        &FleetRecord::DeviceName(DeviceName {
            device_id: w.bob.id(),
            name: "Gone".to_owned(),
        }),
    ));
    let read = w.read_old(&old);
    assert!(
        read.refused
            .iter()
            .any(|r| r.reason == FleetRefused::Removed)
    );
    let bob = read
        .view
        .devices
        .iter()
        .find(|d| d.enrolment.device_id() == w.bob.id())
        .expect("Bob");
    assert_eq!(bob.name.as_deref(), Some("Phone"));
}

#[test]
fn an_older_move_shown_again_is_not_followed() {
    let w = World::new();
    let (old, _, _) = w.removed();
    let at_old = w.read_old(&old).view;
    assert_eq!(
        at_old
            .open_successor(1, w.bob.keys.sync_keys(), write_access)
            .unwrap_err(),
        SuccessorRefused::Stale {
            epoch: 1,
            accepted: 1
        }
    );
}

#[test]
fn the_new_document_neither_goes_back_nor_points_back() {
    let w = World::new();
    let (old, mut new, _) = w.removed();
    // A fleet-key holder puts the shared vault's old epoch back, and copies
    // in the old document's successor (the one naming this document).
    let old_epoch = sign_epoch(&w.account, &SHARED, &SHARED_DOC, 1, &OLD_KEYFILE_KEY, &[]);
    new.push(w.new_doc(&w.bob, &FleetRecord::VaultEpoch(old_epoch)));
    let at_old = w.read_old(&old).view;
    let successor = at_old.successor.as_deref().cloned().expect("a successor");
    new.push(w.new_doc(&w.bob, &FleetRecord::FleetSuccessor(successor)));
    let at_new = w.read_new(&new).view;
    let shared = at_new
        .vaults
        .iter()
        .find(|v| v.vault_id == SHARED)
        .expect("shared");
    assert_eq!((shared.epoch, shared.doc_id), (2, SHARED_NEXT_DOC));
    assert_eq!(at_new.epoch, Some(1));
    assert!(at_new.successor.is_none());
}

#[test]
fn a_current_device_cant_lead_another_to_a_document_of_its_own() {
    let w = World::new();
    let (mut old, _, _) = w.removed();
    let at_old = w.read_old(&old).view;
    let successor = at_old.successor.as_deref().cloned().expect("a successor");
    // Bob, a current device, seals Alice a key and ticket of his own for the
    // account's successor: it opens, but the successor doesn't name it.
    let rogue_key = FleetKey::generate().expect("rng");
    let rogue = SuccessorSecrets::seal(
        &OLD_DOC,
        &successor,
        &w.bob.id(),
        &w.alice.enrolment,
        &rogue_key,
        ROGUE_TICKET,
    )
    .expect("seals");
    let rogue = w.old(&w.bob, &FleetRecord::SuccessorSecrets(rogue));
    old.push(rogue.clone());
    // Alice follows the account's move, from what she sealed herself.
    let followed = w
        .read_old(&old)
        .view
        .open_successor(0, w.alice.keys.sync_keys(), write_access)
        .expect("follows");
    assert_eq!(followed.doc_id, NEW_DOC);
    // Without that (the same slot, under her own author), Bob's alone leads
    // her nowhere.
    let only_rogue: Vec<FleetEntry> = old
        .into_iter()
        .filter(|entry| !(entry.author == w.alice.author && entry.key == rogue.key))
        .collect();
    assert_eq!(
        w.read_old(&only_rogue)
            .view
            .open_successor(0, w.alice.keys.sync_keys(), write_access)
            .unwrap_err(),
        SuccessorRefused::NothingOpens
    );
}

#[test]
fn a_removed_devices_successor_secrets_are_not_kept() {
    let w = World::new();
    let (mut old, _, _) = w.removed();
    let successor = w.read_old(&old).view.successor.expect("a successor");
    let for_carol = SuccessorSecrets::seal(
        &OLD_DOC,
        &successor,
        &w.alice.id(),
        &w.carol.enrolment,
        &w.new_key,
        NEW_FLEET_TICKET,
    )
    .expect("seals");
    let entry = w.old(&w.alice, &FleetRecord::SuccessorSecrets(for_carol));
    old.push(entry.clone());
    let read = w.read_old(&old);
    assert!(!read.kept.contains(&entry));
    assert!(
        read.view
            .successor_secrets
            .iter()
            .all(|(_, s)| s.member() != w.carol.id())
    );
}

#[test]
fn a_removal_runs_only_on_the_document_the_device_is_in_step_with() {
    let w = World::new();
    let before = w.before();
    let read = w.read_old(&before);
    let plan = |view: &FleetView, accepted: u64, by: &Remover<'_>, new_fleet: &NewFleet<'_>| {
        plan_removal(
            view,
            accepted,
            &w.carol.id(),
            by,
            new_fleet,
            &[w.rekeyed_shared()],
            &[],
            write_access,
        )
    };
    // A device that accepted epoch 1 reading a document that no record here
    // names: its own successor record hasn't arrived.
    assert_eq!(
        plan(&read.view, 1, &w.remover(), &w.new_fleet()).unwrap_err(),
        RemovalRefused::OutOfStep
    );
    // Account keys that didn't enrol the device running the removal.
    let (other, _) = AccountKeys::generate().expect("rng");
    let not_the_account = Remover {
        account: &other,
        ..w.remover()
    };
    assert_eq!(
        plan(&read.view, 0, &not_the_account, &w.new_fleet()).unwrap_err(),
        RemovalRefused::NotTheAccount
    );

    // Another removal's successor in the old document: the account moved on.
    let other_key = FleetKey::generate().expect("rng");
    let elsewhere =
        FleetSuccessor::sign(&w.account, &OLD_DOC, 1, &other_key, &ROGUE_DOC).expect("signs");
    let mut moved = before.clone();
    moved.push(w.old(&w.bob, &FleetRecord::FleetSuccessor(elsewhere)));
    assert_eq!(
        plan(&w.read_old(&moved).view, 0, &w.remover(), &w.new_fleet()).unwrap_err(),
        RemovalRefused::MovedOn
    );
}

#[test]
fn a_removal_stopped_before_its_tombstone_runs_again_and_ends_there() {
    let w = World::new();
    let (_, _, plan) = w.removed();
    // The old document's records end with the successor, then the tombstone.
    let kinds: Vec<_> = plan.old_doc.iter().map(FleetRecord::kind).collect();
    assert_eq!(
        kinds[kinds.len() - 2..],
        [FleetKind::FleetSuccessor, FleetKind::Tombstone]
    );
    // Written up to the successor, then stopped: planned again with the same
    // new document, it runs, and plans the same successor.
    let mut partial = w.before();
    partial.extend(
        plan.old_doc[..plan.old_doc.len() - 1]
            .iter()
            .map(|r| w.old(&w.alice, r)),
    );
    let again = plan_removal(
        &w.read_old(&partial).view,
        0,
        &w.carol.id(),
        &w.remover(),
        &w.new_fleet(),
        &[w.rekeyed_shared()],
        &[],
        write_access,
    )
    .expect("plans again");
    assert_eq!(again.epoch, plan.epoch);
    assert_eq!(
        again.old_doc[again.old_doc.len() - 2..],
        plan.old_doc[plan.old_doc.len() - 2..]
    );
    // Once the tombstone is in, the removal is done.
    let (done, _, _) = w.removed();
    assert_eq!(
        plan_removal(
            &w.read_old(&done).view,
            0,
            &w.carol.id(),
            &w.remover(),
            &w.new_fleet(),
            &[w.rekeyed_shared()],
            &[],
            write_access,
        )
        .unwrap_err(),
        RemovalRefused::NotCurrent
    );
}

#[test]
fn a_later_successor_put_back_into_an_earlier_document_is_no_successor_there() {
    let w = World::new();
    let (mut old, _, _) = w.removed();
    // The account moves on again from the new document, to a third; a
    // device holding the first document's ticket copies that move into it.
    let third_key = FleetKey::generate().expect("rng");
    let later =
        FleetSuccessor::sign(&w.account, &NEW_DOC, 2, &third_key, &ROGUE_DOC).expect("signs");
    old.push(w.old(&w.carol, &FleetRecord::FleetSuccessor(later.clone())));
    old.push(w.old(&w.bob, &FleetRecord::FleetSuccessor(later)));
    let at_old = w.read_old(&old).view;
    let successor = at_old.successor.as_deref().cloned().expect("a successor");
    assert_eq!(successor.epoch(), 1);
    assert!(successor.names(&w.new_key, &NEW_DOC));
    let followed = at_old
        .open_successor(0, w.bob.keys.sync_keys(), write_access)
        .expect("Bob still follows the first move");
    assert_eq!(followed.doc_id, NEW_DOC);
}

#[test]
fn a_device_sealed_a_vault_above_its_epoch_has_it_re_keyed_too() {
    let w = World::new();
    let mut before = w.before();
    // Carol, never a member of `mine`, holds secrets of it sealed for an
    // epoch above the one this read has: that epoch's record may not have
    // arrived, so she may hold it.
    let binding = EpochBinding {
        vault_id: MINE,
        doc_id: ROGUE_DOC,
        epoch: 2,
    };
    let ahead = seal_secrets(
        &w.carol.id(),
        &binding,
        &checks(&OLD_KEYFILE_KEY, &MINE, &ROGUE_DOC, 2),
        &w.carol.enrolment,
        MINE_TICKET,
        &OLD_KEYFILE_KEY,
        &[],
    )
    .expect("seals");
    before.push(w.old(&w.carol, &FleetRecord::VaultSecrets(ahead)));
    let read = w.read_old(&before);
    let mine = read
        .view
        .vaults
        .iter()
        .find(|v| v.vault_id == MINE)
        .expect("mine");
    assert!(mine.member_state(&w.carol.id()).is_none());
    assert!(mine.may_hold(&w.carol.id()));
    assert_eq!(
        plan_removal(
            &read.view,
            0,
            &w.carol.id(),
            &w.remover(),
            &w.new_fleet(),
            &[w.rekeyed_shared()],
            &[],
            write_access,
        )
        .unwrap_err(),
        RemovalRefused::VaultsNotRekeyed(vec![MINE])
    );
}

#[test]
fn carried_members_are_the_accounts_and_have_one_byte_form() {
    let w = World::new();
    let binding = EpochBinding {
        vault_id: MINE,
        doc_id: MINE_DOC,
        epoch: 1,
    };
    let carried =
        CarriedMembers::sign(&w.account, &binding, [w.bob.id(), w.alice.id(), w.bob.id()])
            .expect("signs");
    assert_eq!(
        carried.members(),
        sorted(vec![w.alice.id(), w.bob.id()]).as_slice()
    );
    assert!(carried.counts_at(&binding));
    assert!(carried.counts_at(&EpochBinding {
        epoch: 0,
        ..binding
    }));
    assert!(!carried.counts_at(&EpochBinding {
        epoch: 2,
        ..binding
    }));
    assert!(!carried.counts_at(&EpochBinding {
        doc_id: ROGUE_DOC,
        ..binding
    }));
    assert!(!carried.counts_at(&EpochBinding {
        vault_id: SHARED,
        ..binding
    }));
    assert_eq!(
        CarriedMembers::sign(&w.account, &binding, []),
        Err(RecordError::Invalid)
    );
    let too_many = (0..=MAX_CARRIED_MEMBERS).map(|_| stand_in_device_id());
    assert_eq!(
        CarriedMembers::sign(&w.account, &binding, too_many),
        Err(RecordError::Invalid)
    );

    let record = FleetRecord::CarriedMembers(carried);
    assert!(record.is_the_accounts());
    let bytes = record.encode().expect("encodes");
    assert_eq!(
        FleetRecord::decode(FleetKind::CarriedMembers, &bytes, &w.identity()),
        Ok(record)
    );
    let (other, _) = AccountKeys::generate().expect("rng");
    assert_eq!(
        FleetRecord::decode(
            FleetKind::CarriedMembers,
            &bytes,
            &other.identity_public_key()
        ),
        Err(RecordError::NotAccountSigned)
    );
    for index in 0..bytes.len() {
        let mut altered = bytes.clone();
        altered[index] ^= 1;
        assert!(
            FleetRecord::decode(FleetKind::CarriedMembers, &altered, &w.identity()).is_err(),
            "byte {index}"
        );
    }
    for length in 0..bytes.len() {
        assert!(
            FleetRecord::decode(FleetKind::CarriedMembers, &bytes[..length], &w.identity())
                .is_err(),
            "cut to {length}"
        );
    }
}

#[test]
fn a_device_that_followed_locked_has_its_vaults_re_keyed_when_removed_later() {
    let w = World::new();
    // Alice removes Carol; `mine` isn't re-keyed. Bob follows locked, so he
    // seals himself nothing in the new document.
    let (_, new, _) = w.removed();
    let at_new = w.read_new(&new).view;
    let mine = at_new
        .vaults
        .iter()
        .find(|v| v.vault_id == MINE)
        .expect("mine");
    assert!(mine.members.is_empty(), "nobody has sealed `mine` here yet");
    assert_eq!(mine.carried, sorted(vec![w.alice.id(), w.bob.id()]));
    assert!(mine.may_hold(&w.bob.id()));

    // Alice then removes Bob from the new document: `mine` has to be
    // re-keyed too, though Bob isn't a member of it there.
    let third_key = FleetKey::generate().expect("rng");
    let third = NewFleet {
        key: &third_key,
        doc_id: THIRD_DOC,
        ticket: THIRD_FLEET_TICKET,
    };
    let remove_bob = |view: &FleetView| {
        plan_removal(
            view,
            1,
            &w.bob.id(),
            &w.remover(),
            &third,
            &[],
            &[],
            write_access,
        )
    };
    assert_eq!(
        remove_bob(&at_new).unwrap_err(),
        RemovalRefused::VaultsNotRekeyed(vec![SHARED, MINE])
    );

    // Once `mine` moves to its next epoch, what was carried at the last one
    // is moot: not kept, and naming nobody.
    let mut moved = new.clone();
    let next = sign_epoch(&w.account, &MINE, &ROGUE_DOC, 2, &NEW_KEYFILE_KEY, &[]);
    moved.push(w.new_doc(&w.alice, &FleetRecord::VaultEpoch(next)));
    let read = w.read_new(&moved);
    let mine = read
        .view
        .vaults
        .iter()
        .find(|v| v.vault_id == MINE)
        .expect("mine");
    assert_eq!(mine.carried, Vec::<DeviceId>::new());
    assert!(!mine.may_hold(&w.bob.id()));
    assert!(
        !read
            .view
            .account_records
            .iter()
            .any(|r| matches!(r, FleetRecord::CarriedMembers(_)))
    );
}

#[test]
fn a_removal_carries_no_older_carried_members_and_leaves_out_the_removed_device() {
    let w = World::new();
    let (_, new, plan) = w.removed();
    let carried: Vec<&CarriedMembers> = plan
        .new_doc
        .iter()
        .filter_map(|r| match r {
            FleetRecord::CarriedMembers(carried) => Some(carried),
            _ => None,
        })
        .collect();
    // One for `mine`, the vault not re-keyed; none for `shared`.
    assert_eq!(carried.len(), 1);
    assert_eq!(carried[0].vault_id(), MINE);
    assert!(!carried[0].members().contains(&w.carol.id()));

    // Removing Bob from the new document writes its own, without Bob, and
    // copies none of the old.
    let third_key = FleetKey::generate().expect("rng");
    let third = NewFleet {
        key: &third_key,
        doc_id: THIRD_DOC,
        ticket: THIRD_FLEET_TICKET,
    };
    let rekey = |vault_id, from, doc_id, ticket| RekeyedVault {
        vault_id,
        doc_id,
        ticket,
        factors: kept(factors(&THIRD_KEYFILE_KEY)),
        password: PASSWORD,
        members: vec![w.alice.id()],
        from,
    };
    let second = plan_removal(
        &w.read_new(&new).view,
        1,
        &w.bob.id(),
        &w.remover(),
        &third,
        &[
            rekey(
                SHARED,
                held_at(SHARED_NEXT_DOC, &NEW_KEYFILE_KEY),
                SHARED_THIRD_DOC,
                SHARED_THIRD_TICKET,
            ),
            rekey(
                MINE,
                held_at(MINE_DOC, &OLD_KEYFILE_KEY),
                MINE_NEXT_DOC,
                MINE_NEXT_TICKET,
            ),
        ],
        &[],
        write_access,
    )
    .expect("plans");
    assert!(
        !second
            .new_doc
            .iter()
            .any(|r| matches!(r, FleetRecord::CarriedMembers(_))),
        "every vault was re-keyed, and older carried members aren't copied"
    );
}

#[test]
fn carried_members_take_as_many_records_as_they_need() {
    let w = World::new();
    let mut mine = w
        .read_old(&w.before())
        .view
        .vaults
        .into_iter()
        .find(|vault| vault.vault_id == MINE)
        .expect("mine");
    let binding = mine.binding();
    mine.sealed_ahead = (0..MAX_CARRIED_MEMBERS)
        .map(|_| (stand_in_device_id(), binding))
        .collect();
    let records = removal::carry_members(&w.account, &mine, |d| *d != w.carol.id()).expect("signs");
    assert_eq!(records.len(), 2, "Alice, Bob and the rest take two");
    let named: BTreeSet<DeviceId> = records
        .iter()
        .flat_map(|record| match record {
            FleetRecord::CarriedMembers(carried) => {
                assert!(carried.counts_at(&mine.binding()));
                carried.members().to_vec()
            }
            _ => panic!("only carried members"),
        })
        .collect();
    assert_eq!(named.len(), MAX_CARRIED_MEMBERS + 2);
    assert!(named.contains(&w.alice.id()) && named.contains(&w.bob.id()));
}

/// A re-key is planned only from the epoch the remover holds the vault
/// at, under the keyfile key the account committed to there: so the move
/// it proves holds for the vault's other holders, and the account identity
/// key alone, holding no keyfile key, can't move a vault. The epoch the
/// removal signs carries the proof it makes, under that key.
#[test]
fn a_rekey_not_from_the_epoch_the_remover_holds_is_refused() {
    let w = World::new();
    let before = w.read_old(&w.before()).view;
    let plan = |from| {
        plan_removal(
            &before,
            0,
            &w.carol.id(),
            &w.remover(),
            &w.new_fleet(),
            &[RekeyedVault {
                from,
                ..w.rekeyed_shared()
            }],
            &[],
            write_access,
        )
    };
    for unproven in [
        // The current epoch, under a key the account didn't commit to.
        held_at(SHARED_DOC, &THIRD_KEYFILE_KEY),
        // A document below the current epoch the remover doesn't hold.
        held_at(MINE_DOC, &OLD_KEYFILE_KEY),
        // A document above the current epoch, by readers' order.
        held_at(SHARED_THIRD_DOC, &OLD_KEYFILE_KEY),
    ] {
        assert_eq!(
            plan(unproven).map(|_| ()),
            Err(RemovalRefused::MoveUnproven(SHARED))
        );
    }
    let planned = plan(held_at(SHARED_DOC, &OLD_KEYFILE_KEY)).expect("plans");
    let proof = rekey_proof(
        &OLD_KEYFILE_KEY,
        &SHARED,
        &SHARED_DOC,
        &SHARED_NEXT_DOC,
        2,
        &NEW_KEYFILE_KEY,
    );
    assert!(planned.new_doc.iter().any(|record| matches!(
        record,
        FleetRecord::VaultEpoch(epoch)
            if epoch.vault_id() == SHARED
                && epoch.moved_from() == [proof]
                && epoch.commits_to(&NEW_KEYFILE_KEY)
    )));
    // As the vault's holders read it: proven from the old epoch under its
    // key, and under no other.
    let new: Vec<FleetEntry> = planned
        .new_doc
        .iter()
        .map(|r| w.new_doc(&w.alice, r))
        .collect();
    let read = w.read_new(&new).view;
    let shared = read
        .vaults
        .iter()
        .find(|v| v.vault_id == SHARED)
        .expect("shared");
    assert!(shared.claims_moved_from(&SHARED_DOC));
    assert!(shared.move_proven_from(&access(&SHARED_DOC), &OLD_KEYFILE_KEY));
    assert!(!shared.move_proven_from(&access(&SHARED_DOC), &NEW_KEYFILE_KEY));
    assert!(!shared.move_proven_from(&access(&MINE_DOC), &OLD_KEYFILE_KEY));
    assert!(shared.commits_to(&NEW_KEYFILE_KEY));
}

#[test]
fn a_removal_raced_from_the_same_document_is_told_what_the_other_removed() {
    let w = World::new();
    let before = w.read_old(&w.before()).view;
    let (old, new, alices) = w.removed();
    assert_eq!(alices.raced(&w.read_old(&old).view), Ok(None));
    assert_eq!(alices.raced(&w.read_new(&new).view), Err(NotTheOldDocument));

    // Bob, before reading Alice's successor, removes Alice.
    let bob = Remover {
        account: &w.account,
        enrolment: &w.bob.enrolment,
    };
    let third_key = FleetKey::generate().expect("rng");
    let third = NewFleet {
        key: &third_key,
        doc_id: THIRD_DOC,
        ticket: THIRD_FLEET_TICKET,
    };
    let rekey = |vault_id, from_doc, doc_id, ticket| RekeyedVault {
        vault_id,
        doc_id,
        ticket,
        factors: kept(factors(&NEW_KEYFILE_KEY)),
        password: PASSWORD,
        members: vec![w.bob.id()],
        from: held_at(from_doc, &OLD_KEYFILE_KEY),
    };
    let bobs = plan_removal(
        &before,
        0,
        &w.alice.id(),
        &bob,
        &third,
        &[
            rekey(SHARED, SHARED_DOC, SHARED_THIRD_DOC, SHARED_THIRD_TICKET),
            rekey(MINE, MINE_DOC, MINE_NEXT_DOC, MINE_NEXT_TICKET),
        ],
        &[],
        write_access,
    )
    .expect("plans");
    let bobs_entries: Vec<FleetEntry> = bobs.old_doc.iter().map(|r| w.old(&w.bob, r)).collect();

    // Bob's successor without its tombstone: a race, nothing named yet.
    let (tombstone, before_tombstone) = bobs_entries.split_last().expect("entries");
    let mut both = old.clone();
    both.extend_from_slice(before_tombstone);
    assert_eq!(
        alices.raced(&w.read_old(&both).view),
        Ok(Some(RemovalRaced::NoOtherTombstone))
    );

    // With its tombstone: each is told the device the other removed.
    both.push(tombstone.clone());
    let read = w.read_old(&both).view;
    assert_eq!(
        alices.raced(&read),
        Ok(Some(RemovalRaced::AlsoRemoved(vec![w.alice.id()])))
    );
    assert_eq!(
        bobs.raced(&read),
        Ok(Some(RemovalRaced::AlsoRemoved(vec![w.carol.id()])))
    );

    // Bob removing Carol too: no other device to name.
    let bobs_too = plan_removal(
        &before,
        0,
        &w.carol.id(),
        &bob,
        &third,
        &[rekey(
            SHARED,
            SHARED_DOC,
            SHARED_THIRD_DOC,
            SHARED_THIRD_TICKET,
        )],
        &[],
        write_access,
    )
    .expect("plans");
    let mut both = old;
    both.extend(bobs_too.old_doc.iter().map(|r| w.old(&w.bob, r)));
    assert_eq!(
        alices.raced(&w.read_old(&both).view),
        Ok(Some(RemovalRaced::NoOtherTombstone))
    );
}

#[test]
fn a_device_sealed_ahead_stays_carried_once_that_epoch_arrives() {
    let w = World::new();
    // Bob is sealed `mine` at epoch 2 before Alice has read that epoch's
    // record; she removes Carol, not re-keying `mine`.
    let mut before = w.before();
    let next = sign_epoch(&w.account, &MINE, &MINE_NEXT_DOC, 2, &NEW_KEYFILE_KEY, &[]);
    before.push(w.old(
        &w.alice,
        &World::secrets(&w.alice, &w.bob, &next, MINE_NEXT_TICKET, &NEW_KEYFILE_KEY),
    ));
    let read = w.read_old(&before);
    let plan = plan_removal(
        &read.view,
        0,
        &w.carol.id(),
        &w.remover(),
        &w.new_fleet(),
        &[w.rekeyed_shared()],
        &[],
        write_access,
    )
    .expect("plans");
    let mut new: Vec<FleetEntry> = plan
        .new_doc
        .iter()
        .map(|r| w.new_doc(&w.alice, r))
        .collect();
    // Epoch 2's record then reaches the new document; Bob, locked, hasn't
    // sealed himself anything there.
    new.push(w.new_doc(&w.alice, &FleetRecord::VaultEpoch(next)));
    let view = w.read_new(&new).view;
    let mine = view
        .vaults
        .iter()
        .find(|v| v.vault_id == MINE)
        .expect("mine");
    assert_eq!(mine.epoch, 2);
    assert!(mine.member_state(&w.bob.id()).is_none());
    assert!(
        mine.may_hold(&w.bob.id()),
        "Bob is still carried at epoch 2"
    );
}

#[test]
fn carried_members_above_the_index_are_copied_as_they_are() {
    let w = World::new();
    let mut before = w.before();
    let ahead = CarriedMembers::sign(
        &w.account,
        &EpochBinding {
            vault_id: MINE,
            doc_id: MINE_NEXT_DOC,
            epoch: 2,
        },
        [w.bob.id()],
    )
    .expect("signs");
    before.push(w.old(&w.alice, &FleetRecord::CarriedMembers(ahead.clone())));
    let read = w.read_old(&before);
    let plan = plan_removal(
        &read.view,
        0,
        &w.carol.id(),
        &w.remover(),
        &w.new_fleet(),
        &[w.rekeyed_shared()],
        &[],
        write_access,
    )
    .expect("plans");
    assert!(
        plan.new_doc.contains(&FleetRecord::CarriedMembers(ahead)),
        "a record above the vault's epoch survives the move"
    );
}

/// A vault Carol alone holds, at epoch 1.
const CAROLS: VaultId = [0x53; 16];
const CAROLS_DOC: [u8; 32] = [0xc8; 32];
const CAROLS_TICKET: &[u8] = b"ticket-carols";

#[test]
fn a_vault_only_the_removed_device_held_is_written_off_and_leaves_the_account() {
    let w = World::new();
    let mut before = w.before();
    let carols = sign_epoch(&w.account, &CAROLS, &CAROLS_DOC, 1, &OLD_KEYFILE_KEY, &[]);
    before.push(w.old(&w.alice, &FleetRecord::VaultEpoch(carols.clone())));
    before.push(w.old(
        &w.alice,
        &FleetRecord::VaultLook(VaultLook {
            vault_id: CAROLS,
            name: "Carol's".to_owned(),
            icon: "lock".to_owned(),
            colour: [4, 5, 6],
        }),
    ));
    before.push(w.old(
        &w.carol,
        &World::secrets(&w.carol, &w.carol, &carols, CAROLS_TICKET, &OLD_KEYFILE_KEY),
    ));
    // Bob relays Carol's vault's encrypted copies without its secrets.
    before.push(w.old(
        &w.bob,
        &FleetRecord::Holding(Holding {
            vault_id: CAROLS,
            epoch: 1,
            doc_id: CAROLS_DOC,
            has_secrets: false,
            own_head: None,
            peer_heads: Vec::new(),
            released: false,
        }),
    ));
    let read = w.read_old(&before);
    let plan = |written_off: &[VaultId]| {
        plan_removal(
            &read.view,
            0,
            &w.carol.id(),
            &w.remover(),
            &w.new_fleet(),
            &[w.rekeyed_shared()],
            written_off,
            write_access,
        )
    };
    assert_eq!(
        plan(&[]).unwrap_err(),
        RemovalRefused::VaultsNotRekeyed(vec![CAROLS])
    );
    // Alice and Bob may hold `mine`: it can't be written off.
    assert_eq!(
        plan(&[CAROLS, MINE]).unwrap_err(),
        RemovalRefused::AnotherDeviceMayHold(MINE)
    );
    // Re-keyed and written off is given twice.
    assert_eq!(
        plan(&[SHARED]).unwrap_err(),
        RemovalRefused::GivenTwice(SHARED)
    );
    assert_eq!(
        plan(&[CAROLS, CAROLS]).unwrap_err(),
        RemovalRefused::GivenTwice(CAROLS)
    );

    let plan = plan(&[CAROLS]).expect("plans");
    let names_carols = |record: &FleetRecord| match record {
        FleetRecord::VaultEpoch(epoch) => epoch.vault_id() == CAROLS,
        FleetRecord::VaultLook(look) => look.vault_id == CAROLS,
        FleetRecord::CarriedMembers(carried) => carried.vault_id() == CAROLS,
        _ => false,
    };
    assert!(!plan.new_doc.iter().any(names_carols));
    let new: Vec<FleetEntry> = plan
        .new_doc
        .iter()
        .map(|r| w.new_doc(&w.alice, r))
        .collect();
    let view = w.read_new(&new).view;
    assert!(view.vaults.iter().all(|v| v.vault_id != CAROLS));
    assert_eq!(view.vaults.len(), 2, "shared and mine stay");
    // Bob, following, doesn't carry his holding of it over.
    let carried = carry_over(&read.view, &view, &w.bob.enrolment);
    assert!(!carried.iter().any(names_carols_holding));
}

fn names_carols_holding(record: &FleetRecord) -> bool {
    matches!(record, FleetRecord::Holding(holding) if holding.vault_id == CAROLS)
}

#[test]
fn a_locked_survivors_vault_is_not_written_off() {
    let w = World::new();
    // Bob followed locked: in the new document `mine` has no members, only
    // its carried members, Alice and Bob.
    let (_, new, _) = w.removed();
    let view = w.read_new(&new).view;
    let mine = view
        .vaults
        .iter()
        .find(|v| v.vault_id == MINE)
        .expect("mine");
    assert_eq!(mine.members, Vec::new());
    let third_key = FleetKey::generate().expect("rng");
    let third = NewFleet {
        key: &third_key,
        doc_id: THIRD_DOC,
        ticket: THIRD_FLEET_TICKET,
    };
    let bob = Remover {
        account: &w.account,
        enrolment: &w.bob.enrolment,
    };
    // Bob, removing Alice, may not write `mine` off: Bob may hold it.
    assert_eq!(
        plan_removal(
            &view,
            1,
            &w.alice.id(),
            &bob,
            &third,
            &[RekeyedVault {
                vault_id: SHARED,
                doc_id: SHARED_THIRD_DOC,
                ticket: SHARED_THIRD_TICKET,
                factors: kept(factors(&NEW_KEYFILE_KEY)),
                password: PASSWORD,
                members: vec![w.bob.id()],
                from: held_at(SHARED_NEXT_DOC, &NEW_KEYFILE_KEY),
            }],
            &[MINE],
            write_access,
        )
        .unwrap_err(),
        RemovalRefused::AnotherDeviceMayHold(MINE)
    );
}

#[test]
fn a_sealer_and_a_device_holding_the_secrets_may_hold_a_vault() {
    let w = World::new();
    let mut before = w.before();
    let carols = sign_epoch(&w.account, &CAROLS, &CAROLS_DOC, 1, &OLD_KEYFILE_KEY, &[]);
    before.push(w.old(&w.alice, &FleetRecord::VaultEpoch(carols.clone())));
    // Alice seals Carol's vault to Carol alone: she knows what she sealed.
    before.push(w.old(
        &w.alice,
        &World::secrets(&w.alice, &w.carol, &carols, CAROLS_TICKET, &OLD_KEYFILE_KEY),
    ));
    // Bob, sealed nothing, says he holds its secrets.
    before.push(w.old(
        &w.bob,
        &FleetRecord::Holding(Holding {
            vault_id: CAROLS,
            epoch: 1,
            doc_id: CAROLS_DOC,
            has_secrets: true,
            own_head: None,
            peer_heads: Vec::new(),
            released: false,
        }),
    ));
    let read = w.read_old(&before);
    let vault = read
        .view
        .vaults
        .iter()
        .find(|v| v.vault_id == CAROLS)
        .expect("Carol's vault");
    assert_eq!(
        vault.holders(),
        BTreeSet::from([w.alice.id(), w.bob.id(), w.carol.id()])
    );
    // Removing Carol, it can't be written off: Alice and Bob may hold it.
    assert_eq!(
        plan_removal(
            &read.view,
            0,
            &w.carol.id(),
            &w.remover(),
            &w.new_fleet(),
            &[w.rekeyed_shared()],
            &[CAROLS],
            write_access,
        )
        .unwrap_err(),
        RemovalRefused::AnotherDeviceMayHold(CAROLS)
    );
}

#[test]
fn the_remover_re_keys_only_a_vault_it_holds_and_stays_its_member() {
    let w = World::new();
    let read = w.read_old(&w.before());
    let carol = Remover {
        account: &w.account,
        enrolment: &w.carol.enrolment,
    };
    let shared = |members: Vec<DeviceId>| RekeyedVault {
        members,
        ..w.rekeyed_shared()
    };
    // Carol, removing Bob, holds `shared` but not Alice's and Bob's `mine`.
    let mine = RekeyedVault {
        vault_id: MINE,
        doc_id: MINE_NEXT_DOC,
        ticket: MINE_NEXT_TICKET,
        factors: kept(factors(&NEW_KEYFILE_KEY)),
        password: PASSWORD,
        members: vec![w.alice.id(), w.carol.id()],
        from: held_at(MINE_DOC, &OLD_KEYFILE_KEY),
    };
    assert_eq!(
        plan_removal(
            &read.view,
            0,
            &w.bob.id(),
            &carol,
            &w.new_fleet(),
            &[shared(vec![w.alice.id(), w.carol.id()]), mine],
            &[],
            write_access,
        )
        .unwrap_err(),
        RemovalRefused::NotHeldByRemover(MINE)
    );
    // Alice, removing Carol, leaves herself out of `shared`.
    assert_eq!(
        plan_removal(
            &read.view,
            0,
            &w.carol.id(),
            &w.remover(),
            &w.new_fleet(),
            &[shared(vec![w.bob.id()])],
            &[],
            write_access,
        )
        .unwrap_err(),
        RemovalRefused::NotHeldByRemover(SHARED)
    );
}

#[test]
fn a_reader_keeps_the_enrolment_it_read_first_over_a_squatter() {
    let w = World::new();
    let (first, after, squatter) = w.bob_squatted();
    // Read again and again, Bob is the device it first read, and the squatting
    // enrolment is refused.
    let mut last = first;
    for _ in 0..2 {
        let read = w.read_old_after(&last, &after);
        assert!(
            read.view
                .devices
                .iter()
                .any(|d| d.enrolment == w.bob.enrolment)
        );
        assert!(!read.view.enrolled.contains(&squatter));
        assert!(
            read.refused
                .iter()
                .any(|r| r.reason == FleetRefused::Clashing)
        );
        last = read;
    }
    // A reader that never read the honest enrolment takes the squatter:
    // nothing is left in the document to tell them apart.
    let fresh = w.read_old(&after);
    assert!(fresh.view.devices.iter().any(|d| d.enrolment == squatter));
    // One that reads both at once, having kept neither, refuses both.
    let mut both = after.clone();
    both.push(w.old(&w.bob, &FleetRecord::Enrolment(w.bob.enrolment.clone())));
    let both = w.read_old(&both);
    assert!(
        !both
            .view
            .enrolled
            .iter()
            .any(|e| e.device_id() == w.bob.id())
    );
}

#[test]
fn a_tombstoned_throwaway_on_a_current_devices_ids_doesnt_unpin_it() {
    let w = World::new();
    let (first, after, squatter) = w.bob_squatted();
    // The same key also enrols a throwaway device on Bob's author and
    // endpoint, and tombstones it: a removed device's enrolment takes no
    // part in clashes, so Bob's stays.
    let throwaway = DeviceKeys::generate().expect("rng");
    let spent = DeviceEnrolment::sign(
        &w.account,
        &EnrolmentRequest::sign(
            &throwaway,
            w.bob.enrolment.endpoint_id(),
            w.bob.enrolment.author_id(),
        ),
    )
    .expect("signs");
    let mut document = after;
    document.push(w.old(&w.carol, &FleetRecord::Enrolment(spent.clone())));
    document.push(w.old(
        &w.carol,
        &FleetRecord::Tombstone(Tombstone::sign(&w.account, &spent.device_id())),
    ));
    let mut last = first;
    for _ in 0..3 {
        let read = w.read_old_after(&last, &document);
        assert!(
            read.view
                .devices
                .iter()
                .any(|d| d.enrolment == w.bob.enrolment)
        );
        assert!(!read.view.enrolled.contains(&squatter));
        last = read;
    }
}

#[test]
fn a_removal_keeps_a_remaining_devices_enrolment_over_a_squatter() {
    let w = World::new();
    let (first, after, squatter) = w.bob_squatted();
    // Two reads on: without the first kept, the clash would be gone and
    // the squatting enrolment the only one.
    let read = w.read_old_after(&w.read_old_after(&first, &after), &after);
    let planned = plan_removal(
        &read.view,
        0,
        &w.carol.id(),
        &w.remover(),
        &w.new_fleet(),
        &[w.rekeyed_shared()],
        &[],
        write_access,
    )
    .expect("plans");
    let enrolments: Vec<&DeviceEnrolment> = planned
        .new_doc
        .iter()
        .filter_map(|r| match r {
            FleetRecord::Enrolment(e) => Some(e),
            _ => None,
        })
        .collect();
    assert!(enrolments.contains(&&w.bob.enrolment));
    assert!(!enrolments.contains(&&squatter));
}

#[test]
fn a_removal_waits_for_the_epoch_record_of_a_vault_its_read_names() {
    let w = World::new();
    let carols = sign_epoch(&w.account, &CAROLS, &CAROLS_DOC, 1, &OLD_KEYFILE_KEY, &[]);
    let plan = |read: &FleetRead, written_off: &[VaultId]| {
        plan_removal(
            &read.view,
            0,
            &w.carol.id(),
            &w.remover(),
            &w.new_fleet(),
            &[w.rekeyed_shared()],
            written_off,
            write_access,
        )
    };
    // Alice seals Bob a vault, and Carol herself one (the device removed,
    // perhaps naming a vault that doesn't exist): neither epoch record has
    // arrived.
    for (sealer, member) in [(&w.alice, &w.bob), (&w.carol, &w.carol)] {
        let mut before = w.before();
        before.push(w.old(
            sealer,
            &World::secrets(sealer, member, &carols, CAROLS_TICKET, &OLD_KEYFILE_KEY),
        ));
        let read = w.read_old(&before);
        assert_eq!(
            read.view.unindexed,
            [UnindexedVault {
                vault_id: CAROLS,
                written_by: vec![sealer.id()],
                names: BTreeSet::from([sealer.id(), member.id()])
                    .into_iter()
                    .collect(),
            }]
        );
        assert_eq!(
            plan(&read, &[]).unwrap_err(),
            RemovalRefused::VaultsUnindexed(vec![CAROLS])
        );
        // The user leaves it behind by name.
        let planned = plan(&read, &[CAROLS]).expect("plans");
        assert!(!planned.new_doc.iter().any(|record| matches!(
            record,
            FleetRecord::CarriedMembers(carried) if carried.vault_id() == CAROLS
        )));
    }
    // A holding of its secrets names it too; one let go, or only relaying
    // its encrypted copies, doesn't.
    let holding = |has_secrets: bool, released: bool| {
        let mut before = w.before();
        before.push(w.old(
            &w.bob,
            &FleetRecord::Holding(Holding {
                vault_id: CAROLS,
                epoch: 1,
                doc_id: CAROLS_DOC,
                has_secrets,
                own_head: None,
                peer_heads: Vec::new(),
                released,
            }),
        ));
        w.read_old(&before)
    };
    let held = holding(true, false);
    assert_eq!(held.view.unindexed[0].names, [w.bob.id()]);
    assert_eq!(
        plan(&held, &[]).unwrap_err(),
        RemovalRefused::VaultsUnindexed(vec![CAROLS])
    );
    for read in [holding(false, true), holding(false, false)] {
        assert_eq!(read.view.unindexed, []);
        plan(&read, &[]).expect("plans");
    }
}

#[test]
fn a_survivor_that_let_the_vault_go_doesnt_hold_its_write_off_up() {
    let w = World::new();
    let mut before = w.before();
    let carols = sign_epoch(&w.account, &CAROLS, &CAROLS_DOC, 1, &OLD_KEYFILE_KEY, &[]);
    before.push(w.old(&w.alice, &FleetRecord::VaultEpoch(carols.clone())));
    // Bob sealed it to Carol and himself, then let it go.
    for member in [&w.bob, &w.carol] {
        before.push(w.old(
            &w.bob,
            &World::secrets(&w.bob, member, &carols, CAROLS_TICKET, &OLD_KEYFILE_KEY),
        ));
    }
    let holding = |released: bool| Holding {
        vault_id: CAROLS,
        epoch: 1,
        doc_id: CAROLS_DOC,
        has_secrets: !released,
        own_head: None,
        peer_heads: Vec::new(),
        released,
    };
    let plan = |entries: &[FleetEntry]| {
        plan_removal(
            &w.read_old(entries).view,
            0,
            &w.carol.id(),
            &w.remover(),
            &w.new_fleet(),
            &[w.rekeyed_shared()],
            &[CAROLS],
            write_access,
        )
    };
    let mut holding_it = before.clone();
    holding_it.push(w.old(&w.bob, &FleetRecord::Holding(holding(false))));
    assert_eq!(
        plan(&holding_it).unwrap_err(),
        RemovalRefused::AnotherDeviceMayHold(CAROLS)
    );
    before.push(w.old(&w.bob, &FleetRecord::Holding(holding(true))));
    plan(&before).expect("plans");
}

#[test]
fn a_re_key_lands_above_every_epoch_the_vault_may_already_be_at() {
    let w = World::new();
    let mut before = w.before();
    // Alice moved `shared` to epoch 2 and sealed it to Carol there; the
    // epoch's record hasn't reached this read.
    let second = sign_epoch(
        &w.account,
        &SHARED,
        &SHARED_THIRD_DOC,
        2,
        &OLD_KEYFILE_KEY,
        &[],
    );
    before.push(w.old(
        &w.alice,
        &World::secrets(
            &w.alice,
            &w.carol,
            &second,
            SHARED_THIRD_TICKET,
            &OLD_KEYFILE_KEY,
        ),
    ));
    // And the account carries Bob for it at epoch 3.
    let third = CarriedMembers::sign(
        &w.account,
        &EpochBinding {
            vault_id: SHARED,
            doc_id: SHARED_THIRD_DOC,
            epoch: 3,
        },
        [w.bob.id()],
    )
    .expect("signs");
    before.push(w.old(&w.alice, &FleetRecord::CarriedMembers(third.clone())));
    let read = w.read_old(&before);
    let plan = plan_removal(
        &read.view,
        0,
        &w.carol.id(),
        &w.remover(),
        &w.new_fleet(),
        &[w.rekeyed_shared()],
        &[],
        write_access,
    )
    .expect("plans");
    let epochs: Vec<u64> = plan
        .new_doc
        .iter()
        .filter_map(|record| match record {
            FleetRecord::VaultEpoch(epoch) if epoch.vault_id() == SHARED => Some(epoch.epoch()),
            _ => None,
        })
        .collect();
    assert_eq!(epochs, [4], "above the sealed and carried epochs");
    assert!(
        !plan.new_doc.contains(&FleetRecord::CarriedMembers(third)),
        "a re-keyed vault's members are the ones chosen"
    );
}

#[test]
fn a_far_off_seal_doesnt_choose_the_epoch_a_re_key_signs() {
    let w = World::new();
    for far in [u64::MAX, u64::MAX - 1, 100] {
        let mut before = w.before();
        let ahead = sign_epoch(
            &w.account,
            &SHARED,
            &SHARED_THIRD_DOC,
            far,
            &OLD_KEYFILE_KEY,
            &[],
        );
        before.push(w.old(
            &w.alice,
            &World::secrets(
                &w.alice,
                &w.bob,
                &ahead,
                SHARED_THIRD_TICKET,
                &OLD_KEYFILE_KEY,
            ),
        ));
        let read = w.read_old(&before);
        let plan = plan_removal(
            &read.view,
            0,
            &w.carol.id(),
            &w.remover(),
            &w.new_fleet(),
            &[w.rekeyed_shared()],
            &[],
            write_access,
        )
        .expect("plans");
        assert!(plan.new_doc.iter().any(|record| matches!(
            record,
            FleetRecord::VaultEpoch(epoch) if epoch.vault_id() == SHARED && epoch.epoch() == 2
        )));
    }
}

#[test]
fn sealed_account_keys_open_only_for_their_member_from_their_sealer_as_the_expected_account() {
    let w = World::new();
    let replaced = w.account.replaced().expect("rng");
    let expected = replaced.public_keys();
    let for_bob = seal_for(&replaced, &w.alice, &w.bob);
    assert_eq!(for_bob.identity(), replaced.identity_public_key());
    let opens = |sealed: &SealedAccountKeys,
                 doc: &[u8; 32],
                 me: &Device,
                 sealer: &Device,
                 expected: &AccountPublicKeys| {
        sealed.open(doc, &me.id(), me.keys.vault_key(), &sealer.id(), expected)
    };
    let opened = opens(&for_bob, &NEW_DOC, &w.bob, &w.alice, &expected).expect("opens");
    assert_eq!(opened.public_keys(), replaced.public_keys());

    // Not for another member, sealer or document.
    assert!(opens(&for_bob, &NEW_DOC, &w.carol, &w.alice, &expected).is_none());
    assert!(opens(&for_bob, &NEW_DOC, &w.bob, &w.carol, &expected).is_none());
    assert!(opens(&for_bob, &OLD_DOC, &w.bob, &w.alice, &expected).is_none());
    // Nor as any account but exactly the one expected: another recovery
    // key, identity key or encryption key.
    let other = AccountKeys::generate().expect("rng").0.public_keys();
    for unexpected in [
        AccountPublicKeys {
            recovery: usable_ed25519(),
            ..expected.clone()
        },
        AccountPublicKeys {
            identity: other.identity,
            ..expected.clone()
        },
        AccountPublicKeys {
            encryption: other.encryption.clone(),
            ..expected.clone()
        },
    ] {
        assert!(opens(&for_bob, &NEW_DOC, &w.bob, &w.alice, &unexpected).is_none());
    }

    // A record rewritten to name another identity key, or another member,
    // opens for nobody.
    let bytes = FleetRecord::SealedAccountKeys(Box::new(for_bob.clone()))
        .encode()
        .expect("encodes");
    let decode = |bytes: &[u8]| {
        let FleetRecord::SealedAccountKeys(sealed) =
            FleetRecord::decode(FleetKind::SealedAccountKeys, bytes, &w.identity())
                .expect("decodes")
        else {
            panic!("not sealed account keys");
        };
        sealed
    };
    let mut other_identity = bytes.clone();
    other_identity[..SIGNING_PUBLIC_KEY_BYTES].copy_from_slice(&usable_signing_key());
    assert!(
        opens(
            &decode(&other_identity),
            &NEW_DOC,
            &w.bob,
            &w.alice,
            &expected
        )
        .is_none()
    );
    let mut renamed = bytes.clone();
    renamed[SIGNING_PUBLIC_KEY_BYTES..SIGNING_PUBLIC_KEY_BYTES + 32]
        .copy_from_slice(w.carol.id().as_bytes());
    let renamed = decode(&renamed);
    assert!(opens(&renamed, &NEW_DOC, &w.carol, &w.alice, &expected).is_none());
    assert!(opens(&renamed, &NEW_DOC, &w.bob, &w.alice, &expected).is_none());

    // The envelope names no sender, so anyone holding Bob's public keys can
    // seal him account keys under Alice's id: keys of another account
    // don't open as this one's, expected as the replacement or as that
    // account's own identity and encryption keys under this account's
    // recovery key.
    let (stranger, _) = AccountKeys::generate().expect("rng");
    let foreign = seal_for(&stranger, &w.alice, &w.bob);
    assert!(opens(&foreign, &NEW_DOC, &w.bob, &w.alice, &expected).is_none());
    let as_ours = ReplacedBy {
        identity: stranger.identity_public_key(),
        encryption: stranger.public_keys().encryption,
    }
    .account(&w.account.recovery_public_key());
    assert!(opens(&foreign, &NEW_DOC, &w.bob, &w.alice, &as_ours).is_none());
    // And claiming the replacement's identity in the record breaks what
    // the envelope was bound to.
    let mut claimed = FleetRecord::SealedAccountKeys(Box::new(foreign))
        .encode()
        .expect("encodes");
    claimed[..SIGNING_PUBLIC_KEY_BYTES].copy_from_slice(&replaced.identity_public_key());
    assert!(opens(&decode(&claimed), &NEW_DOC, &w.bob, &w.alice, &expected).is_none());
}

fn seal_for(account: &AccountKeys, sealer: &Device, member: &Device) -> SealedAccountKeys {
    SealedAccountKeys::seal(&NEW_DOC, account, &sealer.id(), &member.enrolment).expect("seals")
}

#[test]
fn sealed_account_keys_decode_only_in_their_one_canonical_form() {
    let w = World::new();
    let replaced = w.account.replaced().expect("rng");
    let bytes = FleetRecord::SealedAccountKeys(Box::new(seal_for(&replaced, &w.alice, &w.bob)))
        .encode()
        .expect("encodes");
    // The new identity is a key, so one that isn't usable is refused (all
    // zeros leaves its Ed25519 half the small-order identity point); the
    // member is an id, which any 32 bytes are.
    let mut bad = bytes.clone();
    bad[..SIGNING_PUBLIC_KEY_BYTES].fill(0);
    assert_eq!(
        FleetRecord::decode(FleetKind::SealedAccountKeys, &bad, &w.identity()),
        Err(RecordError::Malformed),
    );
    for length in [bytes.len() - 1, bytes.len() + 1] {
        let mut wrong = bytes.clone();
        wrong.resize(length, 0);
        assert_eq!(
            FleetRecord::decode(FleetKind::SealedAccountKeys, &wrong, &w.identity()),
            Err(RecordError::Malformed),
            "{length}"
        );
    }
}

#[test]
fn sealed_account_keys_count_only_from_a_current_device_and_not_for_a_removed_one() {
    let w = World::new();
    let replaced = w.account.replaced().expect("rng");
    let mut entries = w.before();
    let from_alice = w.old(
        &w.alice,
        &FleetRecord::SealedAccountKeys(Box::new(seal_for(&replaced, &w.alice, &w.bob))),
    );
    let stranger = Device::new(&AccountKeys::generate().expect("rng").0);
    let from_stranger = w.old(
        &stranger,
        &FleetRecord::SealedAccountKeys(Box::new(seal_for(&replaced, &stranger, &w.bob))),
    );
    entries.extend([from_alice, from_stranger]);
    let read = w.read_old(&entries);
    assert_eq!(
        read.view
            .sealed_account_keys
            .iter()
            .map(|(sealer, sealed)| (*sealer, sealed.member()))
            .collect::<Vec<_>>(),
        vec![(w.alice.id(), w.bob.id())]
    );
    // Once Bob is removed, what was sealed for him isn't kept.
    entries.push(w.old(
        &w.alice,
        &FleetRecord::Tombstone(Tombstone::sign(&w.account, &w.bob.id())),
    ));
    let read = w.read_old(&entries);
    assert_eq!(read.view.sealed_account_keys, vec![]);
}

#[path = "lost_or_stolen_tests.rs"]
mod lost_or_stolen_tests;

#[test]
fn a_removal_leaves_behind_a_removed_enrolment_on_a_current_devices_ids() {
    let w = World::new();
    let (first, after, _) = w.bob_squatted();
    // A throwaway on Bob's endpoint and author, tombstoned: a reader that
    // kept Bob's still reads Bob.
    let throwaway = DeviceKeys::generate().expect("rng");
    let spent = DeviceEnrolment::sign(
        &w.account,
        &EnrolmentRequest::sign(
            &throwaway,
            w.bob.enrolment.endpoint_id(),
            w.bob.enrolment.author_id(),
        ),
    )
    .expect("signs");
    let tombstone = Tombstone::sign(&w.account, &spent.device_id());
    let mut document = after;
    document.push(w.old(&w.carol, &FleetRecord::Enrolment(spent.clone())));
    document.push(w.old(&w.carol, &FleetRecord::Tombstone(tombstone.clone())));
    let read = w.read_old_after(&w.read_old_after(&first, &document), &document);
    assert!(
        read.view
            .devices
            .iter()
            .any(|d| d.enrolment == w.bob.enrolment)
    );
    let planned = plan_removal(
        &read.view,
        0,
        &w.carol.id(),
        &w.remover(),
        &w.new_fleet(),
        &[w.rekeyed_shared()],
        &[],
        write_access,
    )
    .expect("plans");
    // The removed enrolment stays behind with its tombstone.
    assert!(!planned.new_doc.contains(&FleetRecord::Enrolment(spent)));
    assert!(!planned.new_doc.contains(&FleetRecord::Tombstone(tombstone)));
    // Read with nothing kept, the new document has Bob current.
    let entries: Vec<FleetEntry> = planned
        .new_doc
        .iter()
        .map(|r| w.new_doc(&w.alice, r))
        .collect();
    let new = w.read_new(&entries);
    assert!(
        new.view
            .devices
            .iter()
            .any(|d| d.enrolment == w.bob.enrolment)
    );
}

/// A document id nobody syncs, ordered above [`SHARED_DOC`]: an epoch of
/// the same number on it outranks the shared vault's own.
const NOBODY_SYNCS_DOC: [u8; 32] = [0xfe; 32];

impl World {
    /// `device`'s word that it holds the shared vault's secrets at `epoch`
    /// on `doc_id`.
    fn holds_shared(&self, device: &Device, epoch: u64, doc_id: [u8; 32]) -> FleetEntry {
        self.old(
            device,
            &FleetRecord::Holding(Holding {
                vault_id: SHARED,
                epoch,
                doc_id,
                has_secrets: true,
                own_head: None,
                peer_heads: Vec::new(),
                released: false,
            }),
        )
    }

    /// [`Self::before`], then the account's epoch `moved_off` of the shared
    /// vault (written by Carol), then what `extra` writes (after, so at
    /// later sequences than what it replaces); the read must show the vault
    /// at `moved_off`.
    fn moved_off(
        &self,
        moved_off: &VaultEpoch,
        extra: impl FnOnce() -> Vec<FleetEntry>,
    ) -> Vec<FleetEntry> {
        let mut entries = self.before();
        entries.push(self.old(&self.carol, &FleetRecord::VaultEpoch(moved_off.clone())));
        entries.extend(extra());
        let read = self.read_old(&entries);
        assert_eq!(
            read.view
                .vaults
                .iter()
                .find(|v| v.vault_id == SHARED)
                .map(|v| (v.epoch, v.doc_id)),
            Some((moved_off.epoch(), moved_off.doc_id()))
        );
        entries
    }

    /// `sealer`'s seal of the shared vault to `member` at `epoch`.
    fn sealed_shared(&self, sealer: &Device, member: &Device, epoch: &VaultEpoch) -> FleetEntry {
        self.old(
            sealer,
            &Self::secrets(sealer, member, epoch, SHARED_THIRD_TICKET, &OLD_KEYFILE_KEY),
        )
    }
}

/// Whether `new_doc` carries the shared vault's re-key at `epoch`, proven
/// from its first epoch under that epoch's keyfile key.
fn proven_back(new_doc: &[FleetRecord], epoch: u64) -> bool {
    let proof = rekey_proof(
        &OLD_KEYFILE_KEY,
        &SHARED,
        &SHARED_DOC,
        &SHARED_NEXT_DOC,
        epoch,
        &NEW_KEYFILE_KEY,
    );
    new_doc.iter().any(|record| {
        matches!(
            record,
            FleetRecord::VaultEpoch(e)
                if e.vault_id() == SHARED
                    && e.epoch() == epoch
                    && e.moved_from() == [proof]
                    && e.commits_to(&NEW_KEYFILE_KEY)
        )
    })
}

/// The old identity key alone moves the shared vault to a document nobody
/// syncs it on (an epoch with no holder's proof, of a higher number or of
/// the same number on a document that orders above): a removal re-keys it
/// with a move proven from the document the remover says it holds the
/// vault on, at an epoch above, so long as no remaining device may hold the
/// vault at the moved epoch by any record (a removed device's seal to one
/// included): such a device would be stranded, so the remover takes that
/// epoch up first.
#[test]
fn a_removal_rekeys_from_below_an_epoch_no_remaining_device_may_hold() {
    let w = World::new();
    let next = sign_epoch(
        &w.account,
        &SHARED,
        &NOBODY_SYNCS_DOC,
        2,
        &OLD_KEYFILE_KEY,
        &[],
    );
    let same = sign_epoch(
        &w.account,
        &SHARED,
        &NOBODY_SYNCS_DOC,
        1,
        &OLD_KEYFILE_KEY,
        &[],
    );
    let plan = |entries: Vec<FleetEntry>| {
        plan_removal(
            &w.read_old(&entries).view,
            0,
            &w.carol.id(),
            &w.remover(),
            &w.new_fleet(),
            &[w.rekeyed_shared()],
            &[],
            write_access,
        )
    };
    let alice_holds = || w.holds_shared(&w.alice, 1, SHARED_DOC);
    for (moved_off, epoch) in [(&next, 3), (&same, 2)] {
        let planned = plan(w.moved_off(moved_off, || vec![alice_holds()])).expect("plans");
        assert!(proven_back(&planned.new_doc, epoch));
    }
    let may_hold: [&dyn Fn() -> FleetEntry; 3] = [
        &|| w.sealed_shared(&w.carol, &w.bob, &next),
        &|| w.sealed_shared(&w.alice, &w.bob, &next),
        &|| w.holds_shared(&w.bob, 2, NOBODY_SYNCS_DOC),
    ];
    for may_hold in may_hold {
        assert_eq!(
            plan(w.moved_off(&next, || vec![alice_holds(), may_hold()])).map(|_| ()),
            Err(RemovalRefused::NotHeldByRemover(SHARED))
        );
    }
    // The remover doesn't say it holds the vault on the document it proves
    // the move from, or holds it there at or above the vault's epoch (by
    // epoch, then document, as readers order them).
    let lower = sign_epoch(&w.account, &SHARED, &[0; 32], 2, &OLD_KEYFILE_KEY, &[]);
    for (moved_off, held_at) in [(&next, None), (&lower, Some(2)), (&lower, Some(3))] {
        assert_eq!(
            plan(w.moved_off(moved_off, || {
                held_at
                    .map(|epoch| w.holds_shared(&w.alice, epoch, SHARED_DOC))
                    .into_iter()
                    .collect()
            }))
            .map(|_| ()),
            Err(RemovalRefused::MoveUnproven(SHARED))
        );
    }
}

/// A removal can't write off a vault a remaining device says it holds at
/// an epoch below its current one: the account identity key, which the
/// removed device holds, can sign the vault an epoch nobody remaining
/// holds, and writing it off would leave them publishing where the removed
/// device reads.
#[test]
fn a_removal_doesnt_write_off_a_vault_held_below_its_epoch() {
    let w = World::new();
    let next = sign_epoch(
        &w.account,
        &SHARED,
        &NOBODY_SYNCS_DOC,
        2,
        &OLD_KEYFILE_KEY,
        &[],
    );
    let entries = w.moved_off(&next, || {
        vec![
            w.holds_shared(&w.bob, 1, SHARED_DOC),
            w.holds_shared(&w.carol, 2, NOBODY_SYNCS_DOC),
        ]
    });
    assert_eq!(
        plan_removal(
            &w.read_old(&entries).view,
            0,
            &w.carol.id(),
            &w.remover(),
            &w.new_fleet(),
            &[],
            &[SHARED],
            write_access,
        )
        .map(|_| ()),
        Err(RemovalRefused::AnotherDeviceMayHold(SHARED))
    );
}

/// A document may hold a twin of a device's enrolment: the same request
/// signed again by the identity key. The device is still itself there: it
/// reads as current, and may run a removal.
#[test]
fn a_device_whose_enrolment_a_document_holds_as_a_twin_is_still_current() {
    let w = World::new();
    let mut read = w.read_old(&w.before());
    let alice = read
        .view
        .devices
        .iter_mut()
        .find(|d| d.enrolment.device_id() == w.alice.id())
        .expect("Alice is current");
    alice.enrolment = alice.enrolment.twin();
    assert_ne!(alice.enrolment, w.alice.enrolment);
    assert!(super::index::is_current(&read.view, &w.alice.enrolment));
    plan_removal(
        &read.view,
        0,
        &w.carol.id(),
        &w.remover(),
        &w.new_fleet(),
        &[w.rekeyed_shared()],
        &[],
        write_access,
    )
    .expect("Alice removes Carol");
}
