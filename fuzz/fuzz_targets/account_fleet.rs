//! Fuzz target for reading the account's fleet document: entries anyone
//! holding the document's write ticket can write, under any author, and
//! anyone holding the fleet key can seal and sign with keys of their own.
//!
//! A panic is a bug. So is any change to what the account looks like, or to
//! how much a reader keeps. The fixture is an account with two current
//! devices and a removed one, and a genuine set of records, People among
//! them (one connected, whose invite is moot and whose later pin outranks
//! an earlier one and a cancel, with the friendship's place at two epochs,
//! one awaiting verification, one who invited the account, one retired, and
//! one removed for good, whose pin a later removal outranks), a vault's secrets sealed for a member,
//! the vault's password sealed under the key in them, that member's holding of Alice's present copy, the account's successor
//! record with the next document's key and ticket sealed for Bob, the
//! account's carried members for the vault (Alice, Bob and the removed
//! Carol), and Lost or Stolen's records: a replacement the recovery key
//! signed (which outranks that successor) with its key and ticket sealed for
//! Bob, an outranked one the old identity key signed, and the new account
//! keys sealed for Bob; the fuzzer adds one entry, under an author it picks (a current
//! device's, the removed device's, or no device's), whose value is one of:
//! - its own bytes, raw or sealed under the real fleet key at an entry key
//!   it picks (a genuine slot's, or one of its own naming);
//! - its bytes as a record of a kind it picks, in a statement signed by a
//!   key that is no device's or by the removed device, at a sequence it
//!   picks, sealed in that record's own slot;
//! - one of the account's genuine records, copied the same way.
//!
//! Without a current device's or the account's signing key it can't make a
//! record that counts, and a copy of the account's records counts once, so
//! the view, the last-copy guard's report and the number of entries kept
//! must stay the genuine ones, and what is kept must read back as the same
//! view. It also feeds arbitrary
//! bytes to every record parser: whatever parses must write back as the
//! same bytes, so each record has one byte form.

#![no_main]

use std::collections::BTreeSet;
use std::sync::OnceLock;

use keys_account::fleet::{
    AccountAnchor, AccountReplacement, CarriedMembers, CodeAuthority, CopyState, DeviceId,
    DeviceInfo, DeviceName, EpochBinding, FleetEntry, FleetRead, FleetRecord, FleetRefused,
    FleetSuccessor, FriendshipLink, HeldSecrets, Holding, InviteKnock, IssuedInvite, LastCopy,
    LeftDocument, PERSON_ID_BYTES, PERSON_SALT_BYTES, PasswordSlot, PasswordVersion, PersonId,
    PersonName, PersonPin, PersonRemoved, PersonRetired, PersonSalt, PersonState, ReceivedInvite,
    ReplacementAuthority, ReplacementSigner, SealedAccountKeys, Setting, SuccessorSecrets,
    SwitchIntent, Tombstone, VaultEpoch, VaultPassword, VaultSecrets, Verified, person_id_of,
    read_fleet, seal_record,
};
use keys_account::friendship::FriendshipPlace;
use keys_account::statement::{FleetKind, Placement, Statement, StatementKind};
use keys_account::{DeviceEnrolment, EnrolmentRequest, WriteAccess};
use keys_pairing::vault_seal::{MoveKey, PasswordKey, VaultFactors};
use keys_pairing::{AccountKeys, DeviceKeys, FleetKey, FriendshipKey, Invite, PairingAddress};
use libfuzzer_sys::fuzz_target;

/// Seed for the scripted random stream, so the account, the devices, the
/// fleet key and every sealed value are the same on every run.
const SEED: &[u8] = b"keys-account fuzz: fleet";
const DOC: [u8; 32] = [0xf1; 32];
/// The document the account moves on to, at fleet epoch 1, and its ticket.
const NEXT_DOC: [u8; 32] = [0xf2; 32];
const NEXT_TICKET: &[u8] = b"docaaaaticketforthenextfleetdocument";
/// The documents Lost or Stolen moves the account to: under the recovery
/// key, and under the old identity key.
const REPLACED_DOC: [u8; 32] = [0xf3; 32];
const REPLACED_TICKET: &[u8] = b"docaaaaticketforthereplaceddocument";
const OLD_KEY_DOC: [u8; 32] = [0xf4; 32];
/// The backup generation the recovery code signs into its replacement: the
/// one after a first set-up's.
const CODE_GENERATION: u32 = 1;
const VAULT: [u8; 16] = [0x7a; 16];
/// The vault's epoch, and the document it syncs through then.
const VAULT_EPOCH: u64 = 4;
/// The key of the vault's keyfile, which its epoch commits to.
const VAULT_KEYFILE_KEY: [u8; 32] = [0x42; 32];
const VAULT_DOC: [u8; 32] = [0xd2; 32];
const VAULT_DOC_SECRET: [u8; 32] = [0xd3; 32];
const VAULT_PASSWORD: &[u8] = b"the vault's password";
/// The document the vault left at its last re-key, its write secret and its
/// keyfile's key.
const LEFT_VAULT_DOC: [u8; 32] = [0xd4; 32];
const LEFT_VAULT_DOC_SECRET: [u8; 32] = [0xd5; 32];
const LEFT_KEYFILE_KEY: [u8; 32] = [0x43; 32];
/// The fuzzer's choices that come before its bytes.
const MODES: u8 = 5;
/// The People: connected, awaiting verification, who invited the account,
/// retired, and removed for good. The connected and the removed are whom an
/// invite was to, before their keys were known and gave them another id.
const CONNECTED: PersonId = [0xc0; PERSON_ID_BYTES];
/// What each Person's id is made from, beside their keys.
const SALT: PersonSalt = [0x5a; PERSON_SALT_BYTES];
const AWAITING: PersonId = [0xa0; PERSON_ID_BYTES];
const INVITING: PersonId = [0xb0; PERSON_ID_BYTES];
const RETIRED: PersonId = [0xd0; PERSON_ID_BYTES];
const REMOVED: PersonId = [0xe0; PERSON_ID_BYTES];
/// The epoch of the friendship document the connected Person's later link
/// names.
const FRIENDSHIP_EPOCH: u64 = 1;
/// When the invites run out and the pin was made: any fixed time does.
const EXPIRES_AT: u64 = 1_800_000_000;
const VERIFIED_AT: u64 = 1_800_000_000_000_000;
/// Alice's present copy of the vault, which Bob says he has.
const PRESENT: [u8; 32] = [0x51; 32];
/// A later copy of Alice's, which Bob hasn't said he has: judged against
/// it, Bob is behind, so an entry that made him up to date would show.
const LATER: [u8; 32] = [0x52; 32];

struct Fixture {
    account: AccountAnchor,
    fleet_key: FleetKey,
    /// Alice's author, Bob's, Carol's (removed) and one that is no device's.
    authors: [[u8; 32]; 4],
    /// Carol, removed, and a key that is no device's.
    signers: [DeviceKeys; 2],
    genuine: Vec<FleetEntry>,
    /// The genuine entries' keys, for the fuzzer to write over.
    keys: Vec<Vec<u8>>,
    /// The account's records, for the fuzzer to copy.
    account_records: Vec<FleetRecord>,
    read: FleetRead,
    /// Alice's device id, who asks the last-copy guard.
    alice: DeviceId,
    /// What the guard tells her, of her present copy and of a later one.
    last_copy: [LastCopy; 2],
    /// The genuine entries without Bob's switch-off, so the guard counts
    /// him and judges his copy's state.
    switched_on: Vec<FleetEntry>,
    /// What the guard tells her then.
    switched_on_copies: [LastCopy; 2],
}

static FIXTURE: OnceLock<Fixture> = OnceLock::new();

/// A usable Ed25519 key, for an endpoint or an author: the Ed25519 half of
/// a fresh signing key.
fn usable_key() -> [u8; 32] {
    keys_pairing::keys::ed25519_half(
        &DeviceKeys::generate()
            .expect("scripted random")
            .public_keys()
            .signing,
    )
}

fn entry(author: [u8; 32], sealed: keys_account::fleet::SealedRecord) -> FleetEntry {
    FleetEntry {
        author,
        key: sealed.key.to_vec(),
        value: sealed.value,
    }
}

fn fixture() -> &'static Fixture {
    FIXTURE.get_or_init(|| {
        keys_pairing::script_random_for_fuzzing(SEED);
        let (account, recovery) = AccountKeys::generate().expect("scripted random");
        let fleet_key = FleetKey::generate().expect("scripted random");
        let next_key = FleetKey::generate().expect("scripted random");
        let alice = DeviceKeys::generate().expect("scripted random");
        let bob = DeviceKeys::generate().expect("scripted random");
        let carol = DeviceKeys::generate().expect("scripted random");
        let stranger = DeviceKeys::generate().expect("scripted random");
        let authors = [usable_key(), usable_key(), usable_key(), usable_key()];
        let alice_endpoint = usable_key();
        let enrol = |device: &DeviceKeys, endpoint, author| {
            FleetRecord::Enrolment(
                DeviceEnrolment::sign(&account, &EnrolmentRequest::sign(&device, endpoint, author))
                    .expect("usable keys"),
            )
        };
        let identity = account.identity_public_key();
        let invite = |inviter_identity, endpoint, invite_id| Invite {
            inviter_identity,
            address: PairingAddress::new(endpoint, None).expect("no relay"),
            invite_id,
            expires_at: EXPIRES_AT,
            inviter_name: "Alice".to_owned(),
        };
        let (them, _) = AccountKeys::generate().expect("scripted random");
        let verified = |them: &AccountKeys, invited_as, at| Verified {
            keys: them.public_keys(),
            salt: SALT,
            invited_as,
            at,
        };
        let connected = person_id_of(&SALT, &them.public_keys());
        let (another, _) = AccountKeys::generate().expect("scripted random");
        let removed = verified(&another, REMOVED, VERIFIED_AT);
        let successor =
            FleetSuccessor::sign(&account, &DOC, 1, &next_key, &NEXT_DOC).expect("epoch 1");
        let vault_factors = VaultFactors {
            keyfile_key: VAULT_KEYFILE_KEY.into(),
            password_key: PasswordKey::mint().expect("scripted random"),
        };
        let vault_access = WriteAccess {
            doc_id: VAULT_DOC,
            secret: VAULT_DOC_SECRET.into(),
        };
        let left = LeftDocument {
            doc_id: LEFT_VAULT_DOC,
            move_key: MoveKey::of(&LEFT_KEYFILE_KEY, &LEFT_VAULT_DOC_SECRET),
        };
        let mut account_records = vec![
            enrol(&alice, alice_endpoint, authors[0]),
            enrol(&bob, usable_key(), authors[1]),
            enrol(&carol, usable_key(), authors[2]),
            FleetRecord::Tombstone(Tombstone::sign(&account, &carol.public_keys().device_id())),
            FleetRecord::VaultEpoch(VaultEpoch::sign(
                &account,
                &VAULT,
                &vault_access,
                VAULT_EPOCH,
                &vault_factors,
                &[left],
            )),
            FleetRecord::PersonPin(
                PersonPin::sign(
                    &account,
                    bob.sync_keys(),
                    verified(&them, CONNECTED, VERIFIED_AT),
                )
                .expect("usable keys"),
            ),
            FleetRecord::PersonRetired(PersonRetired::sign(&account, &RETIRED)),
            // An earlier pin of the connected Person, which the later one
            // outranks, and a cancel the pin outranks too.
            FleetRecord::PersonPin(
                PersonPin::sign(
                    &account,
                    alice.sync_keys(),
                    verified(&them, CONNECTED, VERIFIED_AT - 1),
                )
                .expect("usable keys"),
            ),
            FleetRecord::PersonRetired(PersonRetired::sign(&account, &connected)),
            FleetRecord::FleetSuccessor(successor.clone()),
            FleetRecord::CarriedMembers(
                CarriedMembers::sign(
                    &account,
                    &EpochBinding {
                        vault_id: VAULT,
                        doc_id: VAULT_DOC,
                        epoch: VAULT_EPOCH,
                    },
                    [&alice, &bob, &carol].map(|device| device.public_keys().device_id()),
                )
                .expect("a canonical list"),
            ),
        ];
        let link = |epoch| {
            let place = FriendshipPlace {
                friendship_id: [0x1d; 16],
                epoch,
                doc_id: [0xf5; 32],
                key: FriendshipKey::generate().expect("scripted random"),
                ticket: b"docaaaaticketforthefriendship".to_vec().into(),
            };
            FleetRecord::FriendshipLink(
                FriendshipLink::sign(&account, bob.sync_keys(), &connected, place)
                    .expect("a ticket"),
            )
        };
        let people_records = [
            link(FRIENDSHIP_EPOCH),
            link(FRIENDSHIP_EPOCH - 1),
            FleetRecord::PersonRemoved(
                PersonRemoved::sign(
                    &account,
                    &removed.person_id(),
                    &BTreeSet::from([alice.public_keys().device_id()]),
                )
                .remove(0),
            ),
            FleetRecord::PersonPin(
                PersonPin::sign(&account, alice.sync_keys(), removed).expect("usable keys"),
            ),
        ];
        account_records.extend(people_records.iter().cloned());
        let issued = |person, invite_id, opened_by| {
            FleetRecord::IssuedInvite(IssuedInvite {
                person_id: person,
                invite: invite(account.identity_id(), alice_endpoint, invite_id),
                opened_by,
            })
        };
        let write = |device: &DeviceKeys, author: [u8; 32], sequence, record: &FleetRecord| {
            entry(
                author,
                seal_record(&fleet_key, &DOC, device.sync_keys(), sequence, record).expect("seals"),
            )
        };
        let mut genuine = vec![
            write(&alice, authors[0], 1, &account_records[0]),
            write(&bob, authors[1], 1, &account_records[1]),
            write(&carol, authors[2], 1, &account_records[2]),
            write(&alice, authors[0], 2, &account_records[3]),
            write(&alice, authors[0], 3, &account_records[4]),
            write(
                &alice,
                authors[0],
                4,
                &FleetRecord::DeviceName(DeviceName {
                    device_id: alice.public_keys().device_id(),
                    name: "Alice".to_owned(),
                }),
            ),
            write(
                &bob,
                authors[1],
                2,
                &FleetRecord::DeviceInfo(DeviceInfo {
                    platform: "android".to_owned(),
                    paired_at: 1,
                    last_seen: 2,
                }),
            ),
            write(
                &bob,
                authors[1],
                3,
                &FleetRecord::Setting(Setting {
                    name: "cellular-cap".to_owned(),
                    value: b"on".to_vec(),
                }),
            ),
            write(&bob, authors[1], 4, &account_records[5]),
            write(&alice, authors[0], 5, &account_records[6]),
            write(
                &alice,
                authors[0],
                6,
                &issued(CONNECTED, [0x1c; 16], Some(usable_key())),
            ),
            write(
                &alice,
                authors[0],
                7,
                &issued(AWAITING, [0x1a; 16], Some(usable_key())),
            ),
            write(
                &bob,
                authors[1],
                5,
                &FleetRecord::PersonName(PersonName {
                    person_id: AWAITING,
                    name: "Tomás".to_owned(),
                }),
            ),
            write(
                &bob,
                authors[1],
                6,
                &FleetRecord::ReceivedInvite(ReceivedInvite {
                    person_id: INVITING,
                    invite: invite(them.identity_id(), usable_key(), [0x1b; 16]),
                    knock: InviteKnock::Opened,
                }),
            ),
            write(&alice, authors[0], 8, &account_records[7]),
            write(&alice, authors[0], 9, &account_records[8]),
            write(&bob, authors[1], 7, &account_records[10]),
        ];
        let (
            FleetRecord::Enrolment(alice_enrolment),
            FleetRecord::Enrolment(bob_enrolment),
            FleetRecord::VaultEpoch(epoch),
        ) = (
            &account_records[0],
            &account_records[1],
            &account_records[4],
        )
        else {
            unreachable!("Alice's and Bob's enrolments and the vault's epoch");
        };
        let for_bob = VaultSecrets::seal(
            &alice_enrolment.device_id(),
            &epoch.binding(),
            &epoch.checks(),
            bob_enrolment,
            &HeldSecrets {
                ticket: b"vaultdocumentticket",
                doc_secret: &VAULT_DOC_SECRET,
                factors: &vault_factors,
                move_keys: &[MoveKey::of(&LEFT_KEYFILE_KEY, &LEFT_VAULT_DOC_SECRET)],
            },
        )
        .expect("seals");
        let password = VaultPassword::seal(
            &alice_enrolment.device_id(),
            &epoch.binding(),
            PasswordSlot::A,
            PasswordVersion::first().expect("scripted random"),
            &vault_factors.password_key,
            VAULT_PASSWORD,
        )
        .expect("seals");
        genuine.push(write(
            &alice,
            authors[0],
            10,
            &FleetRecord::VaultSecrets(for_bob),
        ));
        genuine.push(write(
            &alice,
            authors[0],
            12,
            &FleetRecord::VaultPassword(Box::new(password)),
        ));
        let alice_id = alice_enrolment.device_id();
        genuine.push(write(
            &bob,
            authors[1],
            7,
            &FleetRecord::Holding(Holding {
                vault_id: VAULT,
                epoch: epoch.epoch(),
                doc_id: epoch.doc_id(),
                has_secrets: true,
                own_head: None,
                peer_heads: vec![(alice_id, PRESENT)],
                released: false,
            }),
        ));
        // Alice switches Bob off. Kept apart below, for the guard's copy
        // states to be checked with Bob counted.
        let bob_id = bob_enrolment.device_id();
        let switch_off = write(
            &alice,
            authors[0],
            11,
            &FleetRecord::SwitchIntent(SwitchIntent {
                vault_id: VAULT,
                device_id: bob_id,
                on: false,
            }),
        );
        genuine.push(switch_off.clone());
        let next_for_bob = SuccessorSecrets::seal(
            &DOC,
            &successor,
            &alice_enrolment.device_id(),
            bob_enrolment,
            &next_key,
            NEXT_TICKET,
        )
        .expect("seals");
        genuine.push(write(
            &alice,
            authors[0],
            11,
            &FleetRecord::FleetSuccessor(successor),
        ));
        genuine.push(write(
            &alice,
            authors[0],
            12,
            &FleetRecord::SuccessorSecrets(next_for_bob),
        ));

        // Lost or Stolen, run by Alice keeping Bob: under the recovery key,
        // and an outranked one under the old identity key.
        let survivors = [alice_id, bob_id];
        let replace = |signer, doc_id, key: &FleetKey| {
            let new_keys = account.replaced().expect("scripted random");
            let replacement = AccountReplacement::sign(
                signer,
                &identity,
                &recovery.public_key(),
                &new_keys,
                &DOC,
                key,
                &doc_id,
                alice_enrolment,
                survivors,
            )
            .expect("signs");
            (replacement, new_keys)
        };
        let replaced_key = FleetKey::generate().expect("scripted random");
        let (replacement, new_keys) = replace(
            ReplacementSigner::Recovery(CodeAuthority {
                secret: &recovery,
                generation: CODE_GENERATION,
            }),
            REPLACED_DOC,
            &replaced_key,
        );
        let (old_key_replacement, _) = replace(
            ReplacementSigner::AccountKey(&account),
            OLD_KEY_DOC,
            &FleetKey::generate().expect("scripted random"),
        );
        let replaced_for_bob = SuccessorSecrets::seal(
            &DOC,
            &replacement.successor(),
            &alice_enrolment.device_id(),
            bob_enrolment,
            &replaced_key,
            REPLACED_TICKET,
        )
        .expect("seals");
        let keys_for_bob =
            SealedAccountKeys::seal(&DOC, &new_keys, &alice_enrolment.device_id(), bob_enrolment)
                .expect("seals");
        for replacement in [replacement, old_key_replacement] {
            account_records.push(FleetRecord::AccountReplacement(Box::new(replacement)));
        }
        let (at, replacements) = (account_records.len() - 2, account_records.len());
        for (sequence, record) in (13..).zip(account_records[at..replacements].iter().chain([
            &FleetRecord::SuccessorSecrets(replaced_for_bob),
            &FleetRecord::SealedAccountKeys(Box::new(keys_for_bob)),
        ])) {
            genuine.push(write(&alice, authors[0], sequence, record));
        }
        for (sequence, record) in (17..).zip(&people_records) {
            genuine.push(write(&alice, authors[0], sequence, record));
        }
        let anchor = AccountAnchor {
            identity,
            recovery: recovery.public_key(),
        };
        let read = read_fleet(&anchor, &fleet_key, &DOC, Vec::new(), genuine.clone());
        // Bob, switched off, isn't counted by the guard: he may be letting
        // the vault go at the same time. He acts on it himself.
        let last_copy = guard(&read, &alice_id);
        assert_eq!(
            last_copy,
            [LastCopy::OnlyHere, LastCopy::OnlyHere],
            "Bob, switched off, isn't counted"
        );
        // Bob is told of the switch-off, and that his is the only copy:
        // Alice holds none, so he must keep it.
        assert_eq!(
            read.view.vaults[0].switched_off_copies(&read.view.devices, &bob_id, &PRESENT),
            Some(LastCopy::OnlyHere),
            "Alice switched Bob off, and his is the only copy"
        );
        // Without the switch-off, Bob counts, and his copy's state shows.
        let switched_on: Vec<FleetEntry> = genuine
            .iter()
            .filter(|entry| entry.key != switch_off.key)
            .cloned()
            .collect();
        assert_eq!(switched_on.len() + 1, genuine.len(), "one switch-off");
        let read_on = read_fleet(&anchor, &fleet_key, &DOC, Vec::new(), switched_on.clone());
        let switched_on_copies = guard(&read_on, &alice_id);
        for (report, state, what) in [
            (
                &switched_on_copies[0],
                CopyState::UpToDate,
                "Bob has Alice's present copy",
            ),
            (
                &switched_on_copies[1],
                CopyState::Behind,
                "Bob hasn't Alice's later copy",
            ),
        ] {
            assert!(
                matches!(report, LastCopy::Elsewhere(copies)
                    if copies.len() == 1 && copies[0].state == state),
                "{what}"
            );
        }
        assert_eq!(read.view.devices.len(), 2, "Alice and Bob are current");
        assert_eq!(
            read.view.vaults[0].members.len(),
            1,
            "Bob is the vault's member"
        );
        assert_eq!(
            read.view.vaults[0].passwords.len(),
            1,
            "the vault's password, as Alice wrote it"
        );
        let mut carried = [&alice, &bob].map(|device| device.public_keys().device_id());
        carried.sort_unstable();
        assert_eq!(
            read.view.vaults[0].carried, carried,
            "the carried members, less Carol"
        );
        assert_eq!(read.view.removed.len(), 1, "Carol is removed");
        assert_eq!(read.view.epoch, None, "the account's first document");
        assert_eq!(
            read.view
                .replacing
                .as_deref()
                .map(AccountReplacement::authority),
            Some(ReplacementAuthority::Recovery),
            "the recovery key's replacement outranks the old identity key's"
        );
        assert_eq!(
            read.view.successor.as_deref().map(FleetSuccessor::check),
            read.view
                .replacing
                .as_deref()
                .map(|r| r.successor().check()),
            "and the plain successor"
        );
        assert_eq!(
            read.view.successor_secrets.len(),
            1,
            "Bob's key and ticket for the replaced document"
        );
        assert_eq!(
            read.view.sealed_account_keys.len(),
            1,
            "the new account keys sealed for Bob"
        );
        assert_eq!(
            read.view.people.people.len(),
            3,
            "connected, awaiting and inviting; the retired and the removed are gone"
        );
        assert_eq!(
            read.view.people.spent_invites.len(),
            1,
            "the connected Person's invite is spent"
        );
        assert!(
            read.view
                .people
                .people
                .iter()
                .any(|person| person.person_id == connected
                    && matches!(&person.state, PersonState::Connected(pin)
                    if pin.verified_by() == bob.public_keys().device_id())
                    && person
                        .friendship
                        .as_ref()
                        .is_some_and(|link| link.place().epoch == FRIENDSHIP_EPOCH)),
            "the later pin counts, over the earlier one and the cancel, and the later link"
        );
        Fixture {
            account: anchor,
            keys: genuine.iter().map(|e| e.key.clone()).collect(),
            fleet_key,
            authors,
            signers: [carol, stranger],
            genuine,
            account_records,
            read,
            alice: alice_id,
            last_copy,
            switched_on,
            switched_on_copies,
        }
    })
}

/// What the last-copy guard tells `me` of the vault, as `read` has it, of
/// its present copy and of a later one.
fn guard(read: &FleetRead, me: &DeviceId) -> [LastCopy; 2] {
    [PRESENT, LATER].map(|head| read.view.vaults[0].last_copy(&read.view.devices, me, &head))
}

/// Everything a read shows, the roster and the account's records (what a
/// removal copies) included. Not the spent invites: an issuer learns those
/// from the entries that still count, and a reader of what was kept no
/// longer holds them.
fn same_view(a: &FleetRead, b: &FleetRead) -> bool {
    let (a, b) = (&a.view, &b.view);
    a.doc_id == b.doc_id
        && a.epoch == b.epoch
        && a.account_records == b.account_records
        && a.successor == b.successor
        && a.successor_secrets == b.successor_secrets
        && a.replacing == b.replacing
        && a.enrolled == b.enrolled
        && a.sealed_account_keys == b.sealed_account_keys
        && a.devices == b.devices
        && a.removed == b.removed
        && a.vaults == b.vaults
        && a.unindexed == b.unindexed
        && a.settings == b.settings
        && a.roster.devices() == b.roster.devices()
        && a.people.people == b.people.people
}

/// `payload` as a record of `kind` signed by `signer` at `sequence`, sealed
/// in the record's own slot if it is one, else at `key`.
fn signed(
    fixture: &Fixture,
    signer: &DeviceKeys,
    kind: FleetKind,
    sequence: u64,
    payload: &[u8],
    key: Vec<u8>,
) -> (Vec<u8>, Vec<u8>) {
    if let Ok(record) = FleetRecord::decode(kind, payload, &fixture.account.identity)
        && let Ok(sealed) = seal_record(
            &fixture.fleet_key,
            &DOC,
            signer.sync_keys(),
            sequence,
            &record,
        )
    {
        return (sealed.key.to_vec(), sealed.value);
    }
    let Ok(statement) = Statement::sign(
        signer.sync_keys(),
        StatementKind::Fleet(kind),
        sequence,
        Placement {
            doc_id: &DOC,
            entry_key: &key,
        },
        payload,
    ) else {
        return (key, payload.to_vec());
    };
    let value = fixture
        .fleet_key
        .seal(&[&DOC, &key], &statement)
        .expect("scripted random");
    (key, value)
}

/// The fuzzer's choices: a mode, an author, an entry key, a record kind, a
/// signer and a sequence, each from bytes of its own.
const CHOICE_BYTES: usize = 13;

fuzz_target!(|data: &[u8]| {
    let fixture = fixture();
    let Some((choices, rest)) = data.split_first_chunk::<CHOICE_BYTES>() else {
        return;
    };
    let [mode, author, key, choice, signer, sequence @ ..] = *choices;
    let sequence = u64::from_be_bytes(sequence);
    let kind = FleetKind::ALL[usize::from(choice) % FleetKind::ALL.len()];
    let mode = mode % MODES;
    if mode == 4 {
        // Every parser: what parses writes back as the same bytes.
        if let Ok(record) = FleetRecord::decode(kind, rest, &fixture.account.identity) {
            assert_eq!(record.kind(), kind);
            assert_eq!(
                record.encode().as_deref(),
                Ok(rest),
                "a record has more than one byte form"
            );
        }
        return;
    }
    let author = fixture.authors[usize::from(author) % fixture.authors.len()];
    // A genuine entry's key, or one of the fuzzer's own naming.
    let chosen_key = fixture
        .keys
        .get(usize::from(key))
        .cloned()
        .unwrap_or_else(|| fixture.fleet_key.entry_key(&[key]).to_vec());
    let signer = &fixture.signers[usize::from(signer) % fixture.signers.len()];
    let (key, value) = match mode {
        0 => (chosen_key, rest.to_vec()),
        // Sealed under the real fleet key for its place, as a holder of the
        // key could.
        1 => {
            let value = fixture
                .fleet_key
                .seal(&[&DOC, &chosen_key], rest)
                .expect("scripted random");
            (chosen_key, value)
        }
        2 => signed(fixture, signer, kind, sequence, rest, chosen_key),
        _ => {
            // A copy of one of the account's own records.
            let record =
                &fixture.account_records[usize::from(choice) % fixture.account_records.len()];
            let payload = record.encode().expect("genuine records encode");
            signed(
                fixture,
                signer,
                record.kind(),
                sequence,
                &payload,
                chosen_key,
            )
        }
    };
    let fuzzed = FleetEntry { author, key, value };
    // With Bob switched on, the guard judges his copy's state: an entry
    // no current device signed doesn't move it either.
    let mut switched_on = fixture.switched_on.clone();
    switched_on.push(fuzzed.clone());
    let read_on = read_fleet(
        &fixture.account,
        &fixture.fleet_key,
        &DOC,
        Vec::new(),
        switched_on,
    );
    assert_eq!(
        guard(&read_on, &fixture.alice),
        fixture.switched_on_copies,
        "an entry no current device or the account signed moved a counted member's copy"
    );
    let mut entries = fixture.genuine.clone();
    entries.push(fuzzed);
    let read = read_fleet(
        &fixture.account,
        &fixture.fleet_key,
        &DOC,
        Vec::new(),
        entries,
    );
    assert!(
        same_view(&read, &fixture.read),
        "an entry no current device or the account signed changed the account"
    );
    assert_eq!(
        read.view.people.spent_invites, fixture.read.view.people.spent_invites,
        "an entry no current device or the account signed spent an invite"
    );
    assert_eq!(
        guard(&read, &fixture.alice),
        fixture.last_copy,
        "an entry no current device or the account signed moved the vault's copies"
    );
    assert_eq!(
        read.kept.len(),
        fixture.read.kept.len(),
        "an entry no current device or the account signed is kept"
    );
    let again = read_fleet(
        &fixture.account,
        &fixture.fleet_key,
        &DOC,
        read.kept.clone(),
        Vec::new(),
    );
    assert!(
        same_view(&again, &read),
        "what was kept doesn't read back as what was read"
    );
    assert!(
        again
            .refused
            .iter()
            .all(|r| matches!(r.reason, FleetRefused::Removed | FleetRefused::Clashing)),
        "what was kept doesn't open on its own"
    );
});
