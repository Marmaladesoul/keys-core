//! Fuzz target for reading a friendship's document, and what goes down the
//! verified session that starts one: entries either account's devices, or
//! anyone they gave the key and ticket to, can write and seal.
//!
//! A panic is a bug. So is any change to what either account is taken to
//! say, or to how much a reader keeps: without an account's identity key the
//! fuzzer can't make a record that counts, and a copy of a genuine one
//! counts once. The fixture is Alice and Bob's friendship as Alice reads it,
//! with each account's device list, enrolments and profile, an older list
//! and profile of Bob's, and an enrolment of a device he doesn't list. The
//! fuzzer adds one entry, at an entry key it picks (a genuine slot's or one
//! of its own naming), whose value is its own bytes, raw or sealed under the
//! real key, or a genuine record it alters, sealed again.
//!
//! It also feeds arbitrary bytes to the session's two payloads: whatever
//! parses must write back as the same bytes.

#![no_main]

use std::collections::BTreeSet;
use std::sync::OnceLock;

use keys_account::fleet::DeviceId;
use keys_account::friendship::{
    FriendEntry, FriendRecord, Friendship, FriendshipBootstrap, FriendshipPlace, FriendshipRead,
    FriendshipWelcome, read_friendship, seal_friend_record,
};
use keys_account::{DeviceEnrolment, EnrolmentRequest};
use keys_pairing::{AccountKeys, DeviceKeys, FriendshipKey};
use libfuzzer_sys::fuzz_target;

/// Seed for the scripted random stream, so the accounts, the key and every
/// sealed value are the same on every run.
const SEED: &[u8] = b"keys-account fuzz: friendship";
const DOC: [u8; 32] = [0xf1; 32];
const ID: [u8; 16] = [0x1d; 16];
/// What the fuzzer makes of its bytes: a raw value, a sealed one, a genuine
/// record altered, a bootstrap or a welcome.
const MODES: u8 = 5;

struct Fixture {
    friendship: Friendship,
    place: FriendshipPlace,
    /// Alice's devices, as her fleet document has them.
    hers: BTreeSet<DeviceId>,
    genuine: Vec<FriendEntry>,
    /// The genuine entries' records, opened, for the fuzzer to alter.
    plaintexts: Vec<Vec<u8>>,
    read: FriendshipRead,
}

static FIXTURE: OnceLock<Fixture> = OnceLock::new();

fn enrolled(account: &AccountKeys) -> DeviceEnrolment {
    let [device, endpoint, author] =
        [(); 3].map(|()| DeviceKeys::generate().expect("scripted random"));
    let request = EnrolmentRequest::sign(
        &device,
        endpoint.public_keys().signing,
        author.public_keys().signing,
    );
    DeviceEnrolment::sign(account, &request).expect("usable keys")
}

fn list(counter: u64, devices: &[&DeviceEnrolment]) -> FriendRecord {
    let mut devices: Vec<_> = devices.iter().map(|device| device.device_id()).collect();
    devices.sort_unstable();
    FriendRecord::Devices { counter, devices }
}

fn profile(counter: u64, name: &str) -> FriendRecord {
    FriendRecord::Profile {
        counter,
        name: name.to_owned(),
    }
}

fn fixture() -> &'static Fixture {
    FIXTURE.get_or_init(|| {
        keys_pairing::script_random_for_fuzzing(SEED);
        let [alice, bob] = [(); 2].map(|()| AccountKeys::generate().expect("scripted random").0);
        let place = FriendshipPlace {
            friendship_id: ID,
            epoch: 0,
            doc_id: DOC,
            key: FriendshipKey::generate().expect("scripted random"),
            ticket: Vec::new().into(),
        };
        let friendship = Friendship {
            ours: alice.identity_public_key(),
            theirs: bob.identity_public_key(),
        };
        let bobs_view = Friendship {
            ours: friendship.theirs,
            theirs: friendship.ours,
        };
        let hers = enrolled(&alice);
        let her_devices = BTreeSet::from([hers.device_id()]);
        let [mac, phone, sold] = [(); 3].map(|()| enrolled(&bob));
        let from_alice = [
            list(1, &[&hers]),
            FriendRecord::Enrolment(Box::new(hers)),
            profile(0, "Alice"),
        ]
        .map(|record| (&friendship, &alice, record));
        let from_bob = [
            list(3, &[&mac, &phone]),
            list(2, &[&mac, &sold]),
            FriendRecord::Enrolment(Box::new(mac)),
            FriendRecord::Enrolment(Box::new(phone)),
            FriendRecord::Enrolment(Box::new(sold)),
            profile(1, "Bob"),
            profile(0, "Robert"),
        ]
        .map(|record| (&bobs_view, &bob, record));
        let genuine: Vec<FriendEntry> = from_alice
            .into_iter()
            .chain(from_bob)
            .map(|(friendship, account, record)| {
                let sealed =
                    seal_friend_record(friendship, &place, account, &record).expect("seals");
                FriendEntry {
                    key: sealed.key.to_vec(),
                    value: sealed.value,
                }
            })
            .collect();
        let read = read_friendship(&friendship, &place, &her_devices, [], genuine.clone());
        assert_eq!(read.refused, [], "every genuine entry counts");
        assert_eq!(read.ours.devices.len(), 1, "Alice's device");
        assert_eq!(read.theirs.devices.len(), 2, "Bob's later list counts");
        assert_eq!(read.theirs.name.as_deref(), Some("Bob"));
        let plaintexts = genuine
            .iter()
            .map(|entry| {
                (place.key)
                    .open(&[&DOC, &entry.key], &entry.value)
                    .expect("opens")
                    .to_vec()
            })
            .collect();
        Fixture {
            friendship,
            place,
            hers: her_devices,
            genuine,
            plaintexts,
            read,
        }
    })
}

/// `genuine` with the input XORed over it, and the input's bytes past its
/// end added.
fn altered(genuine: &[u8], mask: &[u8]) -> Vec<u8> {
    let mut altered = genuine.to_vec();
    for (byte, mask) in altered.iter_mut().zip(mask) {
        *byte ^= mask;
    }
    altered.extend(mask.iter().skip(genuine.len()));
    altered
}

/// The fuzzer's choices: a mode, an entry key and a genuine record, each
/// from a byte of its own.
const CHOICE_BYTES: usize = 3;

fuzz_target!(|data: &[u8]| {
    let fixture = fixture();
    let Some((&[mode, key, record], rest)) = data.split_first_chunk::<CHOICE_BYTES>() else {
        return;
    };
    // A genuine entry's key, or one of the fuzzer's own naming.
    let key = fixture.genuine.get(usize::from(key)).map_or_else(
        || fixture.place.key.entry_key(&[key]).to_vec(),
        |entry| entry.key.clone(),
    );
    let seal = |plaintext: &[u8]| {
        (fixture.place.key)
            .seal(&[&DOC, &key], plaintext)
            .expect("scripted random")
    };
    let value = match mode % MODES {
        0 => rest.to_vec(),
        1 => seal(rest),
        2 => {
            let genuine = &fixture.plaintexts[usize::from(record) % fixture.plaintexts.len()];
            seal(&altered(genuine, rest))
        }
        3 => {
            if let Ok(bootstrap) = FriendshipBootstrap::decode(rest) {
                let again = bootstrap.encode().expect("a bootstrap as read encodes");
                assert_eq!(&again[..], rest, "a bootstrap has more than one byte form");
            }
            return;
        }
        _ => {
            if let Ok(welcome) = FriendshipWelcome::decode(rest) {
                let again = welcome.encode().expect("a welcome as read encodes");
                assert_eq!(again, rest, "a welcome has more than one byte form");
            }
            return;
        }
    };
    let mut entries = fixture.genuine.clone();
    entries.push(FriendEntry { key, value });
    let read = read_friendship(
        &fixture.friendship,
        &fixture.place,
        &fixture.hers,
        [],
        entries,
    );
    let same = |a: &FriendshipRead, b: &FriendshipRead| {
        a.ours == b.ours && a.theirs == b.theirs && a.wanted == b.wanted
    };
    assert!(
        same(&read, &fixture.read),
        "an entry neither account signed changed what one of them says"
    );
    assert_eq!(
        read.kept.len(),
        fixture.read.kept.len(),
        "an entry neither account signed is kept"
    );
    let again = read_friendship(
        &fixture.friendship,
        &fixture.place,
        &fixture.hers,
        read.kept.clone(),
        [],
    );
    assert!(
        same(&again, &read) && again.kept == read.kept && again.refused.is_empty(),
        "what was kept doesn't read back as what was read"
    );
});
