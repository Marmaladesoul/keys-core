use keys_pairing::DeviceKeys;

use super::*;
use crate::EnrolmentRequest;
use crate::test_support::{stand_in_device_id, usable_ed25519};

const ID: FriendshipId = [0x1d; FRIENDSHIP_ID_BYTES];
const DOC: [u8; DOC_ID_BYTES] = [0xd0; DOC_ID_BYTES];
const NEXT_DOC: [u8; DOC_ID_BYTES] = [0xd1; DOC_ID_BYTES];

/// Alice and Bob's accounts, verified, sharing one document.
struct Friends {
    alice: AccountKeys,
    bob: AccountKeys,
    key: FriendshipKey,
}

impl Friends {
    fn new() -> Self {
        Self {
            alice: AccountKeys::generate().expect("rng").0,
            bob: AccountKeys::generate().expect("rng").0,
            key: FriendshipKey::generate().expect("rng"),
        }
    }

    /// The friendship as `account`, one of the two, sees it.
    fn seen_by(&self, account: &AccountKeys) -> Friendship {
        let ours = account.identity_public_key();
        let [alice, bob] = [&self.alice, &self.bob].map(AccountKeys::identity_public_key);
        Friendship {
            id: ID,
            ours,
            theirs: if ours == alice { bob } else { alice },
        }
    }

    fn write(&self, account: &AccountKeys, record: &FriendRecord) -> FriendEntry {
        entry(
            seal_friend_record(&self.seen_by(account), &self.key, &DOC, account, record)
                .expect("seals"),
        )
    }

    /// What Alice reads.
    fn read(&self, entries: impl IntoIterator<Item = FriendEntry>) -> FriendshipRead {
        self.read_after(&[], entries)
    }

    fn read_after(
        &self,
        kept: &[FriendEntry],
        entries: impl IntoIterator<Item = FriendEntry>,
    ) -> FriendshipRead {
        self.read_with(&[], kept, entries)
    }

    /// What Alice reads, whose fleet document has `hers`.
    fn read_with(
        &self,
        hers: &[&DeviceEnrolment],
        kept: &[FriendEntry],
        entries: impl IntoIterator<Item = FriendEntry>,
    ) -> FriendshipRead {
        read_friendship(
            &self.seen_by(&self.alice),
            &self.key,
            &DOC,
            &hers.iter().map(|device| device.device_id()).collect(),
            kept.iter().cloned(),
            entries,
        )
    }

    /// `plaintext` sealed as either account's devices could, at `entry_key`.
    fn forge(&self, entry_key: &[u8], plaintext: &[u8]) -> FriendEntry {
        FriendEntry {
            key: entry_key.to_vec(),
            value: self
                .key
                .seal(&[&DOC, entry_key], plaintext)
                .expect("random"),
        }
    }

    fn plaintext(&self, entry: &FriendEntry) -> Vec<u8> {
        self.key
            .open(&[&DOC, &entry.key], &entry.value)
            .expect("opens")
            .to_vec()
    }
}

fn entry(sealed: SealedRecord) -> FriendEntry {
    FriendEntry {
        key: sealed.key.to_vec(),
        value: sealed.value,
    }
}

fn request() -> EnrolmentRequest {
    EnrolmentRequest::sign(
        &DeviceKeys::generate().expect("rng"),
        usable_ed25519(),
        usable_ed25519(),
    )
}

fn device(account: &AccountKeys) -> DeviceEnrolment {
    DeviceEnrolment::sign(account, &request()).expect("usable keys")
}

fn list(counter: u64, devices: &[&DeviceEnrolment]) -> FriendRecord {
    let ids: BTreeSet<DeviceId> = devices.iter().map(|d| d.device_id()).collect();
    FriendRecord::Devices {
        counter,
        devices: ids.into_iter().collect(),
    }
}

fn profile(counter: u64, name: &str) -> FriendRecord {
    FriendRecord::Profile {
        counter,
        name: name.to_owned(),
    }
}

fn reasons(read: &FriendshipRead) -> Vec<FriendRefused> {
    read.refused.iter().map(|(_, reason)| *reason).collect()
}

#[test]
fn each_account_reads_what_the_other_says_of_itself() {
    let friends = Friends::new();
    let (mac, phone) = (device(&friends.bob), device(&friends.bob));
    let own = device(&friends.alice);
    let entries = [
        friends.write(&friends.bob, &list(0, &[&mac, &phone])),
        friends.write(
            &friends.bob,
            &FriendRecord::Enrolment(Box::new(mac.clone())),
        ),
        friends.write(
            &friends.bob,
            &FriendRecord::Enrolment(Box::new(phone.clone())),
        ),
        friends.write(&friends.bob, &profile(0, "Bob")),
        friends.write(&friends.alice, &list(4, &[&own])),
        friends.write(
            &friends.alice,
            &FriendRecord::Enrolment(Box::new(own.clone())),
        ),
    ];
    let read = friends.read(entries.clone());
    assert_eq!(reasons(&read), []);
    let mut theirs = vec![mac, phone];
    theirs.sort_by_key(DeviceEnrolment::device_id);
    assert_eq!(read.theirs.devices, theirs);
    assert_eq!(read.theirs.awaited, []);
    assert_eq!(read.theirs.name.as_deref(), Some("Bob"));
    assert!(!read.theirs.ended);
    assert_eq!(read.ours.devices, std::slice::from_ref(&own));
    assert_eq!(read.ours.name, None);
    assert_eq!(read.ours.next_devices_counter(), Some(5));
    assert_eq!(read.ours.next_profile_counter(), Some(0));

    // Bob's side is the same read the other way round.
    let bobs = read_friendship(
        &friends.seen_by(&friends.bob),
        &friends.key,
        &DOC,
        &BTreeSet::new(),
        [],
        entries,
    );
    assert_eq!((bobs.ours, bobs.theirs), (read.theirs, read.ours));
    assert_eq!((bobs.kept, bobs.wanted), (read.kept, read.wanted));
}

#[test]
fn a_record_counts_only_in_its_own_friendship_and_document() {
    let friends = Friends::new();
    let genuine = friends.write(&friends.bob, &profile(0, "Bob"));

    // Another friendship between the same accounts, even under one key.
    let another = Friendship {
        id: [0x2d; FRIENDSHIP_ID_BYTES],
        ..friends.seen_by(&friends.bob)
    };
    let sealed = seal_friend_record(
        &another,
        &friends.key,
        &DOC,
        &friends.bob,
        &profile(9, "Mallory"),
    )
    .expect("seals");
    assert_eq!(
        reasons(&friends.read([entry(sealed)])),
        [FriendRefused::NotSigned]
    );

    // Another document, another entry, another key.
    let elsewhere = seal_friend_record(
        &friends.seen_by(&friends.bob),
        &friends.key,
        &NEXT_DOC,
        &friends.bob,
        &profile(0, "Bob"),
    )
    .expect("seals");
    let mut moved = genuine.clone();
    moved.key[0] ^= 1;
    let stranger = Friends {
        key: FriendshipKey::generate().expect("rng"),
        ..Friends::new()
    };
    for bad in [
        entry(elsewhere),
        moved,
        stranger.write(&stranger.bob, &profile(0, "Bob")),
    ] {
        assert_eq!(reasons(&friends.read([bad])), [FriendRefused::NotSealed]);
    }

    // Under another record's entry key, which either account can seal for.
    let list_key = friends
        .write(&friends.bob, &list(0, &[&device(&friends.bob)]))
        .key;
    let misplaced = friends.forge(&list_key, &friends.plaintext(&genuine));
    assert_eq!(
        reasons(&friends.read([misplaced])),
        [FriendRefused::Misplaced]
    );
    assert_eq!(reasons(&friends.read([genuine])), []);
}

/// Either account can seal and write anything, so what one can't do is
/// speak for the other.
#[test]
fn neither_account_can_speak_for_the_other() {
    let friends = Friends::new();
    for record in [
        profile(3, "Bob"),
        list(3, &[&device(&friends.bob)]),
        FriendRecord::Ended,
    ] {
        // Bob's record, put forward as Alice's own at her entry key.
        let bobs = friends.write(&friends.bob, &record);
        let mut bytes = friends.plaintext(&bobs);
        let alices_id = friends
            .seen_by(&friends.alice)
            .account_id(Side::Ours)
            .as_bytes()
            .to_owned();
        bytes[2..HEADER_BYTES].copy_from_slice(&alices_id);
        let hers = friends.write(&friends.alice, &record).key;
        let read = friends.read([friends.forge(&hers, &bytes)]);
        assert_eq!(reasons(&read), [FriendRefused::NotSigned]);
        assert_eq!(read.ours, FriendSide::default());
    }

    // From an account that is neither.
    let (carol, _) = AccountKeys::generate().expect("rng");
    let hers = Friendship {
        id: ID,
        ours: carol.identity_public_key(),
        theirs: friends.alice.identity_public_key(),
    };
    let sealed =
        seal_friend_record(&hers, &friends.key, &DOC, &carol, &FriendRecord::Ended).expect("seals");
    assert_eq!(
        reasons(&friends.read([entry(sealed)])),
        [FriendRefused::NotSigned]
    );

    // Nor is anything sealed in another account's name to begin with.
    assert_eq!(
        seal_friend_record(
            &friends.seen_by(&friends.bob),
            &friends.key,
            &DOC,
            &friends.alice,
            &FriendRecord::Ended,
        ),
        Err(SealError::Record(RecordError::Invalid))
    );
}

#[test]
fn every_changed_byte_of_a_record_is_refused() {
    let friends = Friends::new();
    for record in [
        profile(3, "Bob"),
        list(3, &[&device(&friends.bob)]),
        FriendRecord::Enrolment(Box::new(device(&friends.bob))),
        FriendRecord::Ended,
    ] {
        let genuine = friends.write(&friends.bob, &record);
        let bytes = friends.plaintext(&genuine);
        // An enrolment's keys are long; its own tests change each byte.
        for index in (0..bytes.len()).step_by(1 + bytes.len() / 256) {
            let mut altered = bytes.clone();
            altered[index] ^= 1;
            let read = friends.read([friends.forge(&genuine.key, &altered)]);
            assert_eq!(read.refused.len(), 1, "{record:?} byte {index}");
            assert_eq!(read.kept, []);
        }
        for cut in [0, 1, HEADER_BYTES, bytes.len() - 1] {
            let read = friends.read([friends.forge(&genuine.key, &bytes[..cut])]);
            assert_eq!(read.refused.len(), 1, "{record:?} cut to {cut}");
        }
        let mut longer = bytes;
        longer.push(0);
        let read = friends.read([friends.forge(&genuine.key, &longer)]);
        assert_eq!(read.refused.len(), 1, "{record:?} with a byte over");
    }
}

#[test]
fn the_highest_counter_counts_in_any_order_and_a_reader_never_goes_back() {
    let friends = Friends::new();
    let (old, new) = (device(&friends.bob), device(&friends.bob));
    let first = [
        friends.write(&friends.bob, &list(0, &[&old])),
        friends.write(
            &friends.bob,
            &FriendRecord::Enrolment(Box::new(old.clone())),
        ),
        friends.write(&friends.bob, &profile(0, "Robert")),
    ];
    let second = [
        friends.write(&friends.bob, &list(1, &[&new])),
        friends.write(
            &friends.bob,
            &FriendRecord::Enrolment(Box::new(new.clone())),
        ),
        friends.write(&friends.bob, &profile(1, "Bob")),
    ];
    let mut all = [first.clone(), second.clone()].concat();
    let read = friends.read(all.clone());
    all.reverse();
    assert_eq!(friends.read(all), read);
    assert_eq!(read.theirs.devices, [new]);
    assert_eq!(read.theirs.name.as_deref(), Some("Bob"));

    // What was kept is all it takes, and the old records shown again, with
    // the new ones suppressed, change nothing.
    assert_eq!(friends.read(read.kept.clone()), read);
    let again = friends.read_after(&read.kept, first);
    assert_eq!((again.theirs, again.kept), (read.theirs, read.kept));
}

/// Two of an account's devices can write a list at one counter without
/// having seen each other's: every reader takes the same one.
#[test]
fn of_two_lists_at_one_counter_every_reader_takes_the_same() {
    let friends = Friends::new();
    let lists = [(); 2].map(|()| friends.write(&friends.bob, &list(7, &[&device(&friends.bob)])));
    let [a, b] = lists.clone();
    let both = friends.read([a.clone(), b.clone()]);
    assert_eq!(both.kept.len(), 1);
    for (first, then) in [(&a, &b), (&b, &a)] {
        let before = friends.read([first.clone()]);
        let after = friends.read_after(&before.kept, [then.clone()]);
        assert_eq!(after.theirs, both.theirs);
    }
}

#[test]
fn an_enrolment_counts_only_once_its_account_lists_the_device() {
    let friends = Friends::new();
    let (listed, unlisted) = (device(&friends.bob), device(&friends.bob));
    let enrolments = [&listed, &unlisted]
        .map(|d| friends.write(&friends.bob, &FriendRecord::Enrolment(Box::new(d.clone()))));
    let read = friends.read(enrolments.clone());
    assert_eq!(read.theirs, FriendSide::default());
    assert_eq!(read.kept, [], "nothing says whose devices they are");

    // The list first, then its device's enrolment, which it asks for.
    let read = friends.read([friends.write(&friends.bob, &list(0, &[&listed]))]);
    assert_eq!(read.theirs.awaited, [listed.device_id()]);
    assert_eq!(read.theirs.devices, []);
    let [its_enrolment, other] = &enrolments;
    let wants = |entry: &FriendEntry| read.wanted.iter().any(|key| key[..] == entry.key[..]);
    assert!(wants(its_enrolment));
    assert!(!wants(other));
    let read = friends.read_after(&read.kept, enrolments);
    assert_eq!(read.theirs.devices, std::slice::from_ref(&listed));
    assert_eq!(read.theirs.awaited, []);
    assert_eq!(read.kept.len(), 2);

    // Alice listing Bob's device makes it no more hers.
    let hers = friends.write(&friends.alice, &list(0, &[&unlisted]));
    let read = friends.read_after(&read.kept, [hers]);
    assert_eq!(read.ours.devices, []);
    assert_eq!(read.ours.awaited, [unlisted.device_id()]);
}

/// A device's request to be enrolled names no account, so another account
/// can sign one of ours: that makes it no device of theirs to us, whether or
/// not our own list has arrived.
#[test]
fn a_device_of_ours_isnt_theirs_however_they_enrol_it() {
    let friends = Friends::new();
    let request = request();
    let ours = DeviceEnrolment::sign(&friends.alice, &request).expect("usable keys");
    let claimed = DeviceEnrolment::sign(&friends.bob, &request).expect("usable keys");
    let his = device(&friends.bob);
    let read = friends.read_with(
        &[&ours],
        &[],
        [
            friends.write(&friends.bob, &list(0, &[&claimed, &his])),
            friends.write(&friends.bob, &FriendRecord::Enrolment(Box::new(claimed))),
            friends.write(
                &friends.bob,
                &FriendRecord::Enrolment(Box::new(his.clone())),
            ),
        ],
    );
    assert_eq!(read.theirs.devices, [his]);

    // Nor is it one they list whose enrolment hasn't arrived.
    let read = friends.read_with(
        &[&ours],
        &[],
        [friends.write(&friends.bob, &list(0, &[&ours]))],
    );
    assert_eq!(read.theirs.awaited, []);
}

/// A device removed from our account can list anything as ours until the
/// document is replaced: that takes no device of theirs from them.
#[test]
fn our_own_list_takes_no_device_from_them() {
    let friends = Friends::new();
    let his = device(&friends.bob);
    let read = friends.read([
        friends.write(&friends.bob, &list(0, &[&his])),
        friends.write(
            &friends.bob,
            &FriendRecord::Enrolment(Box::new(his.clone())),
        ),
        friends.write(&friends.alice, &list(u64::MAX, &[&his])),
    ]);
    assert_eq!(read.theirs.devices, [his]);
}

#[test]
fn an_end_is_final_and_only_its_own_accounts() {
    let friends = Friends::new();
    let ended = friends.read([
        friends.write(&friends.bob, &profile(0, "Bob")),
        friends.write(&friends.bob, &FriendRecord::Ended),
    ]);
    assert!(ended.theirs.ended);
    assert!(!ended.ours.ended);
    let later = friends.read_after(
        &ended.kept,
        [friends.write(&friends.bob, &profile(u64::MAX, "Bob"))],
    );
    assert!(later.theirs.ended);
    assert_eq!(later.theirs.next_profile_counter(), None);
}

/// A device removed from an account still holds its identity key, so what it
/// signed for the document it could write must say nothing in the one that
/// replaces it, whoever copies it there.
#[test]
fn a_record_copied_into_the_document_that_replaces_this_one_doesnt_count() {
    let friends = Friends::new();
    let removed = device(&friends.bob);
    let next_key = FriendshipKey::generate().expect("rng");
    for record in [
        list(u64::MAX, &[&removed]),
        profile(u64::MAX, "Mallory"),
        FriendRecord::Ended,
    ] {
        let genuine = friends.write(&friends.bob, &record);
        assert_eq!(reasons(&friends.read([genuine.clone()])), []);
        let friendship = friends.seen_by(&friends.bob);
        let slot = seal_friend_record(&friendship, &next_key, &NEXT_DOC, &friends.bob, &record)
            .expect("seals")
            .key;
        let copied = FriendEntry {
            key: slot.to_vec(),
            value: next_key
                .seal(&[&NEXT_DOC, &slot], &friends.plaintext(&genuine))
                .expect("random"),
        };
        let read = read_friendship(
            &friendship,
            &next_key,
            &NEXT_DOC,
            &BTreeSet::new(),
            [],
            [copied],
        );
        assert_eq!(reasons(&read), [FriendRefused::NotSigned], "{record:?}");
        assert_eq!(read.ours, FriendSide::default());
        assert_eq!(read.ours.next_devices_counter(), Some(0));
    }
}

#[test]
fn only_canonical_records_are_sealed() {
    let friends = Friends::new();
    let ids = |n: usize| -> Vec<DeviceId> {
        let ids: BTreeSet<DeviceId> = (0..n).map(|_| stand_in_device_id()).collect();
        ids.into_iter().collect()
    };
    let devices = |devices| FriendRecord::Devices {
        counter: 0,
        devices,
    };
    let mut unsorted = ids(2);
    unsorted.reverse();
    let one = ids(1);
    for bad in [
        devices(vec![]),
        devices(unsorted),
        devices([one.clone(), one].concat()),
        devices(ids(MAX_FRIEND_DEVICES + 1)),
        profile(0, ""),
        profile(0, "Bob\u{202e}"),
        // Another account's device.
        FriendRecord::Enrolment(Box::new(device(&friends.alice))),
    ] {
        assert!(
            matches!(
                seal_friend_record(
                    &friends.seen_by(&friends.bob),
                    &friends.key,
                    &DOC,
                    &friends.bob,
                    &bad,
                ),
                Err(SealError::Record(_))
            ),
            "{bad:?}"
        );
    }

    // The most devices there may be fit, and nothing sealed is over the cap.
    let most = friends.write(&friends.bob, &devices(ids(MAX_FRIEND_DEVICES)));
    let enrolment = friends.write(
        &friends.bob,
        &FriendRecord::Enrolment(Box::new(device(&friends.bob))),
    );
    let longest = [&most, &enrolment].map(|entry| entry.value.len());
    assert_eq!(longest.into_iter().max(), Some(MAX_FRIENDSHIP_VALUE_BYTES));
    assert_eq!(reasons(&friends.read([most.clone()])), []);
    let mut over = most;
    over.value.resize(MAX_FRIENDSHIP_VALUE_BYTES + 1, 0);
    assert_eq!(reasons(&friends.read([over])), [FriendRefused::TooLarge]);
    let long_key = friends.forge(&[0; ENTRY_KEY_BYTES + 1], b"");
    assert_eq!(
        reasons(&friends.read([long_key])),
        [FriendRefused::TooLarge]
    );
}

fn place(epoch: u64, ticket: &[u8]) -> FriendshipPlace {
    FriendshipPlace {
        friendship_id: ID,
        epoch,
        doc_id: DOC,
        key: FriendshipKey::copy_of(&[0x6b; 32]),
        ticket: Zeroizing::new(ticket.to_vec()),
    }
}

#[test]
fn what_goes_down_the_session_reads_back_and_in_one_form() {
    for name in [None, Some("Alice".to_owned())] {
        let bootstrap = FriendshipBootstrap {
            place: place(0, &[b't'; MAX_FRIENDSHIP_TICKET_BYTES]),
            name: name.clone(),
        };
        let bytes = bootstrap.encode().expect("encodes");
        assert_eq!(FriendshipBootstrap::decode(&bytes), Ok(bootstrap));
        let welcome = FriendshipWelcome { name };
        let answer = welcome.encode().expect("encodes");
        assert_eq!(FriendshipWelcome::decode(&answer), Ok(welcome));

        for cut in 0..bytes.len() {
            assert!(FriendshipBootstrap::decode(&bytes[..cut]).is_err());
        }
        for cut in 0..answer.len() {
            assert!(FriendshipWelcome::decode(&answer[..cut]).is_err());
        }
        let over = [&bytes[..], &[0]].concat();
        assert!(FriendshipBootstrap::decode(&over).is_err());
        let over = [&answer[..], &[0]].concat();
        assert!(FriendshipWelcome::decode(&over).is_err());
    }
}

#[test]
fn a_bootstrap_names_a_first_document_with_a_ticket() {
    let named = |place, name: Option<&str>| FriendshipBootstrap {
        place,
        name: name.map(str::to_owned),
    };
    for bad in [
        named(place(1, b"ticket"), None),
        named(place(0, b""), None),
        named(place(0, b"not a ticket"), None),
        named(place(0, &[b't'; MAX_FRIENDSHIP_TICKET_BYTES + 1]), None),
        named(place(0, b"ticket"), Some("")),
        named(place(0, b"ticket"), Some("Al\u{7}ice")),
    ] {
        assert_eq!(bad.encode().err(), Some(RecordError::Invalid), "{bad:?}");
    }
    // Read, a later epoch is refused as well as never written.
    let mut bytes = named(place(0, b"ticket"), None)
        .encode()
        .expect("encodes")
        .to_vec();
    bytes[1 + FRIENDSHIP_ID_BYTES + EPOCH_BYTES - 1] = 1;
    assert_eq!(
        FriendshipBootstrap::decode(&bytes),
        Err(RecordError::Malformed)
    );
}

#[test]
fn a_place_prints_neither_its_key_nor_its_ticket() {
    let printed = format!("{:?}", place(0, b"secretticket"));
    assert!(!printed.contains("ticket"), "{printed}");
    assert!(!printed.contains("107"), "a key byte: {printed}");
    assert!(!printed.contains("6b"), "a key byte: {printed}");
}
