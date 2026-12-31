use keys_pairing::DeviceKeys;
use keys_pairing::verified_once::VerifiedOnce;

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
    place: FriendshipPlace,
}

/// The place of a friendship's first document, `DOC`, under a fresh key.
fn first_place() -> FriendshipPlace {
    FriendshipPlace {
        friendship_id: ID,
        epoch: 0,
        doc_id: DOC,
        key: FriendshipKey::generate().expect("rng"),
        ticket: Zeroizing::new(Vec::new()),
    }
}

/// `plaintext` sealed for `entry_key` at `place`, as whoever has the key can.
fn sealed_at(place: &FriendshipPlace, entry_key: &[u8], plaintext: &[u8]) -> FriendEntry {
    FriendEntry {
        key: entry_key.to_vec(),
        value: (place.key)
            .seal(&[&place.doc_id, entry_key], plaintext)
            .expect("random"),
    }
}

impl Friends {
    fn new() -> Self {
        Self {
            alice: AccountKeys::generate().expect("rng").0,
            bob: AccountKeys::generate().expect("rng").0,
            place: first_place(),
        }
    }

    /// The friendship as `account`, one of the two, sees it.
    fn seen_by(&self, account: &AccountKeys) -> Friendship {
        let ours = account.identity_public_key();
        let [alice, bob] = [&self.alice, &self.bob].map(AccountKeys::identity_public_key);
        Friendship::new(&ours, if ours == alice { &bob } else { &alice })
    }

    fn write(&self, account: &AccountKeys, record: &FriendRecord) -> FriendEntry {
        self.write_at(&self.place, account, record)
    }

    fn write_at(
        &self,
        place: &FriendshipPlace,
        account: &AccountKeys,
        record: &FriendRecord,
    ) -> FriendEntry {
        entry(seal_friend_record(&self.seen_by(account), place, account, record).expect("seals"))
    }

    /// `genuine`, a record of `account`'s at the friendship's place, sealed
    /// again at `to` as a device of either account's could.
    fn moved(
        &self,
        genuine: &FriendEntry,
        to: &FriendshipPlace,
        account: &AccountKeys,
        record: &FriendRecord,
    ) -> FriendEntry {
        let slot = self.write_at(to, account, record).key;
        sealed_at(to, &slot, &self.plaintext(genuine))
    }

    /// What Alice reads at `place`.
    fn read_at(
        &self,
        place: &FriendshipPlace,
        entries: impl IntoIterator<Item = FriendEntry>,
    ) -> FriendshipRead {
        read_friendship(
            &self.seen_by(&self.alice),
            place,
            &BTreeSet::new(),
            [],
            entries,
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
            &self.place,
            &hers.iter().map(|device| device.device_id()).collect(),
            kept.iter().cloned(),
            entries,
        )
    }

    /// `plaintext` sealed as either account's devices could, at `entry_key`.
    fn forge(&self, entry_key: &[u8], plaintext: &[u8]) -> FriendEntry {
        sealed_at(&self.place, entry_key, plaintext)
    }

    fn plaintext(&self, entry: &FriendEntry) -> Vec<u8> {
        (self.place.key)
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
        &friends.place,
        &BTreeSet::new(),
        [],
        entries,
    );
    assert_eq!((bobs.ours, bobs.theirs), (read.theirs, read.ours));
    assert_eq!((bobs.kept, bobs.wanted), (read.kept, read.wanted));
}

/// Bob's devices and name, and Alice's device, as Alice's reads see them.
fn both_sides(friends: &Friends) -> Vec<FriendEntry> {
    let (mac, own) = (device(&friends.bob), device(&friends.alice));
    vec![
        friends.write(&friends.bob, &list(0, &[&mac])),
        friends.write(&friends.bob, &FriendRecord::Enrolment(Box::new(mac))),
        friends.write(&friends.bob, &profile(0, "Bob")),
        friends.write(&friends.alice, &list(0, &[&own])),
        friends.write(&friends.alice, &FriendRecord::Enrolment(Box::new(own))),
    ]
}

/// A read whose signatures were found good by earlier reads is the read
/// made without them, every time.
#[test]
fn a_read_with_remembered_signatures_is_the_read_without() {
    let friends = Friends::new();
    let entries = both_sides(&friends);
    let fresh = friends.read(entries.clone());
    assert_eq!(reasons(&fresh), []);
    let mut memory = VerifiedOnce::default();
    for _ in 0..2 {
        assert_eq!(memory.scope(|| friends.read(entries.clone())), fresh);
    }
    assert!(!memory.is_empty());
}

/// Records found good in Alice's friendship with Bob count for nothing in
/// her friendship with Carol, under the same memory: the other account's
/// identity key is what each is checked under.
#[test]
fn records_remembered_in_one_friendship_dont_count_in_another() {
    let friends = Friends::new();
    let entries = both_sides(&friends);
    let (carol, _) = AccountKeys::generate().expect("rng");
    let with_carol = || {
        read_friendship(
            &Friendship::new(
                &friends.alice.identity_public_key(),
                &carol.identity_public_key(),
            ),
            &friends.place,
            &BTreeSet::new(),
            [],
            entries.clone(),
        )
    };
    let fresh = with_carol();
    let refused = reasons(&fresh);
    assert_eq!(
        refused,
        vec![FriendRefused::NotSigned; refused.len().max(1)]
    );
    assert_eq!(fresh.theirs, FriendSide::default());
    let mut memory = VerifiedOnce::default();
    memory.scope(|| friends.read(entries.clone()));
    assert_eq!(memory.scope(with_carol), fresh);
}

#[test]
fn a_record_counts_only_in_its_own_friendship_and_document() {
    let friends = Friends::new();
    let genuine = friends.write(&friends.bob, &profile(0, "Bob"));

    // Another friendship between the same accounts, even under one key.
    let another = FriendshipPlace {
        friendship_id: [0x2d; FRIENDSHIP_ID_BYTES],
        ..friends.place.clone()
    };
    let sealed = friends.write_at(&another, &friends.bob, &profile(9, "Mallory"));
    assert_eq!(reasons(&friends.read([sealed])), [FriendRefused::NotSigned]);

    // Another document, another entry, another key.
    let next = FriendshipPlace {
        doc_id: NEXT_DOC,
        ..friends.place.clone()
    };
    let elsewhere = friends.write_at(&next, &friends.bob, &profile(0, "Bob"));
    let mut moved = genuine.clone();
    moved.key[0] ^= 1;
    let stranger = Friends::new();
    for bad in [
        elsewhere,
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
    let hers = Friendship::new(
        &carol.identity_public_key(),
        &friends.alice.identity_public_key(),
    );
    let sealed =
        seal_friend_record(&hers, &friends.place, &carol, &FriendRecord::Ended).expect("seals");
    assert_eq!(
        reasons(&friends.read([entry(sealed)])),
        [FriendRefused::NotSigned]
    );

    // Nor is anything sealed in another account's name to begin with.
    assert_eq!(
        seal_friend_record(
            &friends.seen_by(&friends.bob),
            &friends.place,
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
/// replaces it. And it can sign a link giving this document another key or
/// epoch, and seal the friend's genuine records again for that: a device the
/// link leads there must read none of them.
#[test]
fn a_genuine_record_moved_to_another_place_doesnt_count() {
    let friends = Friends::new();
    let here = &friends.place;
    let elsewhere = [
        (
            "key",
            FriendshipPlace {
                key: FriendshipKey::generate().expect("rng"),
                ..here.clone()
            },
        ),
        (
            "epoch",
            FriendshipPlace {
                epoch: 1,
                ..here.clone()
            },
        ),
        (
            "document",
            FriendshipPlace {
                doc_id: NEXT_DOC,
                ..here.clone()
            },
        ),
        (
            "all three",
            FriendshipPlace {
                epoch: 1,
                doc_id: NEXT_DOC,
                ..first_place()
            },
        ),
    ];
    let his = device(&friends.bob);
    let enrolment = FriendRecord::Enrolment(Box::new(his.clone()));
    let signed = [
        list(u64::MAX, &[&his]),
        profile(u64::MAX, "Bob"),
        FriendRecord::Ended,
    ];
    for (what, there) in &elsewhere {
        let moved = |record: &FriendRecord| {
            let genuine = friends.write(&friends.bob, record);
            assert_eq!(reasons(&friends.read([genuine.clone()])), []);
            friends.moved(&genuine, there, &friends.bob, record)
        };
        for record in &signed {
            let read = friends.read_at(there, [moved(record)]);
            assert_eq!(
                reasons(&read),
                [FriendRefused::NotSigned],
                "another {what}: {record:?}"
            );
            assert_eq!((read.theirs, read.kept), (FriendSide::default(), vec![]));
        }

        // Nor all together, his enrolment with them, which is as good there
        // but says nothing without a list.
        let all: Vec<_> = signed.iter().chain([&enrolment]).map(moved).collect();
        let read = friends.read_at(there, all.clone());
        assert_eq!(reasons(&read), [FriendRefused::NotSigned; 3], "{what}");
        assert_eq!((read.theirs, read.kept), (FriendSide::default(), vec![]));

        // Among records signed for that place, only those count.
        let current = device(&friends.bob);
        let genuine_there = [
            list(0, &[&current]),
            FriendRecord::Enrolment(Box::new(current.clone())),
            profile(0, "Robert"),
        ]
        .map(|record| friends.write_at(there, &friends.bob, &record));
        let read = friends.read_at(there, all.into_iter().chain(genuine_there));
        assert_eq!(reasons(&read), [FriendRefused::NotSigned; 3], "{what}");
        assert_eq!(read.theirs.devices, [current]);
        assert_eq!(read.theirs.name.as_deref(), Some("Robert"));
        assert!(!read.theirs.ended);
        assert_eq!(read.theirs.next_devices_counter(), Some(1));
    }
}

/// The fields a signature covers, set out here by hand. A record of an older
/// version isn't read: version 1, whose signature didn't cover the place's
/// fingerprint, and version 2, which was signed with Ed25519 alone. A
/// signature made as either made it counts under no version.
#[test]
fn a_signature_covers_the_place_and_an_older_one_doesnt_count() {
    let friends = Friends::new();
    let bobs = friends.seen_by(&friends.bob);
    let [bob_id, alice_id] = [Side::Ours, Side::Theirs].map(|side| bobs.account_id(side));
    let record = profile(0, "Bob");
    let body = record.body().expect("canonical");
    let kind = Kind::Profile.wire();
    let slot = friends.write(&friends.bob, &record).key;
    let fingerprint = friends.place.fingerprint().0;
    let signed = |version: u8, signed_version: u8, place: &[&[u8]]| {
        let head = [signed_version, kind];
        let fields: Vec<&[u8]> = [&head[..]]
            .into_iter()
            .chain(place.iter().copied())
            .chain([&bob_id.as_bytes()[..], alice_id.as_bytes(), &body])
            .collect();
        let signature = (friends.bob).sign_statement(SignedStatement::FriendshipRecord, &fields);
        let bytes = [
            &[version, kind],
            &bob_id.as_bytes()[..],
            &body,
            &signature[..],
        ]
        .concat();
        friends.read([friends.forge(&slot, &bytes)])
    };
    let current = super::RECORD_VERSION;
    let read = signed(current, current, &[&ID, &DOC, &fingerprint]);
    assert_eq!(read.theirs.name.as_deref(), Some("Bob"));
    assert_eq!(
        reasons(&signed(1, 1, &[&ID, &DOC])),
        [FriendRefused::Malformed]
    );
    assert_eq!(
        reasons(&signed(2, 2, &[&ID, &DOC, &fingerprint])),
        [FriendRefused::Malformed]
    );
    assert_eq!(
        reasons(&signed(current, 2, &[&ID, &DOC, &fingerprint])),
        [FriendRefused::NotSigned]
    );
    for signed_version in [1, 2, current] {
        let read = signed(current, signed_version, &[&ID, &DOC]);
        assert_eq!(reasons(&read), [FriendRefused::NotSigned]);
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
                    &friends.place,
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
