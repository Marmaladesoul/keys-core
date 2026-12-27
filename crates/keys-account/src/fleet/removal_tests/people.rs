//! Tests of what a removal carries of the People index.

use keys_pairing::hybrid::{KeyId, KeyRole};
use keys_pairing::{FriendshipKey, Invite, PairingAddress};
use zeroize::Zeroizing;

use super::*;
use crate::friendship::FriendshipPlace;

const MUM: PersonId = [0x71; PERSON_ID_BYTES];
const DAD: PersonId = [0x72; PERSON_ID_BYTES];
const EVE: PersonId = [0x73; PERSON_ID_BYTES];

/// `device`'s invite to `person`.
fn issued(w: &World, device: &Device, person: PersonId) -> FleetRecord {
    FleetRecord::IssuedInvite(IssuedInvite {
        person_id: person,
        invite: Invite {
            inviter_identity: KeyId::of_signing_key(KeyRole::AccountIdentity, &w.identity()),
            address: PairingAddress::new(device.enrolment.endpoint_id(), None).expect("address"),
            invite_id: [person[0]; 16],
            expires_at: 1,
            inviter_name: String::new(),
        },
        opened_by: None,
    })
}

/// What a verification of the friend numbered `friend` gave.
pub(super) fn verified(friend: u8) -> Verified {
    let (theirs, _) = AccountKeys::generate().expect("rng");
    Verified {
        keys: theirs.public_keys(),
        salt: [friend; PERSON_SALT_BYTES],
        invited_as: [friend; PERSON_ID_BYTES],
        at: 1,
    }
}

/// `device`'s pin of what `verified` says.
pub(super) fn pin(w: &World, device: &Device, verified: &Verified) -> FleetRecord {
    let device = device.keys.sync_keys();
    FleetRecord::PersonPin(
        PersonPin::sign(&w.account, device, verified.clone()).expect("usable keys"),
    )
}

/// `device`'s link to the friendship with `person`.
pub(super) fn link(w: &World, device: &Device, person: PersonId) -> FleetRecord {
    let place = FriendshipPlace {
        friendship_id: [person[0]; 16],
        epoch: 0,
        doc_id: [0x0d; 32],
        key: FriendshipKey::generate().expect("rng"),
        ticket: Zeroizing::new(b"ticket".to_vec()),
    };
    let device = device.keys.sync_keys();
    FleetRecord::FriendshipLink(
        FriendshipLink::sign(&w.account, device, &person, place).expect("a ticket"),
    )
}

fn retired(w: &World, person: PersonId) -> FleetRecord {
    FleetRecord::PersonRetired(PersonRetired::sign(&w.account, &person))
}

/// The account's removal of `person`, ending the word of `devices` on them.
fn removed(w: &World, person: PersonId, devices: &[&Device]) -> FleetRecord {
    let word_of = devices.iter().map(|device| device.id()).collect();
    let [removal] = PersonRemoved::sign(&w.account, &person, &word_of)
        .try_into()
        .expect("one record");
    FleetRecord::PersonRemoved(removal)
}

/// What Alice writes to the new document as she removes Carol from the old.
fn alice_removes_carol(w: &World, old: &[FleetEntry]) -> Vec<FleetRecord> {
    plan_removal(
        &w.read_old(old).view,
        0,
        &w.carol.id(),
        &w.remover(),
        &w.new_fleet(),
        &[w.rekeyed_shared()],
        &[],
        write_access,
    )
    .expect("plans")
    .new_doc
}

/// The end of an invite goes into the new document only while another device
/// that remains has an entry of its own about that Person, which it could bring
/// there before it has read the end. The new document has no such entry, so
/// the next removal has nothing to take over.
#[test]
fn the_end_of_an_invite_goes_over_only_while_another_device_names_them() {
    let w = World::new();
    let mut old = w.before();
    for (writer, record) in [
        // Bob's own invite, cancelled by Alice.
        (&w.bob, issued(&w, &w.bob, MUM)),
        (&w.alice, retired(&w, MUM)),
        // Only the remover's.
        (&w.alice, issued(&w, &w.alice, DAD)),
        (&w.alice, retired(&w, DAD)),
        // Only the removed device's.
        (&w.carol, issued(&w, &w.carol, EVE)),
        (&w.bob, retired(&w, EVE)),
    ] {
        old.push(w.old(writer, &record));
    }
    let planned = alice_removes_carol(&w, &old);
    let ends: Vec<&FleetRecord> = planned.iter().filter(|record| is_an_end(record)).collect();
    assert_eq!(ends, [&retired(&w, MUM)]);

    let mut new: Vec<FleetEntry> = planned.iter().map(|r| w.new_doc(&w.alice, r)).collect();
    let carried = carry_over(
        &w.read_old(&old).view,
        &w.read_new(&new).view,
        &w.bob.enrolment,
    );
    new.extend(carried.iter().map(|r| w.new_doc(&w.bob, r)));
    let people = w.read_new(&new).view.people;
    assert_eq!(people.people, []);
    assert!(!people.may_come_back(&MUM, |_| true));
}

/// A device that hadn't read the end of a Person as it followed brings its
/// own word on them along, and the end is there to meet it.
#[test]
fn a_person_ended_before_a_device_read_so_stays_ended_past_a_removal() {
    let w = World::new();
    let mut old = w.before();
    old.push(w.old(&w.bob, &issued(&w, &w.bob, MUM)));
    let as_bob_read_it = w.read_old(&old).view;
    old.push(w.old(&w.alice, &retired(&w, MUM)));
    let mut new: Vec<FleetEntry> = alice_removes_carol(&w, &old)
        .iter()
        .map(|r| w.new_doc(&w.alice, r))
        .collect();
    let carried = carry_over(&as_bob_read_it, &w.read_new(&new).view, &w.bob.enrolment);
    assert!(carried.contains(&issued(&w, &w.bob, MUM)));
    new.extend(carried.iter().map(|r| w.new_doc(&w.bob, r)));
    assert_eq!(w.read_new(&new).view.people.people, []);
}

/// What the account has of `person` in `entries` of the new document.
fn in_new(w: &World, new: &[FleetEntry], person: &PersonId) -> FleetPerson {
    let people = w.read_new(new).view.people;
    people.person(person).expect("one of the People").clone()
}

/// Past a removal of the device that verified them, a Person another device
/// verified stays connected, and one nobody else did is to be verified again,
/// under the same name.
#[test]
fn a_removed_devices_word_on_people_goes_with_it() {
    let w = World::new();
    let (only_carol, both) = (verified(1), verified(2));
    let mut old = w.before();
    for (device, verified) in [(&w.carol, &only_carol), (&w.carol, &both), (&w.bob, &both)] {
        old.push(w.old(&w.bob, &pin(&w, device, verified)));
        old.push(w.old(&w.bob, &link(&w, device, verified.person_id())));
    }
    let named = FleetRecord::PersonName(PersonName {
        person_id: only_carol.person_id(),
        name: "Dave".to_owned(),
    });
    old.push(w.old(&w.bob, &named));
    let new: Vec<FleetEntry> = alice_removes_carol(&w, &old)
        .iter()
        .map(|r| w.new_doc(&w.alice, r))
        .collect();

    let dave = in_new(&w, &new, &only_carol.person_id());
    assert!(matches!(&dave.state, PersonState::VerifyAgain(pin)
        if pin.keys() == &only_carol.keys));
    assert_eq!(dave.name.as_deref(), Some("Dave"));
    assert_eq!(dave.friendship, None);

    let friend = in_new(&w, &new, &both.person_id());
    assert!(matches!(&friend.state, PersonState::Connected(pin)
        if pin.verified_by() == w.bob.id()));
    assert_eq!(
        friend.friendship.as_ref().map(FriendshipLink::linked_by),
        Some(w.bob.id())
    );
}

/// The device whose link counted is removed: the Person is as verified as
/// the devices left say, and the link it made counts for nothing.
#[test]
fn a_friendship_only_the_removed_device_linked_has_no_link_that_counts() {
    let w = World::new();
    let friend = verified(1);
    let mut old = w.before();
    old.push(w.old(&w.bob, &pin(&w, &w.bob, &friend)));
    old.push(w.old(&w.carol, &link(&w, &w.carol, friend.person_id())));
    let new: Vec<FleetEntry> = alice_removes_carol(&w, &old)
        .iter()
        .map(|r| w.new_doc(&w.alice, r))
        .collect();
    let person = in_new(&w, &new, &friend.person_id());
    assert!(matches!(&person.state, PersonState::Connected(pin)
        if pin.verified_by() == w.bob.id()));
    assert_eq!(person.friendship, None);
    assert_eq!(
        person.left_link.as_ref().map(FriendshipLink::linked_by),
        Some(w.carol.id())
    );
}

/// A device brings its own pins and links to a document whose maker hadn't
/// read them, of someone removed there too, who stays removed.
#[test]
fn a_device_brings_its_own_word_on_people() {
    let w = World::new();
    let (friend, gone) = (verified(1), verified(2));
    let old = w.before();
    let mut new: Vec<FleetEntry> = alice_removes_carol(&w, &old)
        .iter()
        .map(|r| w.new_doc(&w.alice, r))
        .collect();
    new.push(w.new_doc(&w.alice, &removed(&w, gone.person_id(), &[&w.bob])));
    let mut as_bob_reads_it = old;
    let word = [
        pin(&w, &w.bob, &friend),
        link(&w, &w.bob, friend.person_id()),
    ];
    let of_the_gone = pin(&w, &w.bob, &gone);
    let of_carols = pin(&w, &w.carol, &verified(3));
    for record in word.iter().chain([&of_the_gone, &of_carols]) {
        as_bob_reads_it.push(w.old(&w.bob, record));
    }
    let of_people = |new: &[FleetEntry]| {
        let at_old = w.read_old(&as_bob_reads_it).view;
        let mut carried = carry_over(&at_old, &w.read_new(new).view, &w.bob.enrolment);
        carried.retain(|record| {
            matches!(
                record,
                FleetRecord::PersonPin(_) | FleetRecord::FriendshipLink(_)
            )
        });
        carried
    };
    let carried = of_people(&new);
    assert_eq!(carried.len(), word.len() + 1);
    assert!((word.iter().chain([&of_the_gone])).all(|record| carried.contains(record)));
    new.extend(carried.iter().map(|r| w.new_doc(&w.bob, r)));
    let person = in_new(&w, &new, &friend.person_id());
    assert!(matches!(person.state, PersonState::Connected(_)));
    assert!(person.friendship.is_some());
    let people = w.read_new(&new).view.people;
    assert!(people.is_removed(&gone.person_id()) && people.person(&gone.person_id()).is_none());
    assert_eq!(
        of_people(&new),
        [of_the_gone],
        "what counts is brought once"
    );
}

/// The end of an invite or of somebody verified.
fn is_an_end(record: &FleetRecord) -> bool {
    matches!(
        record,
        FleetRecord::PersonRetired(_) | FleetRecord::PersonRemoved(_)
    )
}

/// A removal goes along while a device whose word it ends remains, the one
/// making the move included, whoever wrote that word and whether or not the
/// document has it. It names only those that remain, and none is left once
/// they have gone.
#[test]
fn a_removal_of_a_person_goes_along_while_a_device_that_verified_them_remains() {
    let w = World::new();
    let [by_bob, by_alice, by_carol, linked, named] = [1, 2, 3, 4, 5].map(verified);
    let mut old = w.before();
    for record in vec![
        pin(&w, &w.bob, &by_bob),
        pin(&w, &w.carol, &by_bob),
        pin(&w, &w.alice, &by_alice),
        pin(&w, &w.carol, &by_carol),
        link(&w, &w.bob, linked.person_id()),
        // Removals that named only whom their writer had read of.
        removed(&w, by_bob.person_id(), &[&w.carol]),
        removed(&w, by_alice.person_id(), &[]),
        removed(&w, by_carol.person_id(), &[&w.carol]),
        removed(&w, linked.person_id(), &[&w.bob]),
        // Of somebody whose pin this document never had.
        removed(&w, named.person_id(), &[&w.bob, &w.carol]),
    ] {
        old.push(w.old(&w.alice, &record));
    }
    let planned = alice_removes_carol(&w, &old);
    let ends: Vec<&FleetRecord> = planned.iter().filter(|r| is_an_end(r)).collect();
    let mut expected = [
        removed(&w, by_bob.person_id(), &[&w.bob]),
        removed(&w, by_alice.person_id(), &[&w.alice]),
        removed(&w, linked.person_id(), &[&w.bob]),
        removed(&w, named.person_id(), &[&w.bob]),
    ];
    expected.sort_by_cached_key(FleetRecord::slot);
    assert_eq!(ends, expected.iter().collect::<Vec<_>>());
}

/// What Alice writes as she removes `device` from the new document, to a third
/// one under `key`.
fn alice_moves_on(
    w: &World,
    new: &[FleetEntry],
    device: &Device,
    key: &FleetKey,
) -> Vec<FleetRecord> {
    let third = NewFleet {
        key,
        doc_id: THIRD_DOC,
        ticket: THIRD_FLEET_TICKET,
    };
    let old = w.read_new(new).view;
    let remover = w.remover();
    plan_removal(
        &old,
        1,
        &device.id(),
        &remover,
        &third,
        &[],
        &[],
        write_access,
    )
    .expect("plans")
    .new_doc
}

/// Somebody removed stays so however many moves later their pin and link turn
/// up, for as long as the device that signed those remains: whether it brings
/// them itself, following from a document where it hadn't read the end, or
/// any current device writes them again.
#[test]
fn what_a_device_signed_of_somebody_removed_never_counts_again() {
    let w = World::new();
    let dave = Device::new(&w.account);
    let friend = verified(1);
    let person = friend.person_id();
    let word = [pin(&w, &w.bob, &friend), link(&w, &w.bob, person)];
    let mut old = w.before();
    old.push(w.old(&dave, &FleetRecord::Enrolment(dave.enrolment.clone())));
    old.extend(word.iter().map(|record| w.old(&w.bob, record)));
    let as_bob_read_it = w.read_old(&old).view;
    assert_eq!(as_bob_read_it.word_on(&person), [w.bob.id()].into());
    old.push(w.old(&w.alice, &removed(&w, person, &[&w.bob])));
    let new: Vec<FleetEntry> = alice_removes_carol(&w, &old)
        .iter()
        .map(|r| w.new_doc(&w.alice, r))
        .collect();

    // Alice moves the account again before Bob has followed.
    let third_key = FleetKey::generate().expect("rng");
    let third = alice_moves_on(&w, &new, &dave, &third_key);
    let write =
        |writer: &Device, record: &FleetRecord| w.write(&third_key, &THIRD_DOC, writer, record);
    let read = |entries: &[FleetEntry]| {
        let entries = entries.to_vec();
        read_fleet(&w.anchor(), &third_key, &THIRD_DOC, Vec::new(), entries).view
    };
    let third: Vec<FleetEntry> = third.iter().map(|r| write(&w.alice, r)).collect();

    let carried = carry_over(&as_bob_read_it, &read(&third), &w.bob.enrolment);
    let brought: Vec<FleetEntry> = carried.iter().map(|r| write(&w.bob, r)).collect();
    let copied: Vec<FleetEntry> = word.iter().map(|r| write(&w.alice, r)).collect();
    for more in [brought, copied] {
        let people = read(&[third.clone(), more].concat()).people;
        assert!(people.is_removed(&person));
        assert_eq!(people.people, []);
    }
}

/// A removal names only the devices whose word on the Person had been read.
/// One whose word hadn't been brings it as it follows, and the next move names
/// that device.
#[test]
fn a_removal_comes_to_name_a_device_whose_word_was_read_late() {
    let w = World::new();
    let dave = Device::new(&w.account);
    let friend = verified(1);
    let person = friend.person_id();
    let mut old = w.before();
    old.push(w.old(&dave, &FleetRecord::Enrolment(dave.enrolment.clone())));
    old.push(w.old(&dave, &pin(&w, &dave, &friend)));
    let mut as_bob_reads_it = old.clone();
    as_bob_reads_it.push(w.old(&w.bob, &pin(&w, &w.bob, &friend)));
    old.push(w.old(&w.alice, &removed(&w, person, &[&dave])));
    let mut new: Vec<FleetEntry> = alice_removes_carol(&w, &old)
        .iter()
        .map(|r| w.new_doc(&w.alice, r))
        .collect();

    let at_old = w.read_old(&as_bob_reads_it).view;
    let carried = carry_over(&at_old, &w.read_new(&new).view, &w.bob.enrolment);
    new.extend(carried.iter().map(|r| w.new_doc(&w.bob, r)));
    assert!(w.read_new(&new).view.people.person(&person).is_none());

    let third_key = FleetKey::generate().expect("rng");
    let third = alice_moves_on(&w, &new, &dave, &third_key);
    let ends: Vec<&FleetRecord> = third.iter().filter(|record| is_an_end(record)).collect();
    assert_eq!(ends, [&removed(&w, person, &[&w.bob])]);
}

/// A device that has the new document but hadn't read the end of somebody in
/// the old one brings its word on them, and the end is there to meet it,
/// whoever had copied that word.
#[test]
fn a_removed_person_stays_so_whoever_copied_their_pin() {
    let w = World::new();
    let (pinned, linked) = (verified(1), verified(2).person_id());
    let mut old = w.before();
    for record in [pin(&w, &w.bob, &pinned), link(&w, &w.bob, linked)] {
        old.push(w.old(&w.alice, &record));
    }
    let as_bob_read_it = w.read_old(&old).view;
    let gone = [pinned.person_id(), linked];
    for person in gone {
        old.push(w.old(&w.alice, &removed(&w, person, &[&w.bob])));
    }
    let mut new: Vec<FleetEntry> = alice_removes_carol(&w, &old)
        .iter()
        .map(|r| w.new_doc(&w.alice, r))
        .collect();
    // Bob has only some of the new document, and none of the ends.
    let partial: Vec<FleetEntry> = (alice_removes_carol(&w, &old).iter())
        .filter(|record| !is_an_end(record))
        .map(|r| w.new_doc(&w.alice, r))
        .collect();
    let carried = carry_over(
        &as_bob_read_it,
        &w.read_new(&partial).view,
        &w.bob.enrolment,
    );
    let word = |record: &&FleetRecord| {
        matches!(
            record,
            FleetRecord::PersonPin(_) | FleetRecord::FriendshipLink(_)
        )
    };
    assert_eq!(carried.iter().filter(word).count(), gone.len());
    new.extend(carried.iter().map(|r| w.new_doc(&w.bob, r)));
    let people = w.read_new(&new).view.people;
    assert!(gone.iter().all(|person| people.is_removed(person)));
    assert_eq!(people.people, []);
}

/// A device that ended somebody before it heard of the move brings the end,
/// so they are gone from the new document too. It brings no end only another
/// device wrote, nor one of somebody the new document hasn't got.
#[test]
fn a_device_brings_the_ends_it_wrote() {
    let w = World::new();
    let (friend, other) = (verified(1), verified(2));
    let mut old = w.before();
    for record in [
        pin(&w, &w.alice, &friend),
        pin(&w, &w.alice, &other),
        issued(&w, &w.alice, MUM),
    ] {
        old.push(w.old(&w.alice, &record));
    }
    let mut new: Vec<FleetEntry> = alice_removes_carol(&w, &old)
        .iter()
        .map(|r| w.new_doc(&w.alice, r))
        .collect();
    // The remover brings its own invites, as any device does.
    let own = carry_over(
        &w.read_old(&old).view,
        &w.read_new(&new).view,
        &w.alice.enrolment,
    );
    new.extend(own.iter().map(|r| w.new_doc(&w.alice, r)));
    let bobs = [
        removed(&w, friend.person_id(), &[&w.alice]),
        retired(&w, MUM),
    ];
    for (writer, record) in [
        (&w.bob, &bobs[0]),
        (&w.bob, &bobs[1]),
        (&w.bob, &retired(&w, DAD)),
        (&w.carol, &removed(&w, other.person_id(), &[&w.alice])),
    ] {
        old.push(w.old(writer, record));
    }
    let of_ends = |new: &[FleetEntry]| {
        let at_new = w.read_new(new).view;
        let mut carried = carry_over(&w.read_old(&old).view, &at_new, &w.bob.enrolment);
        carried.retain(is_an_end);
        carried
    };
    let carried = of_ends(&new);
    assert_eq!(carried.len(), bobs.len());
    assert!(bobs.iter().all(|end| carried.contains(end)));
    new.extend(carried.iter().map(|r| w.new_doc(&w.bob, r)));
    let people = w.read_new(&new).view.people.people;
    let left: Vec<PersonId> = people.iter().map(|person| person.person_id).collect();
    assert_eq!(left, [other.person_id()]);
    assert_eq!(of_ends(&new), [], "nothing is brought twice");
}

/// Whoever a device verified arrives under the name they had, unless the new
/// document has one for them.
#[test]
fn a_device_brings_the_names_of_those_it_verified() {
    let w = World::new();
    let friend = verified(1);
    let named = |name: &str| {
        FleetRecord::PersonName(PersonName {
            person_id: friend.person_id(),
            name: name.to_owned(),
        })
    };
    let old = w.before();
    let mut new: Vec<FleetEntry> = alice_removes_carol(&w, &old)
        .iter()
        .map(|r| w.new_doc(&w.alice, r))
        .collect();
    let mut as_bob_reads_it = old;
    as_bob_reads_it.push(w.old(&w.bob, &pin(&w, &w.bob, &friend)));
    as_bob_reads_it.push(w.old(&w.bob, &named("Dave")));
    let bob_brings = |new: &[FleetEntry]| {
        let at_new = w.read_new(new).view;
        carry_over(
            &w.read_old(&as_bob_reads_it).view,
            &at_new,
            &w.bob.enrolment,
        )
    };
    assert!(bob_brings(&new).contains(&named("Dave")));
    // Read there by a device that named him meanwhile.
    new.push(w.new_doc(&w.bob, &pin(&w, &w.bob, &friend)));
    new.push(w.new_doc(&w.alice, &named("David")));
    let carried = bob_brings(&new);
    assert!(!carried.contains(&named("Dave")));
    new.extend(carried.iter().map(|r| w.new_doc(&w.bob, r)));
    let person = in_new(&w, &new, &friend.person_id());
    assert_eq!(person.name.as_deref(), Some("David"));
}
