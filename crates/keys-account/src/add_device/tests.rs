use std::sync::Arc;

use keys_pairing::hybrid::KEM_PUBLIC_BYTES;
use keys_pairing::keys::PUBLIC_KEY_BYTES;
use keys_pairing::{
    AccountKeys, Clock, Credentials, DeviceKeys, DeviceSyncKeys, DisplaySheet, DisplayStatus,
    ManualClock, Outcome, RecoverySecret, TypeSheet,
};

use super::*;
use crate::test_support::{kat_account, stored, usable_ed25519};

const TICKET: &[u8] = b"docaaacb3ticketforthefleetdocument";

/// Two devices that have just verified a device pairing.
struct Paired {
    display: VerifiedSession,
    display_endpoint: EndpointId,
    typing: VerifiedSession,
    typing_endpoint: EndpointId,
}

/// Runs a device pairing to completion. Endpoint ids are usable Ed25519
/// keys, as a transport's are, so they can be enrolled.
fn paired() -> Paired {
    let display_endpoint = usable_ed25519();
    let typing_endpoint = usable_ed25519();
    let clock = Arc::new(ManualClock::default());
    let mut display = DisplaySheet::open(
        Credentials::Device,
        display_endpoint,
        clock.clone() as Arc<dyn Clock>,
    )
    .unwrap();
    let mut typing = TypeSheet::open(
        Credentials::Device,
        typing_endpoint,
        display_endpoint,
        clock as Arc<dyn Clock>,
    );
    let DisplayStatus::ShowingCode { code, .. } = display.status().unwrap() else {
        panic!("a fresh sheet shows a code");
    };
    let hello = typing.submit_code(code).unwrap();
    let share = display
        .handle(typing_endpoint, &hello)
        .unwrap()
        .reply
        .unwrap();
    let reply = typing.handle(display_endpoint, &share).reply.unwrap();
    let confirm = display.handle(typing_endpoint, &reply).unwrap();
    let Outcome::Verified(display_session) = confirm.outcome else {
        panic!("the displaying side verifies");
    };
    let Outcome::Verified(typing_session) = typing
        .handle(display_endpoint, &confirm.reply.unwrap())
        .outcome
    else {
        panic!("the typing side verifies");
    };
    Paired {
        display: *display_session,
        display_endpoint,
        typing: *typing_session,
        typing_endpoint,
    }
}

struct Trusted {
    account: AccountKeys,
    fleet_key: FleetKey,
    backup: BackupKeyRecord,
    device: New,
}

impl Trusted {
    /// This device's own enrolment, pairing from `endpoint_id`.
    fn own(&self, endpoint_id: EndpointId) -> DeviceEnrolment {
        self.device.enrolled(&self.account, endpoint_id)
    }
}

fn trusted() -> Trusted {
    let (account, recovery) = AccountKeys::generate().unwrap();
    Trusted {
        backup: BackupKeyRecord::set_up(&recovery, &account, None).unwrap(),
        account,
        fleet_key: FleetKey::generate().unwrap(),
        device: new_device(),
    }
}

struct New {
    device: DeviceKeys,
    keys: DevicePublicKeys,
    author: [u8; PUBLIC_KEY_BYTES],
}

fn new_device() -> New {
    let device = DeviceKeys::generate().unwrap();
    New {
        keys: device.public_keys(),
        device,
        author: usable_ed25519(),
    }
}

impl New {
    fn this_device(&self, endpoint_id: EndpointId) -> ThisDevice {
        ThisDevice {
            keys: self.keys.clone(),
            endpoint_id,
            author_id: self.author,
        }
    }

    fn enrolled(&self, account: &AccountKeys, endpoint_id: EndpointId) -> DeviceEnrolment {
        let request = EnrolmentRequest::sign(&self.device, endpoint_id, self.author);
        DeviceEnrolment::sign(account, &request).unwrap()
    }

    fn id(&self) -> DeviceId {
        self.keys.device_id()
    }
}

/// [`open_other_device`] where a new device is what's expected, by a side
/// that takes no enrolment from the other: the identity it would check one
/// against is of no account here.
fn open_device_keys(
    session: &mut VerifiedSession,
    sender: EndpointId,
    frame: &[u8],
) -> Result<NewDevice, AddDeviceError> {
    let nobody = [0; SIGNING_PUBLIC_KEY_BYTES];
    match open_other_device(session, sender, frame, &nobody)? {
        OtherDevice::New(new_device) => Ok(*new_device),
        other => panic!("not a new device: {other:?}"),
    }
}

fn assert_bundle_is(bundle: &PairingBundle, trusted: &Trusted, this: &ThisDevice) {
    assert_eq!(bundle.added_by, trusted.device.id());
    assert_eq!(bundle.account.public_keys(), trusted.account.public_keys());
    assert_eq!(*bundle.account.to_stored(), *trusted.account.to_stored());
    assert_eq!(
        *bundle.fleet_key.to_stored(),
        *trusted.fleet_key.to_stored()
    );
    assert_eq!(bundle.fleet_ticket.as_slice(), TICKET);
    assert_eq!(*bundle.enrolment.device_keys(), this.keys);
    assert_eq!(bundle.enrolment.endpoint_id(), this.endpoint_id);
    assert_eq!(bundle.enrolment.author_id(), this.author_id);
}

#[test]
fn a_new_device_that_types_is_enrolled_and_installs_the_bundle() {
    let Paired {
        display: mut trusted_session,
        display_endpoint: trusted_endpoint,
        typing: mut new_session,
        typing_endpoint: new_endpoint,
    } = paired();
    let trusted = trusted();
    let new = new_device();

    let keys_frame =
        send_device_keys(&mut new_session, &new.device, &new_endpoint, &new.author).unwrap();
    let opened = open_device_keys(&mut trusted_session, new_endpoint, &keys_frame).unwrap();
    assert_eq!(*opened.keys(), new.keys);
    assert_eq!(opened.author_id(), new.author);
    assert_eq!(opened.endpoint_id(), new_endpoint);

    let (enrolment, bundle_frame) = send_bundle(
        &mut trusted_session,
        &trusted.account,
        &trusted.fleet_key,
        TICKET,
        Some(&trusted.backup),
        &trusted.own(trusted_endpoint),
        opened,
    )
    .unwrap();
    let this = new.this_device(new_endpoint);
    let bundle = open_bundle(&mut new_session, trusted_endpoint, &bundle_frame, &this).unwrap();
    assert_bundle_is(&bundle, &trusted, &this);
    assert_eq!(bundle.backup_key, Some(trusted.backup));
    assert_eq!(bundle.enrolment, enrolment);
    // What the trusted device writes into the fleet document opens against
    // the account.
    assert_eq!(
        DeviceEnrolment::open(
            &enrolment.to_bytes(),
            &trusted.account.identity_public_key()
        ),
        Ok(enrolment)
    );
}

#[test]
fn with_the_direction_flipped_the_trusted_device_opens_and_the_flow_is_the_same() {
    let Paired {
        display: mut new_session,
        display_endpoint: new_endpoint,
        typing: mut trusted_session,
        typing_endpoint: trusted_endpoint,
    } = paired();
    let trusted = trusted();
    let new = new_device();

    // The new device, displaying, can't speak first.
    assert_eq!(
        send_device_keys(&mut new_session, &new.device, &new_endpoint, &new.author).err(),
        Some(AddDeviceError::Session(SessionError::AwaitingPeer))
    );
    let opening = send_opening(&mut trusted_session).unwrap();
    open_opening(&mut new_session, trusted_endpoint, &opening).unwrap();
    let keys_frame =
        send_device_keys(&mut new_session, &new.device, &new_endpoint, &new.author).unwrap();
    let opened = open_device_keys(&mut trusted_session, new_endpoint, &keys_frame).unwrap();
    let (_, bundle_frame) = send_bundle(
        &mut trusted_session,
        &trusted.account,
        &trusted.fleet_key,
        TICKET,
        Some(&trusted.backup),
        &trusted.own(trusted_endpoint),
        opened,
    )
    .unwrap();
    let this = new.this_device(new_endpoint);
    let bundle = open_bundle(&mut new_session, trusted_endpoint, &bundle_frame, &this).unwrap();
    assert_bundle_is(&bundle, &trusted, &this);
}

#[test]
fn a_device_playing_another_part_gets_a_frame_of_the_wrong_kind() {
    // Two new devices: the displaying one waits for an opening and gets
    // device keys.
    let mut p = paired();
    let new = new_device();
    let keys_frame =
        send_device_keys(&mut p.typing, &new.device, &p.typing_endpoint, &new.author).unwrap();
    assert_eq!(
        open_opening(&mut p.display, p.typing_endpoint, &keys_frame).err(),
        Some(AddDeviceError::Session(SessionError::UnexpectedFrame))
    );

    // A trusted device that displays, sent a bundle where device keys
    // belong.
    let mut p = paired();
    let bundle_from_typing = p.typing.seal(FrameKind::Bundle, b"a bundle").unwrap();
    assert_eq!(
        open_device_keys(&mut p.display, p.typing_endpoint, &bundle_from_typing).err(),
        Some(AddDeviceError::Session(SessionError::UnexpectedFrame))
    );
    // And its session is spoilt: no bundle goes anywhere.
    let other = trusted();
    let stranger = NewDevice {
        request: EnrolmentRequest::sign(&new_device().device, p.typing_endpoint, usable_ed25519()),
    };
    assert_eq!(
        send_bundle(
            &mut p.display,
            &other.account,
            &other.fleet_key,
            TICKET,
            None,
            &other.own(p.display_endpoint),
            stranger
        )
        .err(),
        Some(AddDeviceError::Session(SessionError::FrameRejected))
    );

    // A trusted device tells the two parts of a check apart too: having
    // displayed the code it isn't told which device the other is before it
    // has answered, and having typed it, it isn't sent an opening.
    let own = other.own(p.typing_endpoint);
    let identity = other.account.identity_public_key();
    let mut p = paired();
    let early = send_this_device(&mut p.typing, &own).unwrap();
    assert_eq!(
        open_other_device(&mut p.display, p.typing_endpoint, &early, &identity).err(),
        Some(AddDeviceError::Session(SessionError::UnexpectedFrame))
    );
    let mut p = paired();
    let opening = send_opening(&mut p.typing).unwrap();
    open_opening(&mut p.display, p.typing_endpoint, &opening).unwrap();
    let opening = send_opening(&mut p.display).unwrap();
    assert_eq!(
        open_other_device(&mut p.typing, p.display_endpoint, &opening, &identity).err(),
        Some(AddDeviceError::Session(SessionError::UnexpectedFrame))
    );
}

/// Two devices of one account that pair each learn which device the other
/// is, from that device.
#[test]
fn two_devices_of_one_account_learn_which_device_the_other_is() {
    let account = trusted();
    let identity = account.account.identity_public_key();
    let (displaying, typing) = (new_device(), new_device());
    let mut p = paired();

    let opening = send_opening(&mut p.typing).unwrap();
    assert_eq!(
        open_other_device(&mut p.display, p.typing_endpoint, &opening, &identity).unwrap(),
        OtherDevice::AlreadyIn
    );
    let own = displaying.enrolled(&account.account, p.display_endpoint);
    let frame = send_this_device(&mut p.display, &own).unwrap();
    assert_eq!(
        open_other_device(&mut p.typing, p.display_endpoint, &frame, &identity).unwrap(),
        OtherDevice::Checked(displaying.id())
    );
    let own = typing.enrolled(&account.account, p.typing_endpoint);
    let frame = send_this_device(&mut p.typing, &own).unwrap();
    assert_eq!(
        open_this_device(&mut p.display, p.typing_endpoint, &frame, &identity).unwrap(),
        typing.id()
    );
}

/// What a device says it is, is taken only if the account signed it, the
/// device it names signed it, and it is of the endpoint at the other end:
/// in a check and in a bundle alike.
#[test]
fn a_device_is_taken_only_for_the_one_at_the_other_end() {
    let trusted = trusted();
    let new = new_device();
    let peer = usable_ed25519();
    let this = new.this_device(usable_ed25519());
    let identity = trusted.account.identity_public_key();
    let enrolment = new.enrolled(&trusted.account, this.endpoint_id);

    let genuine = trusted.own(peer);
    let another = new_device();
    // Another device of the account, at its own endpoint.
    let elsewhere = another.enrolled(&trusted.account, usable_ed25519());
    // That device, put at this endpoint by whoever holds the account's keys:
    // it never signed this endpoint.
    let put_here = DeviceEnrolment::sign(
        &trusted.account,
        &EnrolmentRequest::signed_by(
            new_device().device.sync_keys(),
            another.keys.clone(),
            peer,
            another.author,
        ),
    )
    .unwrap();
    // The device at the other end, but of another account.
    let stranger = AccountKeys::generate().unwrap().0;
    let of_another_account = trusted.device.enrolled(&stranger, peer);

    for (own, expected) in [
        (genuine, Ok(trusted.device.id())),
        (elsewhere, Err(AddDeviceError::NotTheOtherDevice)),
        (put_here, Err(AddDeviceError::NotSignedByDevice)),
        (of_another_account, Err(AddDeviceError::NotSignedByAccount)),
    ] {
        let mut payload = vec![PAYLOAD_VERSION];
        payload.extend_from_slice(&own.to_bytes());
        assert_eq!(read_this_device(&payload, peer, &identity), expected);
        payload[0] += 1;
        let other_version = read_this_device(&payload, peer, &identity);
        assert_eq!(other_version, Err(AddDeviceError::Malformed));

        let payload = bundle_payload(
            &trusted.account,
            &trusted.fleet_key,
            &enrolment,
            &own,
            &backup_key_section(None),
        );
        let bundle = read_bundle(&payload, peer, &this);
        assert_eq!(bundle.map(|bundle| bundle.added_by), expected);
    }
}

#[test]
fn the_device_keys_frame_is_its_version_keys_author_and_request_exactly() {
    let new = new_device();
    let mut p = paired();
    let frame =
        send_device_keys(&mut p.typing, &new.device, &p.typing_endpoint, &new.author).unwrap();
    let payload = p
        .display
        .open(p.typing_endpoint, FrameKind::DeviceKeys, &frame)
        .unwrap();
    let request = EnrolmentRequest::sign(&new.device, p.typing_endpoint, new.author);
    let expected = device_keys_payload(&new.keys, &new.author, &request);
    assert_eq!(payload.as_slice(), expected.as_slice());
    // Version, signing key, X-Wing relay and vault keys, author, signature.
    assert_eq!(DEVICE_KEYS_BYTES, 1 + 1984 + 1216 + 1216 + 32 + 3373);
    assert_eq!(payload.len(), DEVICE_KEYS_BYTES);

    // One byte short, one too many, another version: none is a device's
    // keys.
    let mut short = expected.clone();
    short.pop();
    let mut long = expected.clone();
    long.push(0);
    let mut versioned = expected.clone();
    versioned[0] = PAYLOAD_VERSION + 1;
    for payload in [short, long, versioned, Vec::new()] {
        let mut p = paired();
        let frame = p.typing.seal(FrameKind::DeviceKeys, &payload).unwrap();
        assert_eq!(
            open_device_keys(&mut p.display, p.typing_endpoint, &frame).err(),
            Some(AddDeviceError::Malformed)
        );
    }
}

#[test]
fn an_opening_with_anything_in_it_is_refused() {
    let mut p = paired();
    let frame = p.typing.seal(FrameKind::Opening, b"x").unwrap();
    assert_eq!(
        open_opening(&mut p.display, p.typing_endpoint, &frame).err(),
        Some(AddDeviceError::Malformed)
    );
}

#[test]
fn keys_that_cant_be_enrolled_get_no_bundle() {
    let trusted = trusted();
    let new = new_device();
    // The author id is the device's own signing key's Ed25519 half: one
    // key in two roles.
    let mut p = paired();
    let frame = send_device_keys(
        &mut p.typing,
        &new.device,
        &p.typing_endpoint,
        &keys_pairing::keys::ed25519_half(&new.keys.signing),
    )
    .unwrap();
    let opened = open_device_keys(&mut p.display, p.typing_endpoint, &frame).unwrap();
    assert_eq!(
        send_bundle(
            &mut p.display,
            &trusted.account,
            &trusted.fleet_key,
            TICKET,
            Some(&trusted.backup),
            &trusted.own(p.display_endpoint),
            opened
        )
        .err(),
        Some(AddDeviceError::UnusableKeys)
    );
    // Nothing was sealed: the next frame the trusted device sends is the
    // first the new device opens.
    let frame = p.display.seal(FrameKind::Bundle, b"next").unwrap();
    assert_eq!(
        p.typing
            .open(p.display_endpoint, FrameKind::Bundle, &frame)
            .unwrap()
            .as_slice(),
        b"next"
    );

    // The account's own identity key as the device's signing key: a device
    // whose signing seed is the account's identity seed signs its request.
    let account = kat_account();
    let trusted = Trusted {
        backup: BackupKeyRecord::set_up(&RecoverySecret::from_bytes(&[0x33; 16]), &account, None)
            .unwrap(),
        account,
        fleet_key: FleetKey::generate().unwrap(),
        device: new_device(),
    };
    let twin =
        DeviceSyncKeys::from_stored(&stored(b'S', &[[0x10; 32], [0x11; 32], [0x55; 32]])).unwrap();
    let keys = DevicePublicKeys {
        signing: twin.signing_public_key(),
        ..new.keys.clone()
    };
    assert_eq!(keys.signing, trusted.account.identity_public_key());
    let mut p = paired();
    let request = EnrolmentRequest::signed_by(&twin, keys.clone(), p.typing_endpoint, new.author);
    let payload = device_keys_payload(&keys, &new.author, &request);
    let frame = p.typing.seal(FrameKind::DeviceKeys, &payload).unwrap();
    let opened = open_device_keys(&mut p.display, p.typing_endpoint, &frame).unwrap();
    assert_eq!(
        send_bundle(
            &mut p.display,
            &trusted.account,
            &trusted.fleet_key,
            TICKET,
            Some(&trusted.backup),
            &trusted.own(p.display_endpoint),
            opened
        )
        .err(),
        Some(AddDeviceError::UnusableKeys)
    );
}

/// The trusted device enrols only keys the new device signed, over the
/// endpoint the exchange ran with: not keys swapped in the frame, not a
/// request over another endpoint, not another device's signature.
#[test]
fn keys_their_device_didnt_sign_over_this_pairing_are_refused() {
    let new = new_device();
    let other = new_device();
    let mut p = paired();
    let genuine =
        send_device_keys(&mut p.typing, &new.device, &p.typing_endpoint, &new.author).unwrap();
    let payload = p
        .display
        .open(p.typing_endpoint, FrameKind::DeviceKeys, &genuine)
        .unwrap();
    let mut cases = Vec::new();
    // Another device's relay key, vault key or author in place of its own.
    for (at, key) in [
        (KEYS_RELAY_AT, other.keys.relay.as_bytes().as_slice()),
        (KEYS_VAULT_AT, other.keys.vault.as_bytes().as_slice()),
        (KEYS_AUTHOR_AT, other.author.as_slice()),
    ] {
        let mut swapped = payload.to_vec();
        swapped[at..at + key.len()].copy_from_slice(key);
        cases.push(swapped);
    }
    // A flipped bit in the signature.
    let mut flipped = payload.to_vec();
    flipped[KEYS_SIGNATURE_AT] ^= 1;
    cases.push(flipped);
    // Signed over another endpoint than the one the pairing ran with.
    let elsewhere = EnrolmentRequest::sign(&new.device, usable_ed25519(), new.author);
    let mut moved = payload.to_vec();
    moved[KEYS_SIGNATURE_AT..].copy_from_slice(&elsewhere.signature());
    cases.push(moved);
    // The device's keys, signed by another device.
    let theirs = EnrolmentRequest::signed_by(
        other.device.sync_keys(),
        new.keys.clone(),
        p.typing_endpoint,
        new.author,
    );
    let mut borrowed = payload.to_vec();
    borrowed[KEYS_SIGNATURE_AT..].copy_from_slice(&theirs.signature());
    cases.push(borrowed);
    for (index, payload) in cases.into_iter().enumerate() {
        let mut p = paired();
        let frame = p.typing.seal(FrameKind::DeviceKeys, &payload).unwrap();
        assert_eq!(
            open_device_keys(&mut p.display, p.typing_endpoint, &frame).err(),
            Some(AddDeviceError::NotSignedByDevice),
            "case {index}"
        );
    }
}

/// A device-keys payload, built by hand from the layout.
fn device_keys_payload(
    keys: &DevicePublicKeys,
    author: &[u8; PUBLIC_KEY_BYTES],
    request: &EnrolmentRequest,
) -> Vec<u8> {
    let mut payload = vec![PAYLOAD_VERSION];
    payload.extend_from_slice(&keys.signing);
    payload.extend_from_slice(keys.relay.as_bytes());
    payload.extend_from_slice(keys.vault.as_bytes());
    payload.extend_from_slice(author);
    payload.extend_from_slice(&request.signature());
    payload
}

/// A relay or vault key that isn't a usable X-Wing key (here an ML-KEM
/// coefficient not reduced mod q, or a small-order X25519 half) is refused
/// as the frame is read, before any signature is looked at.
#[test]
fn unusable_x_wing_keys_in_the_frame_are_refused() {
    let new = new_device();
    let mut p = paired();
    let genuine =
        send_device_keys(&mut p.typing, &new.device, &p.typing_endpoint, &new.author).unwrap();
    let payload = p
        .display
        .open(p.typing_endpoint, FrameKind::DeviceKeys, &genuine)
        .unwrap();
    for at in [KEYS_RELAY_AT, KEYS_VAULT_AT] {
        let mut unreduced = payload.to_vec();
        unreduced[at] = 0xff;
        unreduced[at + 1] = 0xff;
        let mut small_order = payload.to_vec();
        let x25519_at = at + KEM_PUBLIC_BYTES - PUBLIC_KEY_BYTES;
        small_order[x25519_at..at + KEM_PUBLIC_BYTES].fill(0);
        for (index, payload) in [unreduced, small_order].into_iter().enumerate() {
            let mut p = paired();
            let frame = p.typing.seal(FrameKind::DeviceKeys, &payload).unwrap();
            assert_eq!(
                open_device_keys(&mut p.display, p.typing_endpoint, &frame).err(),
                Some(AddDeviceError::UnusableKeys),
                "at {at}, case {index}"
            );
        }
    }
}

#[test]
fn a_bundle_goes_only_down_the_session_the_keys_came_from() {
    let trusted = trusted();
    let new = new_device();
    let mut first = paired();
    let mut second = paired();
    let frame = send_device_keys(
        &mut first.typing,
        &new.device,
        &first.typing_endpoint,
        &new.author,
    )
    .unwrap();
    let opened = open_device_keys(&mut first.display, first.typing_endpoint, &frame).unwrap();
    assert_eq!(
        send_bundle(
            &mut second.display,
            &trusted.account,
            &trusted.fleet_key,
            TICKET,
            Some(&trusted.backup),
            &trusted.own(second.display_endpoint),
            opened
        )
        .err(),
        Some(AddDeviceError::Session(SessionError::WrongSender))
    );
}

#[test]
fn a_ticket_a_bundle_cant_carry_is_refused_before_anything_is_signed() {
    let trusted = trusted();
    let new = new_device();
    let too_long = vec![b'a'; MAX_FLEET_TICKET_BYTES + 1];
    let longest = vec![b'a'; MAX_FLEET_TICKET_BYTES];
    for (ticket, accepted) in [
        (&b""[..], false),
        (b"has space", false),
        (b"caf\xc3\xa9", false),
        (&too_long, false),
        (&longest, true),
    ] {
        let mut p = paired();
        let frame =
            send_device_keys(&mut p.typing, &new.device, &p.typing_endpoint, &new.author).unwrap();
        let opened = open_device_keys(&mut p.display, p.typing_endpoint, &frame).unwrap();
        let sent = send_bundle(
            &mut p.display,
            &trusted.account,
            &trusted.fleet_key,
            ticket,
            Some(&trusted.backup),
            &trusted.own(p.display_endpoint),
            opened,
        );
        if accepted {
            let (_, frame) = sent.unwrap();
            let this = new.this_device(p.typing_endpoint);
            let bundle = open_bundle(&mut p.typing, p.display_endpoint, &frame, &this).unwrap();
            assert_eq!(bundle.fleet_ticket.as_slice(), ticket);
        } else {
            assert_eq!(sent.err(), Some(AddDeviceError::InvalidTicket));
        }
    }
}

/// A bundle's payload built by hand from the format.
fn bundle_payload(
    account: &AccountKeys,
    fleet_key: &FleetKey,
    enrolment: &DeviceEnrolment,
    own: &DeviceEnrolment,
    backup_section: &[u8],
) -> Vec<u8> {
    let mut payload = vec![PAYLOAD_VERSION];
    payload.extend_from_slice(&account.to_stored());
    payload.extend_from_slice(&fleet_key.to_stored());
    payload.extend_from_slice(&enrolment.to_bytes());
    payload.extend_from_slice(&own.to_bytes());
    payload.extend_from_slice(backup_section);
    payload.extend_from_slice(TICKET);
    payload
}

#[test]
fn a_new_device_installs_only_its_own_enrolment() {
    let trusted = trusted();
    let new = new_device();
    let this = new.this_device(usable_ed25519());
    let enrol = |device: &DeviceKeys, endpoint, author| {
        DeviceEnrolment::sign(
            &trusted.account,
            &EnrolmentRequest::sign(device, endpoint, author),
        )
        .unwrap()
    };
    let genuine = enrol(&new.device, this.endpoint_id, this.author_id);
    let peer = usable_ed25519();
    let own = trusted.own(peer);
    let payload_with = |enrolment: &DeviceEnrolment| {
        let (account, fleet_key) = (&trusted.account, &trusted.fleet_key);
        bundle_payload(
            account,
            fleet_key,
            enrolment,
            &own,
            &backup_key_section(None),
        )
    };
    let payload = payload_with(&genuine);
    let bundle = read_bundle(&payload, peer, &this).unwrap();
    assert_bundle_is(&bundle, &trusted, &this);

    // Another device's keys, another endpoint, another author.
    let other = new_device();
    for wrong in [
        enrol(&other.device, this.endpoint_id, this.author_id),
        enrol(&new.device, usable_ed25519(), this.author_id),
        enrol(&new.device, this.endpoint_id, usable_ed25519()),
    ] {
        let payload = payload_with(&wrong);
        assert_eq!(
            read_bundle(&payload, peer, &this).err(),
            Some(AddDeviceError::NotThisDevice)
        );
    }

    // This device's keys and ids, signed by the account but with another
    // device's signature in place of this one's request.
    let unasked = DeviceEnrolment::sign(
        &trusted.account,
        &EnrolmentRequest::signed_by(
            other.device.sync_keys(),
            this.keys.clone(),
            this.endpoint_id,
            this.author_id,
        ),
    )
    .unwrap();
    let payload = payload_with(&unasked);
    assert_eq!(
        read_bundle(&payload, peer, &this).err(),
        Some(AddDeviceError::NotSignedByDevice)
    );

    // This device's enrolment, but by another account than the bundle's.
    let stranger = AccountKeys::generate().unwrap().0;
    let theirs = DeviceEnrolment::sign(
        &stranger,
        &EnrolmentRequest::sign(&new.device, this.endpoint_id, this.author_id),
    )
    .unwrap();
    let payload = payload_with(&theirs);
    assert_eq!(
        read_bundle(&payload, peer, &this).err(),
        Some(AddDeviceError::NotSignedByAccount)
    );
}

#[test]
fn anything_but_a_bundle_in_its_exact_form_is_refused() {
    let trusted = trusted();
    let new = new_device();
    let this = new.this_device(usable_ed25519());
    let enrolment = DeviceEnrolment::sign(
        &trusted.account,
        &EnrolmentRequest::sign(&new.device, this.endpoint_id, this.author_id),
    )
    .unwrap();
    let peer = usable_ed25519();
    let genuine = bundle_payload(
        &trusted.account,
        &trusted.fleet_key,
        &enrolment,
        &trusted.own(peer),
        &backup_key_section(None),
    );
    assert!(read_bundle(&genuine, peer, &this).is_ok());

    let fixed = BUNDLE_FIXED_BYTES;
    let mut cases: Vec<Vec<u8>> = vec![
        Vec::new(),
        // No ticket at all.
        genuine[..fixed].to_vec(),
        // Cut inside the sender's enrolment.
        genuine[..fixed - 1].to_vec(),
    ];
    // Another version.
    let mut versioned = genuine.clone();
    versioned[0] = PAYLOAD_VERSION + 1;
    cases.push(versioned);
    // The account and fleet key's stored forms swapped for each other's
    // kind tags.
    let mut account_as_fleet = genuine.clone();
    account_as_fleet[2] = b'F';
    cases.push(account_as_fleet);
    let mut fleet_as_account = genuine.clone();
    fleet_as_account[1 + ACCOUNT_STORED_BYTES + 1] = b'A';
    cases.push(fleet_as_account);
    // A ticket with a control character in it.
    let mut control = genuine.clone();
    control.push(b'\n');
    cases.push(control);
    for payload in cases {
        assert_eq!(
            read_bundle(&payload, peer, &this).err(),
            Some(AddDeviceError::Malformed),
            "{} bytes",
            payload.len()
        );
    }

    // A flipped bit in either enrolment's signature.
    for last_byte in [fixed - 1, fixed - ENROLMENT_BYTES - 1] {
        let mut forged = genuine.clone();
        forged[last_byte] ^= 1;
        assert_eq!(
            read_bundle(&forged, peer, &this).err(),
            Some(AddDeviceError::NotSignedByAccount)
        );
    }
}

#[test]
fn a_bundle_carries_a_maximal_backup_key_record() {
    let trusted = trusted();
    let (account, recovery) = AccountKeys::generate().unwrap();
    let backup = BackupKeyRecord::set_up(&recovery, &account, None).unwrap();
    // Every link recovery-signed, so as long as a replacement gets.
    let (account, record) = crate::test_support::padded_record(
        &account,
        &backup,
        crate::backup::MAX_CHAIN_LINKS,
        Some(&recovery),
    );
    assert_eq!(record.to_bytes().len(), crate::backup::MAX_RECORD_BYTES);
    let new = new_device();
    let this = new.this_device(usable_ed25519());
    let enrolment = DeviceEnrolment::sign(
        &account,
        &EnrolmentRequest::sign(&new.device, this.endpoint_id, this.author_id),
    )
    .unwrap();
    let peer = usable_ed25519();
    let payload = bundle_payload(
        &account,
        &trusted.fleet_key,
        &enrolment,
        &trusted.device.enrolled(&account, peer),
        &backup_key_section(Some(&record)),
    );
    let bundle = read_bundle(&payload, peer, &this).unwrap();
    assert_eq!(bundle.backup_key, Some(record));
}

#[test]
fn a_bundle_carries_the_backup_key_only_as_its_account_vouches_for_it() {
    let trusted = trusted();
    let new = new_device();
    let this = new.this_device(usable_ed25519());
    let enrolment = DeviceEnrolment::sign(
        &trusted.account,
        &EnrolmentRequest::sign(&new.device, this.endpoint_id, this.author_id),
    )
    .unwrap();
    let peer = usable_ed25519();
    let own = trusted.own(peer);
    let with = |section: Vec<u8>| {
        let (account, fleet_key) = (&trusted.account, &trusted.fleet_key);
        bundle_payload(account, fleet_key, &enrolment, &own, &section)
    };

    // The account's own: taken.
    let bundle = read_bundle(
        &with(backup_key_section(Some(&trusted.backup))),
        peer,
        &this,
    )
    .unwrap();
    assert_eq!(bundle.backup_key, Some(trusted.backup.clone()));
    // None: an account without one set up yet.
    let bundle = read_bundle(&with(backup_key_section(None)), peer, &this).unwrap();
    assert_eq!(bundle.backup_key, None);

    // Another account's record, whose recovery key isn't this account's.
    let stranger = self::trusted();
    assert_eq!(
        read_bundle(
            &with(backup_key_section(Some(&stranger.backup))),
            peer,
            &this
        )
        .err(),
        Some(AddDeviceError::BackupKeyNotVouched)
    );
    // A presence byte that is neither, a cut record, a damaged one.
    let genuine = backup_key_section(Some(&trusted.backup));
    let mut unknown = genuine.clone();
    unknown[0] = BACKUP_KEY_PRESENT + 1;
    let mut damaged = genuine.clone();
    damaged[1 + crate::fleet::record::LONG_LENGTH_BYTES] ^= 1;
    for section in [unknown, genuine[..genuine.len() - 1].to_vec(), damaged] {
        assert_eq!(
            read_bundle(&with(section), peer, &this).err(),
            Some(AddDeviceError::Malformed)
        );
    }

    // The trusted device won't send another account's record.
    let mut p = paired();
    let frame =
        send_device_keys(&mut p.typing, &new.device, &p.typing_endpoint, &new.author).unwrap();
    let opened = open_device_keys(&mut p.display, p.typing_endpoint, &frame).unwrap();
    assert_eq!(
        send_bundle(
            &mut p.display,
            &trusted.account,
            &trusted.fleet_key,
            TICKET,
            Some(&stranger.backup),
            &trusted.own(p.display_endpoint),
            opened,
        )
        .err(),
        Some(AddDeviceError::BackupKeyNotVouched)
    );
}
