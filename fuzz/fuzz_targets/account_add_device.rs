//! Fuzz target for Add Device's payloads, the new device's keys, the bundle
//! and a device's own enrolment, which a verified session carries from a peer that knew the code.
//!
//! The first byte picks the payload:
//! - The new device's keys, as bytes of the fuzzer's own or a genuine
//!   payload altered, sealed by the typing side of a real device pairing and
//!   opened by the trusted device: anything not of the format is refused as
//!   malformed, and of what is, only the genuine payload opens (any other
//!   carries no request its device signed over the session's peer), naming
//!   the bytes sent and that peer. The trusted device then enrols what it
//!   opened, and the bundle it sends opens on the new device as that
//!   device's.
//! - The bundle, as bytes of the fuzzer's own or a genuine bundle altered:
//!   whatever opens carries the identity of the account that signed the
//!   enrolment, the enrolment of this device, byte for byte, and the id of
//!   the device that sent it.
//! - A device's own enrolment, as between two devices of one account, as
//!   bytes of the fuzzer's own or a genuine one altered: only the genuine one
//!   opens, as the device it is of.
//!
//! A panic is a bug.

#![no_main]

#[path = "common.rs"]
mod common;

use std::sync::OnceLock;

use keys_account::add_device::{
    self, AddDeviceError, DEVICE_KEYS_BYTES, NewDevice, OtherDevice, PAYLOAD_VERSION, ThisDevice,
};
use keys_account::backup::BackupKeyRecord;
use keys_account::fleet::DeviceId;
use keys_account::{DeviceEnrolment, EnrolmentRequest};
use keys_pairing::hybrid::KEM_PUBLIC_BYTES;
use keys_pairing::keys::{PUBLIC_KEY_BYTES, SIGNING_PUBLIC_KEY_BYTES};
use keys_pairing::{AccountKeys, DeviceKeys, FleetKey, FrameKind, Outcome, VerifiedSession};
use libfuzzer_sys::fuzz_target;

use common::{DISPLAY_ENDPOINT, TYPE_ENDPOINT, open_pair};

/// Seed for the scripted random stream, so the account, the fleet key and
/// the new device are the same on every run.
const SEED: &[u8] = b"keys-account fuzz: add device";
/// A selector that opens a device pairing (see `common::credentials`).
const DEVICE_PAIRING: u8 = 0;
/// A fleet ticket's stand-in: printable ASCII, as tickets are written.
const TICKET: &[u8] = b"docaaacfleetticket";

struct Fixture {
    account: AccountKeys,
    backup: BackupKeyRecord,
    fleet_key: FleetKey,
    this_device: ThisDevice,
    /// The genuine device-keys payload `this_device` sends.
    genuine_keys: Vec<u8>,
    /// A genuine bundle's payload for `this_device`, and its enrolment.
    genuine: Vec<u8>,
    enrolment: Vec<u8>,
    /// The enrolment of the device already in the account, at the displaying
    /// side's endpoint, and a genuine payload that says it is that device,
    /// from the typing side's.
    own: DeviceEnrolment,
    genuine_own: Vec<u8>,
}

/// What a trusted device opens as the new device's keys.
fn new_device_of(
    trusted: &mut VerifiedSession,
    frame: &[u8],
    account: &AccountKeys,
) -> Result<NewDevice, AddDeviceError> {
    let identity = account.identity_public_key();
    match add_device::open_other_device(trusted, TYPE_ENDPOINT, frame, &identity)? {
        OtherDevice::New(new_device) => Ok(*new_device),
        other => panic!("a device-keys frame opened as {other:?}"),
    }
}

static FIXTURE: OnceLock<Fixture> = OnceLock::new();

/// Both sides of a verified device pairing: (trusted, new).
fn device_sessions() -> (Box<VerifiedSession>, Box<VerifiedSession>) {
    let mut pair = open_pair(DEVICE_PAIRING);
    let reply = pair.reply();
    let confirm = pair.display.handle(TYPE_ENDPOINT, &reply).expect("handle");
    let finish = pair.typing.handle(
        DISPLAY_ENDPOINT,
        &confirm.reply.expect("a Reply is answered with a Confirm"),
    );
    match (confirm.outcome, finish.outcome) {
        (Outcome::Verified(trusted), Outcome::Verified(new)) => (trusted, new),
        other => panic!("an honest device pairing verifies, got {other:?}"),
    }
}

fn fixture() -> &'static Fixture {
    FIXTURE.get_or_init(|| {
        keys_pairing::script_random_for_fuzzing(SEED);
        let (account, recovery) = AccountKeys::generate().expect("scripted random");
        let backup =
            BackupKeyRecord::set_up(&recovery, &account, None).expect("the account's code");
        let fleet_key = FleetKey::generate().expect("scripted random");
        let device = DeviceKeys::generate().expect("scripted random");
        let keys = device.public_keys();
        // An author id is an Ed25519 key; the Ed25519 half of another
        // device's signing key stands in for it.
        let author = || {
            let other = DeviceKeys::generate().expect("scripted random");
            keys_pairing::keys::ed25519_half(&other.public_keys().signing)
        };
        let author_id = author();
        let trusted_device = DeviceKeys::generate().expect("scripted random");
        let trusted_author = author();
        let enrol_at = |endpoint| {
            let request = EnrolmentRequest::sign(&trusted_device, endpoint, trusted_author);
            DeviceEnrolment::sign(&account, &request).expect("the device's keys enrol")
        };
        let own = enrol_at(DISPLAY_ENDPOINT);
        let mut genuine_own = vec![PAYLOAD_VERSION];
        genuine_own.extend_from_slice(&enrol_at(TYPE_ENDPOINT).to_bytes());
        let mut genuine_keys = vec![PAYLOAD_VERSION];
        for key in [
            keys.signing.as_slice(),
            keys.relay.as_bytes(),
            keys.vault.as_bytes(),
            author_id.as_slice(),
        ] {
            genuine_keys.extend_from_slice(key);
        }
        let this_device = ThisDevice {
            keys,
            endpoint_id: TYPE_ENDPOINT,
            author_id,
        };
        genuine_keys.extend_from_slice(
            &EnrolmentRequest::sign(&device, TYPE_ENDPOINT, author_id).signature(),
        );
        let (mut trusted, mut new) = device_sessions();
        let frame = add_device::send_device_keys(&mut new, &device, &TYPE_ENDPOINT, &author_id)
            .expect("send");
        let new_device = new_device_of(&mut trusted, &frame, &account).expect("open");
        let (enrolment, frame) = add_device::send_bundle(
            &mut trusted,
            &account,
            &fleet_key,
            TICKET,
            Some(&backup),
            &own,
            new_device,
        )
        .expect("the fixture's keys enrol");
        let genuine = new
            .open(DISPLAY_ENDPOINT, FrameKind::Bundle, &frame)
            .expect("the bundle opens")
            .to_vec();
        Fixture {
            account,
            backup,
            fleet_key,
            this_device,
            genuine_keys,
            genuine,
            enrolment: enrolment.to_bytes().to_vec(),
            own,
            genuine_own,
        }
    })
}

/// The widths of the payload's keys, in order: signing, relay, vault,
/// author.
const KEY_WIDTHS: [usize; 4] = [
    SIGNING_PUBLIC_KEY_BYTES,
    KEM_PUBLIC_BYTES,
    KEM_PUBLIC_BYTES,
    PUBLIC_KEY_BYTES,
];

fn key_at(bytes: &[u8], field: usize) -> &[u8] {
    // After the version byte.
    let start = 1 + KEY_WIDTHS[..field].iter().sum::<usize>();
    &bytes[start..start + KEY_WIDTHS[field]]
}

fn device_keys_payload(fixture: &Fixture, payload: &[u8]) {
    let (mut trusted, mut new) = device_sessions();
    let Ok(frame) = new.seal(FrameKind::DeviceKeys, payload) else {
        return;
    };
    let opened = new_device_of(&mut trusted, &frame, &fixture.account);
    let well_formed = payload.len() == DEVICE_KEYS_BYTES && payload[0] == PAYLOAD_VERSION;
    let new_device: NewDevice = match opened {
        Ok(new_device) => new_device,
        Err(AddDeviceError::Malformed) => {
            assert!(
                !well_formed,
                "a payload of the format was refused as malformed"
            );
            return;
        }
        Err(AddDeviceError::NotSignedByDevice) => {
            assert!(well_formed, "a payload not of the format was read");
            assert_ne!(
                payload, fixture.genuine_keys,
                "the genuine payload didn't open"
            );
            return;
        }
        Err(error) => panic!("unexpected refusal: {error:?}"),
    };
    assert_eq!(
        payload, fixture.genuine_keys,
        "a device's keys opened without its signature"
    );
    let keys = new_device.keys().clone();
    assert_eq!(keys.signing.as_slice(), key_at(payload, 0));
    assert_eq!(keys.relay.as_bytes().as_slice(), key_at(payload, 1));
    assert_eq!(keys.vault.as_bytes().as_slice(), key_at(payload, 2));
    assert_eq!(new_device.author_id().as_slice(), key_at(payload, 3));
    assert_eq!(new_device.endpoint_id(), TYPE_ENDPOINT);
    let this_device = ThisDevice {
        keys,
        endpoint_id: TYPE_ENDPOINT,
        author_id: new_device.author_id(),
    };
    let sent = add_device::send_bundle(
        &mut trusted,
        &fixture.account,
        &fixture.fleet_key,
        TICKET,
        Some(&fixture.backup),
        &fixture.own,
        new_device,
    );
    let (enrolment, frame) = sent.expect("the genuine device's keys enrol");
    let bundle = add_device::open_bundle(&mut new, DISPLAY_ENDPOINT, &frame, &this_device)
        .expect("an enrolled device's bundle opens on it");
    assert_eq!(bundle.enrolment.to_bytes(), enrolment.to_bytes());
    assert_eq!(bundle.fleet_ticket.as_slice(), TICKET);
}

fn bundle_payload(fixture: &Fixture, candidate: &[u8]) {
    let Ok(bundle) = add_device::read_bundle(candidate, DISPLAY_ENDPOINT, &fixture.this_device)
    else {
        return;
    };
    // Only the account can sign this device's enrolment, so whatever opens
    // carries the account's identity, and names this device as the account
    // enrolled it. The rest of the bundle (the account's other keys, the
    // fleet key, the ticket) the enrolment doesn't cover: the session's AEAD
    // is what vouches for them, and this reads the payload without one.
    assert_eq!(
        bundle.account.identity_public_key(),
        fixture.account.identity_public_key(),
        "a bundle opened with another account's identity"
    );
    assert_eq!(bundle.enrolment.to_bytes().as_slice(), fixture.enrolment);
    assert_eq!(bundle.added_by, fixture.own.device_id());
    // A backup key is taken only as the bundle's account vouches for it.
    if let Some(backup) = &bundle.backup_key {
        assert!(
            backup.vouches_for(&bundle.account),
            "a bundle carried a backup key its account doesn't vouch for"
        );
    }
}

fn own_enrolment_payload(fixture: &Fixture, payload: &[u8]) {
    let (mut displaying, mut typing) = device_sessions();
    let Ok(frame) = typing.seal(FrameKind::ThisDevice, payload) else {
        return;
    };
    let identity = fixture.account.identity_public_key();
    let opened: Result<DeviceId, AddDeviceError> =
        add_device::open_this_device(&mut displaying, TYPE_ENDPOINT, &frame, &identity);
    assert_eq!(
        opened.ok(),
        (payload == fixture.genuine_own).then(|| fixture.own.device_id()),
        "a device's own enrolment opened other than as itself"
    );
}

fuzz_target!(|data: &[u8]| {
    let fixture = fixture();
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    match mode % 6 {
        0 => device_keys_payload(fixture, rest),
        1 => device_keys_payload(fixture, &altered(&fixture.genuine_keys, rest)),
        2 => bundle_payload(fixture, rest),
        3 => bundle_payload(fixture, &altered(&fixture.genuine, rest)),
        4 => own_enrolment_payload(fixture, rest),
        _ => own_enrolment_payload(fixture, &altered(&fixture.genuine_own, rest)),
    }
});

/// `mask` XORed over `genuine`, then cut or padded to the mask's length if
/// that differs.
fn altered(genuine: &[u8], mask: &[u8]) -> Vec<u8> {
    let mut altered = genuine.to_vec();
    for (byte, mask) in altered.iter_mut().zip(mask) {
        *byte ^= mask;
    }
    altered.resize(mask.len().max(1).min(2 * genuine.len()), 0);
    altered
}
