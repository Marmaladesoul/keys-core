//! Fuzz target for the account's successor record and the next document's
//! key and ticket sealed for a remaining device: the two records a removal
//! writes into the old fleet document, which the removed device still
//! reads, and anyone holding its write ticket can write to.
//!
//! A panic is a bug. So is a record that reads back as other bytes than it
//! was read from. A successor reads only as the genuine record, byte for
//! byte, since only the account signs one; a key and ticket open for the
//! member only as from the genuine sealer, for the genuine successor in the
//! genuine old document, and then only as the genuine record, byte for byte,
//! opening to the genuine key and ticket: the fuzzer either writes bytes of
//! its own or alters a genuine record, and each is tried as each kind.

#![no_main]

use std::sync::OnceLock;

use keys_account::fleet::{DeviceId, FleetRecord, FleetSuccessor, SuccessorSecrets};
use keys_account::statement::FleetKind;
use keys_account::{DeviceEnrolment, EnrolmentRequest};
use keys_pairing::{AccountKeys, DeviceKeys, FleetKey};
use libfuzzer_sys::fuzz_target;

/// Seed for the scripted random stream, so the account, the devices, the
/// next key and the genuine records are the same on every run.
const SEED: &[u8] = b"keys-account fuzz: successor";
const OLD_DOC: [u8; 32] = [0xf1; 32];
const NEXT_DOC: [u8; 32] = [0xf2; 32];
const EPOCH: u64 = 2;
const TICKET: &[u8] = b"docaaaaticketforthenextfleetdocument";

struct Fixture {
    identity: [u8; keys_pairing::keys::SIGNING_PUBLIC_KEY_BYTES],
    successor: FleetSuccessor,
    sealer: DeviceId,
    other: DeviceId,
    member: DeviceKeys,
    genuine_successor: Vec<u8>,
    genuine_secrets: Vec<u8>,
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

fn fixture() -> &'static Fixture {
    FIXTURE.get_or_init(|| {
        keys_pairing::script_random_for_fuzzing(SEED);
        let (account, _) = AccountKeys::generate().expect("scripted random");
        let next_key = FleetKey::generate().expect("scripted random");
        let enrol = |device: &DeviceKeys| {
            DeviceEnrolment::sign(
                &account,
                &EnrolmentRequest::sign(&device, usable_key(), usable_key()),
            )
            .expect("usable keys")
        };
        let alice = DeviceKeys::generate().expect("scripted random");
        let bob = DeviceKeys::generate().expect("scripted random");
        let carol = DeviceKeys::generate().expect("scripted random");
        let successor = FleetSuccessor::sign(&account, &OLD_DOC, EPOCH, &next_key, &NEXT_DOC)
            .expect("not epoch 0");
        let sealer = enrol(&alice).device_id();
        let secrets = SuccessorSecrets::seal(
            &OLD_DOC,
            &successor,
            &sealer,
            &enrol(&bob),
            &next_key,
            TICKET,
        )
        .expect("seals");
        Fixture {
            identity: account.identity_public_key(),
            genuine_successor: FleetRecord::FleetSuccessor(successor.clone())
                .encode()
                .expect("encodes"),
            genuine_secrets: FleetRecord::SuccessorSecrets(secrets)
                .encode()
                .expect("encodes"),
            successor,
            sealer,
            other: enrol(&carol).device_id(),
            member: bob,
        }
    })
}

/// The input XORed over `genuine`, cut or padded to the input's length.
fn altered(genuine: &[u8], mask: &[u8]) -> Vec<u8> {
    let mut altered = genuine.to_vec();
    for (byte, mask) in altered.iter_mut().zip(mask) {
        *byte ^= mask;
    }
    altered.resize(mask.len().max(1).min(2 * genuine.len()), 0);
    altered
}

fn check_successor(fixture: &Fixture, candidate: &[u8]) {
    let Ok(FleetRecord::FleetSuccessor(successor)) =
        FleetRecord::decode(FleetKind::FleetSuccessor, candidate, &fixture.identity)
    else {
        return;
    };
    assert_eq!(
        FleetRecord::FleetSuccessor(successor).encode().as_deref(),
        Ok(candidate),
        "a successor has one byte form"
    );
    // Only the account signs a successor, and it signed one.
    assert_eq!(
        candidate,
        fixture.genuine_successor.as_slice(),
        "a successor read that the account didn't sign"
    );
}

fn check_secrets(fixture: &Fixture, candidate: &[u8]) {
    let Ok(FleetRecord::SuccessorSecrets(secrets)) =
        FleetRecord::decode(FleetKind::SuccessorSecrets, candidate, &fixture.identity)
    else {
        return;
    };
    assert_eq!(
        FleetRecord::SuccessorSecrets(secrets.clone())
            .encode()
            .as_deref(),
        Ok(candidate),
        "a successor's secrets have one byte form"
    );
    let me = fixture.member.sync_keys();
    assert!(
        secrets
            .open(&OLD_DOC, &fixture.successor, me, &fixture.other)
            .is_none(),
        "secrets opened as from a device that didn't seal them"
    );
    assert!(
        secrets
            .open(&NEXT_DOC, &fixture.successor, me, &fixture.sealer)
            .is_none(),
        "secrets opened as written into another document"
    );
    if let Some((key, ticket)) = secrets.open(&OLD_DOC, &fixture.successor, me, &fixture.sealer) {
        assert_eq!(
            candidate,
            fixture.genuine_secrets.as_slice(),
            "altered secrets opened"
        );
        assert_eq!(ticket.as_slice(), TICKET, "a ticket opened as another");
        assert!(
            fixture.successor.names(&key, &NEXT_DOC),
            "a key opened as another"
        );
    }
}

fuzz_target!(|data: &[u8]| {
    let fixture = fixture();
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    // Bytes of the fuzzer's own, or one of the genuine records altered;
    // either way tried as both kinds.
    let candidate = match mode % 3 {
        0 => rest.to_vec(),
        1 => altered(&fixture.genuine_successor, rest),
        _ => altered(&fixture.genuine_secrets, rest),
    };
    check_successor(fixture, &candidate);
    check_secrets(fixture, &candidate);
});
