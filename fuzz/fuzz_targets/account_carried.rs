//! Fuzz target for the account's carried members of a vault: the record a
//! removal writes into the new fleet document for each vault it doesn't
//! re-key, naming the devices that may hold it. Anyone holding the
//! document's write ticket and the fleet key can write one under any slot.
//!
//! A panic is a bug. So is a record that reads back as other bytes than it
//! was read from. Only the account signs one, so a record reads only as the
//! genuine one, byte for byte, and counts only for the vault, epoch and
//! document it names, or an epoch above: the fuzzer either writes bytes of
//! its own or alters a genuine record.

#![no_main]

use std::sync::OnceLock;

use keys_account::fleet::{CarriedMembers, EpochBinding, FleetRecord};
use keys_account::statement::FleetKind;
use keys_pairing::{AccountKeys, DeviceKeys};
use libfuzzer_sys::fuzz_target;

/// Seed for the scripted random stream, so the account, the devices and the
/// genuine record are the same on every run.
const SEED: &[u8] = b"keys-account fuzz: carried members";
const BINDING: EpochBinding = EpochBinding {
    vault_id: [0x7c; 16],
    doc_id: [0xc1; 32],
    epoch: 3,
};

/// How many devices the genuine record names.
const MEMBERS: usize = 3;
/// The ways the fuzzer makes a candidate: bytes of its own, or the genuine
/// record altered.
const MODES: u8 = 2;

struct Fixture {
    identity: [u8; keys_pairing::keys::SIGNING_PUBLIC_KEY_BYTES],
    genuine: Vec<u8>,
}

static FIXTURE: OnceLock<Fixture> = OnceLock::new();

fn fixture() -> &'static Fixture {
    FIXTURE.get_or_init(|| {
        keys_pairing::script_random_for_fuzzing(SEED);
        let (account, _) = AccountKeys::generate().expect("scripted random");
        let members = (0..MEMBERS).map(|_| {
            DeviceKeys::generate()
                .expect("scripted random")
                .public_keys()
                .device_id()
        });
        let carried = CarriedMembers::sign(&account, &BINDING, members).expect("a canonical list");
        Fixture {
            identity: account.identity_public_key(),
            genuine: FleetRecord::CarriedMembers(carried)
                .encode()
                .expect("encodes"),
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

fuzz_target!(|data: &[u8]| {
    let fixture = fixture();
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    let candidate = if mode % MODES == 0 {
        rest.to_vec()
    } else {
        altered(&fixture.genuine, rest)
    };
    let Ok(FleetRecord::CarriedMembers(carried)) =
        FleetRecord::decode(FleetKind::CarriedMembers, &candidate, &fixture.identity)
    else {
        return;
    };
    assert_eq!(
        FleetRecord::CarriedMembers(carried.clone())
            .encode()
            .as_deref(),
        Ok(candidate.as_slice()),
        "carried members have one byte form"
    );
    // Only the account signs carried members, and it signed one.
    assert_eq!(
        candidate, fixture.genuine,
        "carried members read that the account didn't sign"
    );
    assert!(carried.counts_at(&BINDING));
    let other_document = EpochBinding {
        doc_id: [0xc2; 32],
        ..BINDING
    };
    assert!(
        !carried.counts_at(&other_document),
        "carried members counted for another document at their epoch"
    );
    let other_vault = EpochBinding {
        vault_id: [0x7d; 16],
        ..BINDING
    };
    assert!(
        !carried.counts_at(&other_vault),
        "carried members counted for another vault"
    );
});
