//! Fuzz target for a vault's secrets for a member: the record any current
//! device, or anyone holding one's signing key, can write for any device,
//! and the HPKE envelopes in it.
//!
//! A panic is a bug. So is a record that reads back as other bytes than it
//! was read from, and so is an envelope opening that isn't the one the
//! sealer sealed, byte for byte, under the binding it was sealed for: the
//! fuzzer either writes bytes of its own or alters the genuine record, and
//! the member opens whatever reads as a record, at the genuine epoch, as
//! from the genuine sealer and from another device. The envelopes are
//! independent, so altering one leaves the others opening. The one of move
//! keys only the crate itself can open, so it is read here and not opened.

#![no_main]

use std::sync::OnceLock;

use keys_account::fleet::secrets::layout;
use keys_account::fleet::{
    EpochBinding, EpochChecks, FleetRecord, HeldSecrets, VaultEpoch, VaultSecrets,
};
use keys_account::statement::FleetKind;
use keys_account::{DeviceEnrolment, EnrolmentRequest, WriteAccess};
use keys_pairing::vault_seal::{MoveKey, PasswordKey, VaultFactors};
use keys_pairing::{AccountKeys, DeviceKeys};
use libfuzzer_sys::fuzz_target;

/// Seed for the scripted random stream, so the account, the devices and the
/// genuine record are the same on every run.
const SEED: &[u8] = b"keys-account fuzz: vault secrets";
const VAULT: [u8; 16] = [0x7a; 16];
const DOC: [u8; 32] = [0xd1; 32];
/// The document's write secret, which the ticket would give.
const DOC_SECRET: [u8; 32] = [0xd5; 32];
const EPOCH: u64 = 3;
const TICKET: &[u8] = b"docaaaaticketforavaultdocument";
const KEYFILE_KEY: [u8; 32] = [0x5a; 32];
/// The key of the keyfile the vault left at its last re-key.
const LEFT_KEYFILE_KEY: [u8; 32] = [0x5b; 32];
/// And the write secret of the document it left.
const LEFT_DOC_SECRET: [u8; 32] = [0xd6; 32];

/// Where the record's parts sit: the binding it was sealed for (vault id,
/// document, member, epoch), the envelope of its factors (the keyfile's key
/// and the password's), then the ticket envelope as a length-prefixed
/// field, and the move keys' as another.
const BINDING_END: usize = layout::SEALED_FACTORS_AT;
const FACTORS_END: usize = layout::SEALED_TICKET_LENGTH_AT;

struct Fixture {
    identity: [u8; keys_pairing::keys::SIGNING_PUBLIC_KEY_BYTES],
    sealer: DeviceEnrolment,
    other: DeviceEnrolment,
    member: DeviceKeys,
    epoch: EpochBinding,
    checks: EpochChecks,
    factors: VaultFactors,
    genuine: Vec<u8>,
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
        let access = WriteAccess {
            doc_id: DOC,
            secret: DOC_SECRET.into(),
        };
        let factors = VaultFactors {
            keyfile_key: KEYFILE_KEY.into(),
            password_key: PasswordKey::mint().expect("scripted random"),
        };
        let signed = VaultEpoch::sign(&account, &VAULT, &access, EPOCH, &factors, &[]);
        let (epoch, checks) = (signed.binding(), signed.checks());
        let sealer = enrol(&alice);
        let secrets = VaultSecrets::seal(
            &sealer.device_id(),
            &epoch,
            &checks,
            &enrol(&bob),
            &HeldSecrets {
                ticket: TICKET,
                doc_secret: &DOC_SECRET,
                factors: &factors,
                move_keys: &[MoveKey::of(&LEFT_KEYFILE_KEY, &LEFT_DOC_SECRET)],
            },
        )
        .expect("seals");
        let genuine = FleetRecord::VaultSecrets(secrets)
            .encode()
            .expect("encodes");
        Fixture {
            identity: account.identity_public_key(),
            sealer,
            other: enrol(&carol),
            member: bob,
            epoch,
            checks,
            factors,
            genuine,
        }
    })
}

/// Which of `secrets` open for the member as from `sealer`: the ticket,
/// then the factors, whole and as the keyfile's key alone.
fn opens(fixture: &Fixture, secrets: &VaultSecrets, sealer: &DeviceEnrolment) -> (bool, bool) {
    let me = fixture.member.public_keys().device_id();
    let sealer = sealer.device_id();
    let ticket = secrets.open_ticket(fixture.member.sync_keys(), &sealer, &fixture.epoch);
    let key = secrets.open_keyfile_key(
        &me,
        fixture.member.vault_key(),
        &sealer,
        &fixture.epoch,
        &fixture.checks,
    );
    let factors = secrets.open_factors(
        &me,
        fixture.member.vault_key(),
        &sealer,
        &fixture.epoch,
        &fixture.checks,
        &DOC_SECRET,
    );
    assert_eq!(
        key.is_some(),
        factors.is_some(),
        "the keyfile key and the factors open apart"
    );
    if let Some(ticket) = &ticket {
        assert_eq!(ticket.as_slice(), TICKET, "a ticket opened as another");
    }
    if let Some(key) = &key {
        assert_eq!(**key, KEYFILE_KEY, "a keyfile key opened as another");
    }
    if let Some(factors) = &factors {
        assert_eq!(
            fixture.epoch.checks(factors, &DOC_SECRET),
            fixture.epoch.checks(&fixture.factors, &DOC_SECRET),
            "factors opened as others"
        );
    }
    (ticket.is_some(), key.is_some())
}

/// Where the genuine `record`'s ticket envelope ends.
fn ticket_end(record: &[u8]) -> usize {
    let length = &record[FACTORS_END..layout::SEALED_TICKET_AT];
    let length = u16::from_be_bytes(length.try_into().expect("two bytes"));
    layout::SEALED_TICKET_AT + usize::from(length)
}

fuzz_target!(|data: &[u8]| {
    let fixture = fixture();
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    let candidate = if mode % 2 == 0 {
        rest.to_vec()
    } else {
        // XOR the input over the genuine record, then cut or pad it to the
        // input's length if that differs.
        let mut altered = fixture.genuine.clone();
        for (byte, mask) in altered.iter_mut().zip(rest) {
            *byte ^= mask;
        }
        altered.resize(rest.len().max(1).min(2 * fixture.genuine.len()), 0);
        altered
    };
    let Ok(FleetRecord::VaultSecrets(secrets)) =
        FleetRecord::decode(FleetKind::VaultSecrets, &candidate, &fixture.identity)
    else {
        return;
    };
    let again = FleetRecord::VaultSecrets(secrets.clone())
        .encode()
        .expect("what reads writes back");
    assert_eq!(again, candidate, "a record has one byte form");
    assert_eq!(
        opens(fixture, &secrets, &fixture.other),
        (false, false),
        "a record opened as from a device that didn't seal it"
    );
    let genuine = &fixture.genuine;
    let (ticket, key) = opens(fixture, &secrets, &fixture.sealer);
    if ticket {
        assert_eq!(
            candidate[..BINDING_END],
            genuine[..BINDING_END],
            "a ticket opened rebound"
        );
        let ticket = FACTORS_END..ticket_end(genuine);
        assert_eq!(
            candidate.get(ticket.clone()),
            genuine.get(ticket),
            "an altered ticket envelope opened"
        );
    }
    if key {
        assert_eq!(
            candidate[..FACTORS_END],
            genuine[..FACTORS_END],
            "altered or rebound factors opened"
        );
    }
});
