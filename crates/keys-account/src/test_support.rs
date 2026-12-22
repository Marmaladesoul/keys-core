//! What the tests of several modules share: the fixed keys their known
//! answers are computed from, and small helpers.

use keys_pairing::keys::PUBLIC_KEY_BYTES;
use keys_pairing::vault_seal::{
    EpochPlace, KEYFILE_COMMITMENT_BYTES, KEYFILE_KEY_BYTES, keyfile_commitment,
};
use keys_pairing::{AccountKeys, DeviceKeys, DeviceSyncKeys, RecoverySecret};

use crate::backup::BackupKeyRecord;
use crate::fleet::{
    AccountReplacement, CodeAuthority, LeftDocument, MovedFrom, RekeyProof, ReplacementSigner,
    VaultEpoch, VaultId,
};
use crate::statement::DOC_ID_BYTES;
use crate::{DeviceEnrolment, EnrolmentRequest};

/// The stored forms' format version: 3, whose recovery keys are SLH-DSA
/// (version 2's were Ed25519; version 1's encryption keys X25519 secrets).
const STORED_FORMAT_VERSION: u8 = 3;

/// A stored form of `kind` over `fields`, built by hand from the format.
pub(crate) fn stored(kind: u8, fields: &[[u8; PUBLIC_KEY_BYTES]]) -> Vec<u8> {
    let mut form = vec![STORED_FORMAT_VERSION, kind];
    for field in fields {
        form.extend_from_slice(field);
    }
    form
}

/// The known-answer account: identity seed `0x11`s, encryption `0x22`s,
/// recovery secret `0x33`s.
pub(crate) fn kat_account() -> AccountKeys {
    let recovery_public = RecoverySecret::from_bytes(&[0x33; 16]).public_key();
    AccountKeys::from_stored(&stored(b'A', &[[0x11; 32], [0x22; 32], recovery_public]))
        .expect("account form")
}

/// The known-answer device's sync keys: signing seed `0x44`s, relay `0x55`s.
pub(crate) fn kat_device_sync() -> DeviceSyncKeys {
    DeviceSyncKeys::from_stored(&stored(b'S', &[[0x44; 32], [0x55; 32]])).expect("sync form")
}

/// A fresh usable Ed25519 public key that is no device's: a stand-in for a
/// transport id.
pub(crate) fn usable_ed25519() -> [u8; PUBLIC_KEY_BYTES] {
    DeviceKeys::generate().expect("rng").public_keys().signing
}

/// A fresh device id that is no enrolled device's.
pub(crate) fn stand_in_device_id() -> crate::fleet::DeviceId {
    DeviceKeys::generate()
        .expect("rng")
        .public_keys()
        .device_id()
}

pub(crate) fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).expect("hex"))
        .collect()
}

/// The move proof an epoch carries when `vault_id` moves from `from_doc`
/// (whose epoch's keyfile key is `from_key`) to `new_doc` at `new_epoch`
/// under `new_key`. It depends on no account key, so any account signs it.
pub(crate) fn rekey_proof(
    from_key: &[u8; KEYFILE_KEY_BYTES],
    vault_id: &VaultId,
    from_doc: &[u8; DOC_ID_BYTES],
    new_doc: &[u8; DOC_ID_BYTES],
    new_epoch: u64,
    new_key: &[u8; KEYFILE_KEY_BYTES],
) -> RekeyProof {
    let from = left(from_doc, from_key);
    VaultEpoch::sign(
        &kat_account(),
        vault_id,
        new_doc,
        new_epoch,
        new_key,
        &[from],
    )
    .moved_from()[0]
}

/// The document `doc` as one a vault left, whose epoch's keyfile key is
/// `keyfile_key`.
pub(crate) fn left(
    doc: &[u8; DOC_ID_BYTES],
    keyfile_key: &[u8; KEYFILE_KEY_BYTES],
) -> LeftDocument {
    LeftDocument::from(&MovedFrom {
        doc_id: *doc,
        keyfile_key,
    })
}

/// The commitment an epoch at `new_epoch` on `new_doc` makes to `key`.
pub(crate) fn commitment(
    key: &[u8; KEYFILE_KEY_BYTES],
    vault_id: &VaultId,
    new_doc: &[u8; DOC_ID_BYTES],
    new_epoch: u64,
) -> [u8; KEYFILE_COMMITMENT_BYTES] {
    keyfile_commitment(
        key,
        &EpochPlace {
            vault_id,
            epoch: new_epoch,
            doc_id: new_doc,
        },
    )
}

/// The backup generation a replacement the code signs raises an account
/// whose backup key was set up once to.
pub(crate) const FIRST_CODE_GENERATION: u32 = 1;

/// The recovery key `secret`, raising the account to backup generation
/// `generation`.
pub(crate) fn code(secret: &RecoverySecret, generation: u32) -> CodeAuthority<'_> {
    CodeAuthority { secret, generation }
}

/// The recovery key `secret` signing a replacement that raises the account
/// to backup generation `generation`.
pub(crate) fn code_signs(secret: &RecoverySecret, generation: u32) -> ReplacementSigner<'_> {
    ReplacementSigner::Recovery(code(secret, generation))
}

/// The account's keys replaced, signed by `signer`, from `old`.
pub(crate) fn replace(
    old: &AccountKeys,
    signer: ReplacementSigner<'_>,
) -> (AccountKeys, AccountReplacement) {
    let new = old.replaced().expect("rng");
    let replacement = replace_to(old, &new, signer);
    (new, replacement)
}

/// `old` replaced by `new`, signed by `signer`: from document `[1; 32]` to
/// `[2; 32]`, run by a fresh device enrolled under `old`, the only survivor.
pub(crate) fn replace_to(
    old: &AccountKeys,
    new: &AccountKeys,
    signer: ReplacementSigner<'_>,
) -> AccountReplacement {
    let device = DeviceKeys::generate().expect("rng");
    let remover = DeviceEnrolment::sign(
        old,
        &EnrolmentRequest::sign(&device, usable_ed25519(), usable_ed25519()),
    )
    .expect("enrols");
    AccountReplacement::sign(
        signer,
        &old.identity_public_key(),
        &old.recovery_public_key(),
        new,
        &[1; DOC_ID_BYTES],
        1,
        &keys_pairing::FleetKey::generate().expect("rng"),
        &[2; DOC_ID_BYTES],
        &remover,
        [remover.device_id()],
    )
    .expect("signs")
}

/// `record`, which vouches for `keys`, padded with `links` replacements,
/// signed by the recovery key given one, else each by the identity key it
/// replaces ([`crate::backup::adversarial::pad_record`]).
pub(crate) fn padded_record(
    keys: &AccountKeys,
    record: &BackupKeyRecord,
    links: usize,
    recovery: Option<&RecoverySecret>,
) -> (AccountKeys, BackupKeyRecord) {
    let keys = AccountKeys::from_stored(&keys.to_stored()).expect("reads");
    crate::backup::adversarial::pad_record(keys, record, links, recovery).expect("pads")
}
