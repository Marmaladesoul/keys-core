//! What the tests of several modules share: the fixed keys their known
//! answers are computed from, and small helpers.

use std::sync::LazyLock;

use keys_pairing::keys::{PUBLIC_KEY_BYTES, SIGNING_PUBLIC_KEY_BYTES};
use keys_pairing::vault_seal::{KEYFILE_KEY_BYTES, MoveKey, PasswordKey, VaultFactors};
use keys_pairing::{AccountKeys, DeviceKeys, DeviceSyncKeys, RecoverySecret};
use zeroize::Zeroizing;

use crate::backup::BackupKeyRecord;
use crate::fleet::{
    AccountReplacement, CodeAuthority, DeviceId, EpochBinding, EpochChecks, HeldSecrets,
    LeftDocument, MovedFrom, RekeyProof, ReplacementSigner, SealSecretsError, VaultEpoch, VaultId,
    VaultSecrets,
};
use crate::statement::DOC_ID_BYTES;
use crate::ticket::WriteAccess;
use crate::{DeviceEnrolment, EnrolmentRequest};

/// The stored forms' format version: 4, whose signing keys are composite
/// (version 3's were Ed25519).
const STORED_FORMAT_VERSION: u8 = 4;

/// A stored form of `kind` over `fields`, built by hand from the format.
pub(crate) fn stored(kind: u8, fields: &[[u8; PUBLIC_KEY_BYTES]]) -> Vec<u8> {
    let mut form = vec![STORED_FORMAT_VERSION, kind];
    for field in fields {
        form.extend_from_slice(field);
    }
    form
}

/// The known-answer account: identity seeds `0x10`s (ML-DSA) and `0x11`s
/// (Ed25519), encryption `0x22`s, recovery secret `0x33`s.
pub(crate) fn kat_account() -> AccountKeys {
    let recovery_public = RecoverySecret::from_bytes(&[0x33; 16]).public_key();
    AccountKeys::from_stored(&stored(
        b'A',
        &[[0x10; 32], [0x11; 32], [0x22; 32], recovery_public],
    ))
    .expect("account form")
}

/// The known-answer device's sync keys: signing seeds `0x43`s (ML-DSA) and
/// `0x44`s (Ed25519), relay `0x55`s.
pub(crate) fn kat_device_sync() -> DeviceSyncKeys {
    DeviceSyncKeys::from_stored(&stored(b'S', &[[0x43; 32], [0x44; 32], [0x55; 32]]))
        .expect("sync form")
}

/// A fresh usable Ed25519 public key that is no device's: a stand-in for a
/// transport id.
pub(crate) fn usable_ed25519() -> [u8; PUBLIC_KEY_BYTES] {
    keys_pairing::keys::ed25519_half(&DeviceKeys::generate().expect("rng").public_keys().signing)
}

/// A fresh usable signing key (an identity or device signing key) that is
/// no account's or device's.
pub(crate) fn usable_signing_key() -> [u8; SIGNING_PUBLIC_KEY_BYTES] {
    DeviceKeys::generate().expect("rng").public_keys().signing
}

/// `key` with its Ed25519 half (its last 32 bytes) replaced by `half`.
pub(crate) fn with_ed25519_half(
    key: &[u8; SIGNING_PUBLIC_KEY_BYTES],
    half: [u8; PUBLIC_KEY_BYTES],
) -> [u8; SIGNING_PUBLIC_KEY_BYTES] {
    let mut key = *key;
    *key.last_chunk_mut()
        .expect("a signing key ends with its Ed25519 half") = half;
    key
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

/// The master password of the tests' vaults.
pub(crate) const PASSWORD: &[u8] = b"correct horse battery staple";

/// The password key of the tests' epochs that don't mint their own.
pub(crate) static PASSWORD_KEY: LazyLock<PasswordKey> =
    LazyLock::new(|| PasswordKey::mint().expect("rng"));

/// `keyfile_key` beside [`PASSWORD_KEY`].
pub(crate) fn factors(keyfile_key: &[u8; KEYFILE_KEY_BYTES]) -> VaultFactors {
    VaultFactors {
        keyfile_key: Zeroizing::new(*keyfile_key),
        password_key: PASSWORD_KEY.clone(),
    }
}

/// What the write ticket of the stand-in document `doc` gives.
pub(crate) fn access(doc: &[u8; DOC_ID_BYTES]) -> WriteAccess {
    WriteAccess {
        doc_id: *doc,
        secret: Zeroizing::new(doc.map(|byte| !byte)),
    }
}

/// `account`'s epoch `epoch` of `vault_id` on the stand-in document `doc`,
/// under [`factors`]`(keyfile_key)`, moved from `moved_from`.
pub(crate) fn sign_epoch(
    account: &AccountKeys,
    vault_id: &VaultId,
    doc: &[u8; DOC_ID_BYTES],
    epoch: u64,
    keyfile_key: &[u8; KEYFILE_KEY_BYTES],
    moved_from: &[LeftDocument],
) -> VaultEpoch {
    let (access, factors) = (access(doc), factors(keyfile_key));
    VaultEpoch::sign(account, vault_id, &access, epoch, &factors, moved_from)
}

/// What the account signs of [`factors`]`(keyfile_key)` in epoch `epoch` of
/// `vault_id` on the stand-in document `doc`.
pub(crate) fn checks(
    keyfile_key: &[u8; KEYFILE_KEY_BYTES],
    vault_id: &VaultId,
    doc: &[u8; DOC_ID_BYTES],
    epoch: u64,
) -> EpochChecks {
    let at = EpochBinding {
        vault_id: *vault_id,
        doc_id: *doc,
        epoch,
    };
    at.checks(&factors(keyfile_key), &access(doc).secret)
}

/// `epoch`'s secrets with [`factors`]`(keyfile_key)`, sealed by `sealer` for
/// `member`.
pub(crate) fn seal_secrets(
    sealer: &DeviceId,
    epoch: &EpochBinding,
    checks: &EpochChecks,
    member: &DeviceEnrolment,
    ticket: &[u8],
    keyfile_key: &[u8; KEYFILE_KEY_BYTES],
    move_keys: &[MoveKey],
) -> Result<VaultSecrets, SealSecretsError> {
    let held = HeldSecrets {
        ticket,
        doc_secret: &access(&epoch.doc_id).secret,
        factors: &factors(keyfile_key),
        move_keys,
    };
    VaultSecrets::seal(sealer, epoch, checks, member, &held)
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
    let from = [left(from_doc, from_key)];
    sign_epoch(&kat_account(), vault_id, new_doc, new_epoch, new_key, &from).moved_from()[0]
}

/// The document `doc` as one a vault left, whose epoch's keyfile key is
/// `keyfile_key`.
pub(crate) fn left(
    doc: &[u8; DOC_ID_BYTES],
    keyfile_key: &[u8; KEYFILE_KEY_BYTES],
) -> LeftDocument {
    LeftDocument::from(&MovedFrom {
        access: &access(doc),
        keyfile_key,
    })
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
