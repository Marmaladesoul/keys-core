//! What the tests of several modules share: the fixed keys their known
//! answers are computed from, and small helpers.

use keys_pairing::keys::PUBLIC_KEY_BYTES;
use keys_pairing::vault_seal::{
    EpochPlace, KEYFILE_COMMITMENT_BYTES, KEYFILE_KEY_BYTES, keyfile_commitment,
};
use keys_pairing::{AccountKeys, DeviceKeys, DeviceSyncKeys, RecoverySecret};

use crate::fleet::{MovedFrom, RekeyProof, VaultEpoch, VaultId};
use crate::statement::DOC_ID_BYTES;

/// The stored forms' format version: 2, whose encryption keys are X-Wing
/// seeds (version 1's were X25519 secrets).
const STORED_FORMAT_VERSION: u8 = 2;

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
    let from = MovedFrom {
        doc_id: *from_doc,
        keyfile_key: from_key,
    };
    *VaultEpoch::sign(
        &kat_account(),
        vault_id,
        new_doc,
        new_epoch,
        new_key,
        Some(&from),
    )
    .moved_from()
    .expect("moved")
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
