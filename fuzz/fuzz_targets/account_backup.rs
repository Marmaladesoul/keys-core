//! Fuzz target for reading a disaster-recovery backup: a file anyone with
//! write access to the backup folder could have put there, and the backup
//! key record a device keeps and a pairing bundle hands on.
//!
//! A panic is a bug. So is reading a record that isn't canonical: one that
//! reads must write back byte for byte.

#![no_main]

use keys_account::backup::{self, BackupKeyRecord};
use keys_pairing::RecoverySecret;
use libfuzzer_sys::fuzz_target;

/// A fixed recovery secret to open with: what a file sealed to anything else
/// gets refused under.
const SECRET: [u8; 16] = [0x5a; 16];

fuzz_target!(|data: &[u8]| {
    if let Ok(record) = BackupKeyRecord::from_bytes(data) {
        assert_eq!(record.to_bytes(), data, "backup key record not canonical");
    }
    let secret = RecoverySecret::from_bytes(&SECRET);
    // The payload decoder, as an opened file's plaintext reaches it.
    if let Ok(opened) = backup::read_payload(data, &secret.public_key()) {
        assert!(
            opened.chain.recovery_links <= opened.chain.links
                && opened.chain.generation >= opened.chain.recovery_links,
            "a chain counted wrong"
        );
    }
    // The vault list on its own: through a payload, only an input carrying
    // a record SECRET's recovery key signed would reach it.
    if let Ok(vaults) = backup::read_vaults(data) {
        let ids: std::collections::BTreeSet<_> = vaults.iter().map(|vault| vault.id).collect();
        assert_eq!(ids.len(), vaults.len(), "a vault id read twice");
        assert!(
            vaults.iter().all(|vault| match &vault.keyfile {
                Some(keyfile) => !keyfile.is_empty(),
                None => matches!(vault.kind, backup::VaultKind::Local),
            }),
            "a vault read with an empty keyfile, or a synced one without"
        );
    }
    // The account section on its own, likewise.
    let _ = backup::read_account_section(data);
    // The whole file: the header and code check are what most inputs reach.
    let _ = backup::open(data, &secret);
});
