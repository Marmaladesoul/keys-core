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
    // The whole file: the header and code check are what most inputs reach.
    let _ = backup::open(data, &secret);
});
