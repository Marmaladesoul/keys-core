//! Fuzz target for the sync core's state file: bytes on disk that anything
//! able to write the app's private state directory can change, read at
//! every start.
//!
//! A panic is a bug. So is reading anything that isn't in the one canonical
//! form: whatever the parser accepts must re-encode to exactly the bytes it
//! read, so no two files mean the same thing and nothing past the last field
//! is ignored. And nothing over the size cap is ever accepted.
//!
//! Each input is read twice: as it is, and behind a well-formed magic and
//! version, so the fuzzer spends its time in the body rather than on the
//! sixteen-byte magic.

#![no_main]

use std::sync::OnceLock;

use keys_sync::state_file::{MAX_STATE_FILE_BYTES, PersistedState};
use libfuzzer_sys::fuzz_target;

/// What follows the magic and version in the empty state: its two counts
/// (u32 each) and its fleet flag (u8).
const EMPTY_BODY_BYTES: usize = 4 + 4 + 1;

/// The magic and version: the empty state's first bytes, before its body.
fn header() -> &'static [u8] {
    static HEADER: OnceLock<Vec<u8>> = OnceLock::new();
    HEADER.get_or_init(|| {
        let empty = PersistedState::default().encode();
        empty[..empty.len() - EMPTY_BODY_BYTES].to_vec()
    })
}

fn check(bytes: &[u8]) {
    let Ok(state) = PersistedState::decode(bytes) else {
        return;
    };
    assert!(bytes.len() <= MAX_STATE_FILE_BYTES);
    assert_eq!(state.encode(), bytes, "accepted a non-canonical state file");
}

fuzz_target!(|data: &[u8]| {
    check(data);
    let mut framed = header().to_vec();
    framed.extend_from_slice(data);
    check(&framed);
});
