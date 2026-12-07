//! Test-only: the vector files' reader, and the thread the KATs run on.

use std::collections::HashMap;

/// The default stack of a secondary thread on Apple platforms (pthreads,
/// `NSThread`, GCD), the smallest a client calls the core from; Android's
/// are larger. ML-DSA and SLH-DSA keep large values on the stack, so every
/// KAT runs on a thread this size rather than the test harness's own.
const PLATFORM_THREAD_STACK_BYTES: usize = 512 * 1024;

/// Runs `body` on a fresh thread with a platform secondary thread's stack.
pub(super) fn on_platform_thread<T: Send + 'static>(
    body: impl FnOnce() -> T + Send + 'static,
) -> T {
    std::thread::Builder::new()
        .stack_size(PLATFORM_THREAD_STACK_BYTES)
        .spawn(body)
        .expect("spawn")
        .join()
        .expect("the KAT thread panicked")
}

/// A vector file's records: blank-line-separated groups of `key: value`
/// lines, `#` lines being comments.
pub(super) fn records(text: &str) -> Vec<HashMap<String, String>> {
    let mut records = Vec::new();
    let mut current = HashMap::new();
    for line in text.lines().filter(|line| !line.starts_with('#')) {
        if line.trim().is_empty() {
            if !current.is_empty() {
                records.push(std::mem::take(&mut current));
            }
            continue;
        }
        let (key, value) = line
            .split_once(": ")
            .unwrap_or((line.trim_end_matches(':'), ""));
        current.insert(key.to_owned(), value.to_owned());
    }
    if !current.is_empty() {
        records.push(current);
    }
    records
}

/// Hex to bytes; panics on bad hex (the vector files are ours).
pub(super) fn hex(text: &str) -> Vec<u8> {
    crate::hex::decode(text).expect("hex")
}
