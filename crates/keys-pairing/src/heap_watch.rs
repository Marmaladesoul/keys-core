//! Test-only: a global allocator that looks inside every block the watching
//! thread frees, for byte strings the test registered as secret.
//!
//! "Wiped on drop" is invisible to ordinary tests: a secret that was copied
//! when its owner moved is wiped at its last home and left behind at every
//! earlier one. This makes it visible. A test registers a run's secrets as
//! they come into being, and at the end asserts that no block was freed
//! with any of them still in it.
//!
//! A block is examined when it is allocated as well as when it is freed,
//! and filled as it is allocated, so a hit is a secret written into memory
//! the watching thread was given after `start()`: either into that block in
//! its lifetime, or into an earlier block freed unwiped. A block allocated
//! before `start()` is examined only when it is freed. Where the system
//! allocator zeroes small blocks as they are freed (macOS by default), the
//! examination on allocation finds nothing.
//!
//! Only the thread that is watching is scanned, so tests running beside it
//! neither slow down nor trip it. Nothing here allocates or frees while a
//! block is being examined.

// The one place this crate needs `unsafe`: implementing `GlobalAlloc`.
#![allow(unsafe_code)]

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::RefCell;

/// What a fresh block is filled with while its thread is watched.
const FRESH_BLOCK_FILL: u8 = 0xa5;
/// The shortest secret a fresh block is examined for. Fresh memory holds
/// whatever the process left there, other tests' text included, so a short
/// secret (a pairing code's six digits) could match it by chance; a freed
/// block is examined for every secret, since what is in a block allocated
/// after `start()` was written in its lifetime.
const MIN_FRESH_NEEDLE_BYTES: usize = 16;
/// The longest secret a test can register.
const MAX_NEEDLE_BYTES: usize = 32;
/// How many secrets one watch can hold.
const MAX_NEEDLES: usize = 16;

struct Needle {
    bytes: [u8; MAX_NEEDLE_BYTES],
    len: usize,
}

struct Watch {
    watching: bool,
    needles: [Needle; MAX_NEEDLES],
    count: usize,
    /// Blocks found holding a registered secret: as they were freed, or as
    /// their memory was handed out again after an earlier block was freed
    /// unwiped (so one unwiped block can count twice).
    hits: usize,
}

const NO_NEEDLE: Needle = Needle {
    bytes: [0; MAX_NEEDLE_BYTES],
    len: 0,
};

thread_local! {
    // `const`, with no destructor, so touching it from inside the allocator
    // neither allocates nor frees. Always borrowed in place: the secrets are
    // copied once, into this slot, and never onto anyone's stack (a stale
    // stack copy can end up in a later heap block's padding and trip the
    // watch on the harness's own leavings).
    static WATCH: RefCell<Watch> = const {
        RefCell::new(Watch {
            watching: false,
            needles: [NO_NEEDLE; MAX_NEEDLES],
            count: 0,
            hits: 0,
        })
    };
}

impl Watch {
    /// Whether `bytes` hold any of the registered secrets at least
    /// `min_len` bytes long.
    fn holds_a_secret(&self, bytes: &[u8], min_len: usize) -> bool {
        self.needles[..self.count]
            .iter()
            .filter(|needle| needle.len >= min_len)
            .any(|needle| {
                bytes
                    .windows(needle.len)
                    .any(|window| window == &needle.bytes[..needle.len])
            })
    }
}

pub(crate) struct WatchingAllocator;

unsafe impl GlobalAlloc for WatchingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: forwarded unchanged to the system allocator.
        let block = unsafe { System.alloc(layout) };
        if block.is_null() {
            return block;
        }
        // While this thread watches, a fresh block is first examined, as a
        // freed one is: a secret freed unwiped before the test registered it
        // still shows here if its memory is handed out again. Then it is
        // filled with a byte no secret is made of, so a secret found in it
        // when it is freed was written into it in its own lifetime: what an
        // earlier block left in the same memory can't be mistaken for a new
        // copy.
        let _ = WATCH.try_with(|watch| {
            if let Ok(mut watch) = watch.try_borrow_mut()
                && watch.watching
            {
                // SAFETY: `block` is a fresh allocation of `layout.size()`
                // bytes, none of them written yet; see `dealloc` on reading
                // them.
                // `black_box`: nothing was stored in the block, so the
                // optimiser could otherwise treat what is read as undefined
                // and drop the check.
                let start = std::hint::black_box(block);
                let fresh = unsafe { std::slice::from_raw_parts(start, layout.size()) };
                if watch.holds_a_secret(fresh, MIN_FRESH_NEEDLE_BYTES) {
                    watch.hits += 1;
                }
                // SAFETY: as above; nothing else refers to `block` yet.
                unsafe { block.write_bytes(FRESH_BLOCK_FILL, layout.size()) };
            }
        });
        block
    }

    unsafe fn dealloc(&self, block: *mut u8, layout: Layout) {
        // `try_with`: a thread that is shutting down has no watch to consult.
        // `try_borrow_mut`: nothing in this module frees while it holds the
        // borrow, but if something ever did, skip rather than panic here.
        let _ = WATCH.try_with(|watch| {
            if let Ok(mut watch) = watch.try_borrow_mut()
                && watch.watching
            {
                // SAFETY: `block` is a live allocation of `layout.size()`
                // bytes until the `System.dealloc` below. Some of them may
                // never have been written; they are read as `u8` only to
                // compare them, which the hardware permits and Rust's
                // model strictly does not (Miri would object). Test-only,
                // and the price of looking at freed memory at all.
                let freed = unsafe { std::slice::from_raw_parts(block, layout.size()) };
                if watch.holds_a_secret(freed, 1) {
                    watch.hits += 1;
                }
            }
        });
        // SAFETY: forwarded unchanged to the system allocator.
        unsafe { System.dealloc(block, layout) }
    }
}

/// Starts watching this thread's frees. Any earlier watch is discarded.
pub(crate) fn start() {
    WATCH.with_borrow_mut(|watch| {
        watch.watching = true;
        watch.count = 0;
        watch.hits = 0;
    });
}

/// Registers `secret`, at most [`MAX_NEEDLE_BYTES`] long (register a longer
/// one in parts), with this thread's watch. Pass a reference to the secret where it lives: a copy
/// made to pass it here is one more thing to leave behind.
pub(crate) fn register(secret: &[u8]) {
    WATCH.with_borrow_mut(|watch| {
        assert!(watch.watching, "start() the watch first");
        assert!(watch.count < MAX_NEEDLES, "too many secrets for one watch");
        assert!(!secret.is_empty(), "an empty secret matches everything");
        assert!(
            secret.len() <= MAX_NEEDLE_BYTES,
            "a secret longer than a needle: register it in parts"
        );
        assert!(
            secret.iter().any(|&byte| byte != FRESH_BLOCK_FILL),
            "a secret made only of the fill byte would be found in every fresh block"
        );
        let len = secret.len();
        let slot = watch.count;
        watch.needles[slot].bytes[..len].copy_from_slice(&secret[..len]);
        watch.needles[slot].len = len;
        watch.count += 1;
    });
}

/// Registers `secret` one [`MAX_NEEDLE_BYTES`] part at a time, for a secret
/// longer than a needle (two composite seeds, a 64-byte key).
pub(crate) fn register_in_parts(secret: &[u8]) {
    for part in secret.chunks(MAX_NEEDLE_BYTES) {
        register(part);
    }
}

/// Stops watching and returns how many blocks were found holding a
/// registered secret (see `Watch::hits`).
pub(crate) fn finish() -> usize {
    WATCH.with_borrow_mut(|watch| {
        assert!(watch.watching, "start() the watch first");
        watch.watching = false;
        for needle in &mut watch.needles {
            needle.bytes.fill(0);
            needle.len = 0;
        }
        watch.count = 0;
        watch.hits
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_watch_sees_a_secret_left_in_a_freed_block_and_not_a_wiped_one() {
        use std::hint::black_box;

        start();
        // `black_box` keeps the optimiser from deleting the allocations in
        // a release build, where this check matters as much as in debug.
        // Both are allocated before either is freed, so neither lands in
        // memory the other left: the count doesn't depend on the allocator.
        let left_behind = black_box(Box::new([0x5a_u8; MAX_NEEDLE_BYTES]));
        let mut wiped = black_box(Box::new([0x5a_u8; MAX_NEEDLE_BYTES]));
        register(&*left_behind);
        // Left behind: freed as it is.
        drop(left_behind);
        // Wiped first: nothing to find.
        wiped.fill(0);
        drop(black_box(wiped));
        assert_eq!(finish(), 1);
    }

    // glibc only: it hands a freed small block back as it was, past its
    // free-list words. macOS's allocator, by default, zeroes small blocks
    // as they are freed, so there a secret freed unwiped is gone before its
    // memory comes back, and the scan on allocation has nothing to find.
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    #[test]
    fn the_watch_sees_a_secret_freed_before_it_was_registered_when_its_memory_comes_back() {
        use std::hint::black_box;

        /// A block size the allocator hands back from the same free list.
        const BLOCK_BYTES: usize = 64;
        /// Past the free-list words an allocator writes at the start of a
        /// freed block.
        const SECRET_AT: usize = BLOCK_BYTES - MAX_NEEDLE_BYTES;

        let secret = [0x3c_u8; MAX_NEEDLE_BYTES];
        start();
        let mut early = black_box(Box::new([0_u8; BLOCK_BYTES]));
        early[SECRET_AT..].copy_from_slice(&secret);
        // Freed unwiped before the test knows it is a secret: not counted.
        drop(black_box(early));
        register(&secret);
        // The same size again comes from the same free list, the freed
        // block first: it is examined as it is handed out.
        let again = black_box(Box::new([0_u8; BLOCK_BYTES]));
        drop(black_box(again));
        assert!(finish() >= 1, "the secret in reused memory went unseen");
    }
}
