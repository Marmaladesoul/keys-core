//! The crate's one door to the system random source.
//!
//! Every nonce, scalar, key and code is drawn through [`fill`]. In this
//! crate's own test build, and in a fuzzing build (`--cfg fuzzing`, which
//! cargo-fuzz sets), a caller can script the bytes for its own thread: tests
//! pin the protocol's messages as known answers, and a fuzz target makes a
//! crash reproduce from its input. No other build contains the script, and
//! even where it exists a thread that never asked for it gets the system
//! source.

use hpke::rand_core::{Infallible, TryCryptoRng, TryRng};
use zeroize::Zeroizing;

/// Fills `bytes` from the operating system's random source.
pub(crate) fn fill(bytes: &mut [u8]) -> Result<(), getrandom::Error> {
    #[cfg(any(test, fuzzing))]
    if let Some(scripted) = scripted::fill(bytes) {
        return scripted;
    }
    getrandom::getrandom(bytes)
}

/// An identifier of `N` bytes from the system random source, unique
/// without anyone coordinating: a vault's id in its account, say.
///
/// # Errors
/// [`crate::PairingError::Random`] if the system random source fails.
pub fn random_id<const N: usize>() -> Result<[u8; N], crate::PairingError> {
    let mut id = [0; N];
    fill(&mut id).map_err(|_| crate::PairingError::Random)?;
    Ok(id)
}

/// A random source that hands out the one block it was given, once, to a
/// crate that draws through a `rand_core` generator (`hpke`, `ml-dsa`).
/// The block is drawn beforehand through [`fill`], where a failure is an
/// error rather than a panic and tests and fuzzing can script it.
///
/// Each caller names its block size after the pinned crate's draw pattern
/// (one `fill_bytes` of exactly that many bytes per operation). A release
/// that draws differently panics here, in the callers' tests, rather than
/// running on too little randomness, so check the pattern again before
/// moving a pin.
pub(crate) struct OneBlock<const N: usize>(Option<Zeroizing<[u8; N]>>);

impl<const N: usize> OneBlock<N> {
    pub(crate) fn new(block: Zeroizing<[u8; N]>) -> Self {
        Self(Some(block))
    }

    /// A block drawn from the system random source.
    pub(crate) fn draw() -> Result<Self, getrandom::Error> {
        let mut block = Zeroizing::new([0; N]);
        fill(block.as_mut())?;
        Ok(Self::new(block))
    }
}

impl<const N: usize> TryRng for OneBlock<N> {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        unreachable!("key material is drawn as bytes")
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        unreachable!("key material is drawn as bytes")
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        let block = self.0.take().expect("one draw per operation");
        // Panics unless the draw is exactly the block.
        dst.copy_from_slice(block.as_ref());
        Ok(())
    }
}

impl<const N: usize> TryCryptoRng for OneBlock<N> {}

#[cfg(any(test, fuzzing))]
pub(crate) mod scripted {
    //! A deterministic byte stream for known-answer tests: block `i` is
    //! `SHA-512(seed || i as u64 BE)`, and each [`fill`](super::fill) call
    //! starts on a fresh block.

    use std::cell::RefCell;

    use sha2::{Digest, Sha512};

    struct Script {
        seed: Vec<u8>,
        next_block: u64,
        /// While set, every draw fails, as a broken system source would.
        failing: bool,
    }

    thread_local! {
        static SCRIPT: RefCell<Option<Script>> = const { RefCell::new(None) };
    }

    /// Scripts this thread's random bytes from `seed`, from now on.
    pub(crate) fn start(seed: &[u8]) {
        SCRIPT.with_borrow_mut(|script| {
            *script = Some(Script {
                seed: seed.to_vec(),
                next_block: 0,
                failing: false,
            });
        });
    }

    /// Runs `body` with this thread's random bytes scripted from `seed`.
    #[cfg(test)]
    pub(crate) fn with_seed<T>(seed: &[u8], body: impl FnOnce() -> T) -> T {
        start(seed);
        let result = body();
        SCRIPT.with_borrow_mut(|script| *script = None);
        result
    }

    /// Makes this thread's scripted source fail every draw, or work again.
    ///
    /// # Panics
    /// If this thread has no script.
    #[cfg(test)]
    pub(crate) fn set_failing(failing: bool) {
        SCRIPT.with_borrow_mut(|script| {
            script.as_mut().expect("a scripted thread").failing = failing;
        });
    }

    /// Fills `bytes` from the script, if this thread has one: `None` if it
    /// has none, and the draw's result if it has.
    pub(super) fn fill(bytes: &mut [u8]) -> Option<Result<(), getrandom::Error>> {
        SCRIPT.with_borrow_mut(|script| {
            let script = script.as_mut()?;
            if script.failing {
                return Some(Err(getrandom::Error::UNSUPPORTED));
            }
            for chunk in bytes.chunks_mut(Sha512::output_size()) {
                let mut hasher = Sha512::new();
                hasher.update(&script.seed);
                hasher.update(script.next_block.to_be_bytes());
                script.next_block += 1;
                chunk.copy_from_slice(&hasher.finalize()[..chunk.len()]);
            }
            Some(Ok(()))
        })
    }
}
