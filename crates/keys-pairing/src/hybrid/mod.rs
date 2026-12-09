//! The post-quantum seam: the one module that names a post-quantum crate.
//!
//! Every asymmetric primitive Keys moves to post-quantum goes through the
//! types here, so the code to get right lives in one place, and swapping an
//! implementation is a change to this module alone:
//!
//! - [`KemSecret`] / [`KemPublic`], [`seal`] and [`open`]: HPKE (RFC 9180)
//!   base mode with the X-Wing KEM (X25519 + ML-KEM-768), HKDF-SHA256 and
//!   AES-256-GCM, behind a leading suite byte. [`seal_export`] and
//!   [`open_export`] are the same suite's export interface, for a key to
//!   seal a stream with (the backup). [`pairing_kem`] is the bare
//!   X-Wing encapsulation, for an ephemeral key exchange.
//! - [`SigSecret`] / [`SigPublic`]: the composite ML-DSA-65 + Ed25519
//!   signature of RFC 10073 (`id-MLDSA65-Ed25519-SHA512`).
//! - [`RecoverySig`]: SLH-DSA-SHA2-128s (FIPS 205), derived from the
//!   recovery secret.
//! - [`KeyId`]: a 32-byte id for a signing public key, one label per role.
//!
//! The rules it keeps:
//! - X-Wing is `hpke`'s plain `XWing` (the draft's behaviour, pinned by its
//!   test vectors), never `XWingRejectNonContrib`.
//! - A private key is stored as its seed (X-Wing's 32 bytes, the
//!   composite's two 32-byte seeds, the recovery secret) and expanded on
//!   load; an X-Wing seed is deserialised as the private key directly, never
//!   passed through HPKE's `DeriveKeyPair`, which would hash it again.
//! - Every seed is wiped on drop, and so is every expanded key in its final
//!   home (`ml-dsa`'s, `slh-dsa`'s and `ml-kem`'s `zeroize` features are
//!   on). Not wiped: what the crates compute on the stack, and the stack
//!   copies left when a key is expanded and moved into its box, or when an
//!   X-Wing private key is rebuilt from its seed for each use. Safe Rust
//!   can't build these in place; the seeds in their own allocations are
//!   what this module guarantees.
//! - A public key is checked where it's accepted: ML-KEM's
//!   encapsulation-key check (FIPS 203 section 7.2) and the X25519 half's
//!   usable-key check for [`KemPublic`], the Ed25519 half's for
//!   [`SigPublic`].
//! - A composite signature verifies only when both halves do, each
//!   strictly (Ed25519's `verify_strict`, ML-DSA's canonical decoding).
//! - Signing is hedged: ML-DSA and SLH-DSA draw fresh randomness for every
//!   signature (FIPS 204 and 205's default), so signatures are not
//!   byte-for-byte reproducible. Ed25519 stays deterministic (RFC 8032).
//! - Randomness comes through the crate's one random door, drawn as one
//!   block per operation of exactly the size the pinned crate draws.

mod kem;
mod key_id;
mod recovery;
mod sig;
#[cfg(test)]
mod test_support;

pub use kem::{
    EXPORT_BYTES, KEM_CIPHERTEXT_BYTES, KEM_PUBLIC_BYTES, KEM_SECRET_BYTES,
    KEM_SHARED_SECRET_BYTES, KemPublic, KemSecret, SEAL_OVERHEAD_BYTES, SUITE_XWING_AES256GCM,
    X25519_PUBLIC_BYTES, open, open_export, pairing_kem, seal, seal_export,
};
pub use key_id::{KEY_ID_BYTES, KeyId, KeyRole};
#[cfg(test)]
pub(crate) use recovery::{
    DERIVATION_INFO as RECOVERY_DERIVATION_INFO, DERIVATION_SALT as RECOVERY_DERIVATION_SALT,
};
pub use recovery::{RECOVERY_PUBLIC_BYTES, RECOVERY_SIG_BYTES, RecoverySig};
pub use sig::{SIG_BYTES, SIG_PUBLIC_BYTES, SIG_SECRET_BYTES, SigPublic, SigSecret};

/// What can go wrong in the seam.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum HybridError {
    /// The system random source failed.
    #[error("the system random source failed")]
    Random,
    /// The bytes are not a usable public key.
    #[error("not a usable public key")]
    InvalidPublicKey,
    /// The envelope could not be sealed (a plaintext beyond the AEAD's
    /// limit).
    #[error("the envelope could not be sealed")]
    Seal,
    /// A signature could not be made (ML-DSA's rejection sampling gave up,
    /// which FIPS 204 bounds as negligible).
    #[error("the signature could not be made")]
    Sign,
}
