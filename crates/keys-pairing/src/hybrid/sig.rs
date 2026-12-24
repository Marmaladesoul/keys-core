//! Composite ML-DSA-65 + Ed25519 signatures: RFC 10073's
//! `id-MLDSA65-Ed25519-SHA512`.
//!
//! No Rust crate implements the composite, so this is the one combiner Keys
//! writes, to the RFC's text (sections 2.2, 3.2, 3.3 and 4) and pinned by its
//! Appendix E test vector. Keys always signs with an empty application
//! context: its own domain separation is in the message.

use ed25519_dalek::Signer as _;
use ml_dsa::{EncodedVerifyingKey, ExpandedSigningKey, MlDsa65};
use sha2::{Digest, Sha512};

use super::HybridError;
use crate::secret::Secret;

/// ML-DSA-65's seed ξ (FIPS 204 Algorithm 6).
const MLDSA_SEED_BYTES: usize = 32;
/// An Ed25519 private key (RFC 8032's 32-byte seed).
const ED25519_SEED_BYTES: usize = 32;
/// A composite private key: the ML-DSA seed, then the Ed25519 seed (RFC
/// 10073 section 4.2).
pub const SIG_SECRET_BYTES: usize = MLDSA_SEED_BYTES + ED25519_SEED_BYTES;
const MLDSA_PUBLIC_BYTES: usize = 1952;
const ED25519_PUBLIC_BYTES: usize = 32;
/// A composite public key: ML-DSA-65's, then Ed25519's (section 4.1).
pub const SIG_PUBLIC_BYTES: usize = MLDSA_PUBLIC_BYTES + ED25519_PUBLIC_BYTES;
const MLDSA_SIG_BYTES: usize = 3309;
const ED25519_SIG_BYTES: usize = 64;
/// A composite signature: ML-DSA-65's, then Ed25519's (section 4.3).
pub const SIG_BYTES: usize = MLDSA_SIG_BYTES + ED25519_SIG_BYTES;

/// The fixed prefix of every composite message representative (section 2.2).
const PREFIX: &[u8; 32] = b"CompositeAlgorithmSignatures2025";
/// This algorithm's label (section 6): bound into M′, and ML-DSA's context.
const LABEL: &[u8; 30] = b"COMPSIG-MLDSA65-Ed25519-SHA512";
/// Keys' application context: always empty, so `len(ctx)` is zero.
const EMPTY_CONTEXT_LENGTH: u8 = 0;
/// `len(ctx)` is encoded as a single byte.
const CONTEXT_LENGTH_BYTES: usize = 1;
/// SHA-512's digest: the pre-hash of M in M′.
const SHA512_DIGEST_BYTES: usize = 64;
/// M′ = Prefix || Label || len(ctx) || ctx || SHA-512(M), with ctx empty.
const REPRESENTATIVE_BYTES: usize =
    PREFIX.len() + LABEL.len() + CONTEXT_LENGTH_BYTES + SHA512_DIGEST_BYTES;

/// A composite private key: both seeds, wiped on drop, with the keys
/// expanded from them (also wiped on drop) on the heap. Never printed.
pub struct SigSecret(Box<SecretKeys>);

struct SecretKeys {
    seeds: Secret<SIG_SECRET_BYTES>,
    mldsa: ExpandedSigningKey<MlDsa65>,
    ed25519: ed25519_dalek::SigningKey,
    public: SigPublic,
}

impl SigSecret {
    /// The key with these seeds (the ML-DSA seed, then the Ed25519 seed),
    /// read back from a stored form. Both seeds must have been made for this
    /// composite: never an existing Ed25519 key's seed (RFC 10073 section 3.1
    /// forbids reusing component keys). The caller still owns, and must wipe,
    /// `seeds`.
    #[must_use]
    pub fn from_seeds(seeds: &[u8; SIG_SECRET_BYTES]) -> Self {
        Self::from_secret(Secret::copy_of(seeds))
    }

    /// A fresh key from the system random source, both seeds drawn
    /// independently (RFC 10073 section 3.1 forbids reusing component keys).
    ///
    /// # Errors
    /// [`HybridError::Random`] if the system random source fails.
    pub fn generate() -> Result<Self, HybridError> {
        let mut seeds = Secret::zeroed();
        crate::random::fill(seeds.as_mut()).map_err(|_| HybridError::Random)?;
        Ok(Self::from_secret(seeds))
    }

    fn from_secret(seeds: Secret<SIG_SECRET_BYTES>) -> Self {
        let (mldsa_seed, ed25519_seed) = seeds.as_bytes().split_at(MLDSA_SEED_BYTES);
        let mldsa = ExpandedSigningKey::<MlDsa65>::from_seed(
            mldsa_seed.try_into().expect("the ML-DSA seed's length"),
        );
        let ed25519 = ed25519_dalek::SigningKey::from_bytes(
            ed25519_seed.try_into().expect("the Ed25519 seed's length"),
        );
        let public = SigPublic(Box::new(PublicKeys {
            mldsa: mldsa.verifying_key(),
            ed25519: ed25519.verifying_key(),
        }));
        Self(Box::new(SecretKeys {
            seeds,
            mldsa,
            ed25519,
            public,
        }))
    }

    /// Both seeds, for the caller's stored form.
    #[must_use]
    pub fn as_seeds(&self) -> &[u8; SIG_SECRET_BYTES] {
        self.0.seeds.as_bytes()
    }

    /// The public key.
    #[must_use]
    pub fn public_key(&self) -> &SigPublic {
        &self.0.public
    }

    /// Signs `message`: RFC 10073's `Sign(sk, M, ctx)` with an empty ctx,
    /// its ML-DSA half by FIPS 204's deterministic variant (`rnd` 32 zero
    /// bytes, section 3.4), its Ed25519 half deterministic as Ed25519 is.
    ///
    /// **The same key signing the same message gives the same bytes, and
    /// callers rely on it**: a record signed again (a run that is retried)
    /// is the same record byte for byte, so it lands in the same place as
    /// the first rather than beside it. Only signing done here is
    /// deterministic: anyone else holding a key can make other valid
    /// signatures of one message (ML-DSA has many). So can anyone who forges
    /// Ed25519 (with discrete logarithms, or the Ed25519 half's key alone),
    /// by putting a new Ed25519 half beside a published ML-DSA half: a
    /// second signature of the same message, never one of another. So a
    /// reader that compares signed records by their bytes must stay safe
    /// when a second signature of one turns up.
    ///
    /// What hedging would have added, and this gives up: fresh randomness
    /// that makes side-channel and fault attacks on the signing device
    /// harder (FIPS 204 section 3.4). A fault during a deterministic
    /// signing, set beside the correct signature of the same message, can
    /// give the key away. So the message is signed twice and the two must
    /// be the same bytes, which a transient fault (in either half's nonce,
    /// say) makes them not; and the signature must verify, which a fault in
    /// the key or the arithmetic makes it not. Either way it never leaves
    /// this function. Not caught: an identical fault in both runs that still
    /// leaves a valid signature, or one that also skips both checks.
    ///
    /// # Panics
    /// If the two signings differ or the signature doesn't verify: a fault
    /// while signing. And, never in practice, if ML-DSA can't sign: it
    /// refuses a context over 255 bytes, and the composite's label is fixed
    /// and short; its signing loop gives up only after thousands of tries,
    /// far past FIPS 204 Table 3's 814, beyond which failure has
    /// probability 2⁻²⁵⁶ or less.
    #[must_use]
    pub fn sign(&self, message: &[u8]) -> [u8; SIG_BYTES] {
        let signature = self.sign_once(message);
        // Kept from being merged with the first; and `assert!`, not
        // `assert_eq!`, which would print both signatures, the very pair a
        // fault would leak the key through.
        let again = core::hint::black_box(self).sign_once(core::hint::black_box(message));
        assert!(
            again == signature,
            "two signings of one message differ: a fault while signing"
        );
        // Verified over `message`, not a representative reused from
        // signing, so a fault in that is caught too.
        assert!(
            self.0.public.verify(message, &signature),
            "a signature that doesn't verify: a fault while signing"
        );
        signature
    }

    fn sign_once(&self, message: &[u8]) -> [u8; SIG_BYTES] {
        let representative = representative(message);
        let mldsa = self
            .0
            .mldsa
            .sign_deterministic(&representative, LABEL)
            .expect("ML-DSA signs: a short context, and a signing loop that ends");
        let ed25519 = self.0.ed25519.sign(&representative);
        let mut signature = [0; SIG_BYTES];
        signature[..MLDSA_SIG_BYTES].copy_from_slice(&mldsa.encode());
        signature[MLDSA_SIG_BYTES..].copy_from_slice(&ed25519.to_bytes());
        signature
    }
}

impl std::fmt::Debug for SigSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SigSecret(<redacted>)")
    }
}

/// A composite public key whose Ed25519 half is a usable key.
#[derive(Clone, Debug, PartialEq)]
pub struct SigPublic(Box<PublicKeys>);

#[derive(Clone, Debug, PartialEq)]
struct PublicKeys {
    mldsa: ml_dsa::VerifyingKey<MlDsa65>,
    ed25519: ed25519_dalek::VerifyingKey,
}

impl SigPublic {
    /// The public key with these bytes.
    ///
    /// # Errors
    /// [`HybridError::InvalidPublicKey`] if the Ed25519 half isn't a usable
    /// key (not a curve point, or of small order). Every 1,952 bytes decode
    /// as an ML-DSA-65 key (FIPS 204's `pkDecode` is total).
    ///
    /// # Panics
    /// Never: both halves' lengths are fixed.
    pub fn from_bytes(bytes: &[u8; SIG_PUBLIC_BYTES]) -> Result<Self, HybridError> {
        let (mldsa, ed25519) = bytes.split_at(MLDSA_PUBLIC_BYTES);
        let ed25519: &[u8; ED25519_PUBLIC_BYTES] =
            ed25519.try_into().expect("the Ed25519 half's length");
        if !crate::keys::ed25519_public_key_is_usable(ed25519) {
            return Err(HybridError::InvalidPublicKey);
        }
        let ed25519 = ed25519_dalek::VerifyingKey::from_bytes(ed25519)
            .map_err(|_| HybridError::InvalidPublicKey)?;
        let mldsa =
            EncodedVerifyingKey::<MlDsa65>::try_from(mldsa).expect("the ML-DSA half's length");
        Ok(Self(Box::new(PublicKeys {
            mldsa: ml_dsa::VerifyingKey::decode(&mldsa),
            ed25519,
        })))
    }

    /// The Ed25519 half of the composite key whose bytes are `bytes`, as
    /// those bytes hold it, without reading the key.
    ///
    /// # Panics
    /// Never: the half's length is fixed.
    #[must_use]
    pub fn ed25519_half_of(bytes: &[u8; SIG_PUBLIC_BYTES]) -> [u8; ED25519_PUBLIC_BYTES] {
        bytes[MLDSA_PUBLIC_BYTES..]
            .try_into()
            .expect("the Ed25519 half's length")
    }

    /// The key's bytes.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; SIG_PUBLIC_BYTES] {
        let mut bytes = [0; SIG_PUBLIC_BYTES];
        bytes[..MLDSA_PUBLIC_BYTES].copy_from_slice(&self.0.mldsa.encode());
        bytes[MLDSA_PUBLIC_BYTES..].copy_from_slice(self.0.ed25519.as_bytes());
        bytes
    }

    /// Whether `signature` is this key's over `message`: RFC 10073's
    /// `Verify(pk, M, s, ctx)` with an empty ctx. True only if both halves
    /// verify, each strictly.
    ///
    /// # Panics
    /// Never: the halves' lengths are fixed once the whole is checked.
    #[must_use]
    pub fn verify(&self, message: &[u8], signature: &[u8]) -> bool {
        let Ok(signature) = <&[u8; SIG_BYTES]>::try_from(signature) else {
            return false;
        };
        let (mldsa, ed25519) = signature.split_at(MLDSA_SIG_BYTES);
        let Ok(mldsa) = ml_dsa::Signature::<MlDsa65>::try_from(mldsa) else {
            return false;
        };
        let ed25519 = ed25519_dalek::Signature::from_bytes(
            ed25519.try_into().expect("the Ed25519 half's length"),
        );
        let representative = representative(message);
        self.0
            .mldsa
            .verify_with_context(&representative, LABEL, &mldsa)
            && self
                .0
                .ed25519
                .verify_strict(&representative, &ed25519)
                .is_ok()
    }
}

/// RFC 10073's message representative with an empty context:
/// `Prefix || Label || 0x00 || SHA-512(message)`.
fn representative(message: &[u8]) -> [u8; REPRESENTATIVE_BYTES] {
    let mut representative = [0; REPRESENTATIVE_BYTES];
    let (prefix, rest) = representative.split_at_mut(PREFIX.len());
    prefix.copy_from_slice(PREFIX);
    let (label, rest) = rest.split_at_mut(LABEL.len());
    label.copy_from_slice(LABEL);
    let (context_length, digest) = rest.split_at_mut(CONTEXT_LENGTH_BYTES);
    context_length[0] = EMPTY_CONTEXT_LENGTH;
    digest.copy_from_slice(&Sha512::digest(message));
    representative
}

#[cfg(test)]
mod tests {
    use zeroize::Zeroizing;

    use super::*;
    use crate::hybrid::test_support::{hex, on_platform_thread, records};
    use crate::random::OneBlock;

    /// ML-DSA's hedged signing draws one 32-byte `rnd` per signature (FIPS
    /// 204 Algorithm 2).
    const MLDSA_RND_BYTES: usize = 32;

    fn composite_vector() -> std::collections::HashMap<String, String> {
        records(include_str!("vectors/composite_mldsa65_ed25519.txt")).remove(0)
    }

    #[test]
    fn the_rfc_vector_reproduces() {
        on_platform_thread(|| {
            let vector = composite_vector();
            let message = hex(&vector["message"]);
            let secret = SigSecret::from_seeds(&hex(&vector["sk"]).try_into().expect("64 bytes"));
            let public = secret.public_key();
            assert_eq!(public.to_bytes().as_slice(), hex(&vector["pk"]));
            let parsed = SigPublic::from_bytes(&public.to_bytes()).expect("usable");
            assert_eq!(&parsed, public);
            assert!(public.verify(&message, &hex(&vector["s"])));
            // Signed over the appendix's non-empty context: not Keys'.
            assert!(!public.verify(&message, &hex(&vector["s_with_context"])));
            let ours = secret.sign(&message);
            assert!(public.verify(&message, &ours));
            assert_eq!(secret.sign(&message), ours);
            assert!(!public.verify(b"another message", &ours));
        });
    }

    #[test]
    fn neither_half_alone_verifies() {
        on_platform_thread(|| {
            let vector = composite_vector();
            let message = hex(&vector["message"]);
            let public = SigPublic::from_bytes(&hex(&vector["pk"]).try_into().expect("length"))
                .expect("usable");
            let valid = hex(&vector["s"]);
            // A valid ML-DSA half with the Ed25519 half emptied, and the other
            // way round.
            let mut mldsa_only = valid.clone();
            mldsa_only[MLDSA_SIG_BYTES..].fill(0);
            assert!(!public.verify(&message, &mldsa_only));
            let mut ed25519_only = valid.clone();
            ed25519_only[..MLDSA_SIG_BYTES].fill(0);
            assert!(!public.verify(&message, &ed25519_only));
            // Each half valid, but over different messages.
            let secret = SigSecret::from_seeds(&hex(&vector["sk"]).try_into().expect("64 bytes"));
            let other = secret.sign(b"another message");
            let mut spliced = valid.clone();
            spliced[MLDSA_SIG_BYTES..].copy_from_slice(&other[MLDSA_SIG_BYTES..]);
            assert!(!public.verify(&message, &spliced));
            let mut spliced = other.to_vec();
            spliced[MLDSA_SIG_BYTES..].copy_from_slice(&valid[MLDSA_SIG_BYTES..]);
            assert!(!public.verify(&message, &spliced));
            // Wrong lengths.
            assert!(!public.verify(&message, &valid[..SIG_BYTES - 1]));
            assert!(!public.verify(&message, &[valid.as_slice(), &[0]].concat()));
        });
    }

    #[test]
    fn a_non_canonical_ed25519_half_is_refused() {
        // S + L: the same signature to a lax verifier, refused by a strict one.
        const L: [u8; 32] = [
            0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9,
            0xde, 0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
        ];
        on_platform_thread(|| {
            let secret = SigSecret::generate().expect("rng");
            let mut signature = secret.sign(b"m");
            let s = &mut signature[MLDSA_SIG_BYTES + 32..];
            let mut carry = 0u16;
            for (byte, l) in s.iter_mut().zip(L) {
                let sum = u16::from(*byte) + u16::from(l) + carry;
                *byte = sum.to_le_bytes()[0];
                carry = sum >> 8;
            }
            assert!(!secret.public_key().verify(b"m", &signature));
        });
    }

    #[test]
    fn an_unusable_ed25519_half_is_refused() {
        let secret = SigSecret::generate().expect("rng");
        let mut bytes = secret.public_key().to_bytes();
        // The identity point: small order.
        bytes[MLDSA_PUBLIC_BYTES..].copy_from_slice(&{
            let mut identity = [0; 32];
            identity[0] = 1;
            identity
        });
        assert_eq!(
            SigPublic::from_bytes(&bytes),
            Err(HybridError::InvalidPublicKey)
        );
    }

    #[test]
    fn ml_dsa_keygen_vectors_reproduce() {
        on_platform_thread(|| {
            for vector in records(include_str!("vectors/mldsa65_keygen.txt")) {
                let mut seeds = [0; SIG_SECRET_BYTES];
                seeds[..MLDSA_SEED_BYTES].copy_from_slice(&hex(&vector["seed"]));
                seeds[MLDSA_SEED_BYTES..].fill(7);
                let public = SigSecret::from_seeds(&seeds).public_key().to_bytes();
                assert_eq!(
                    &public[..MLDSA_PUBLIC_BYTES],
                    hex(&vector["pk"]),
                    "tcId {}",
                    vector["tcId"]
                );
            }
        });
    }

    #[test]
    #[allow(deprecated)] // `from_expanded`: ACVP gives the expanded key.
    fn ml_dsa_hedged_signing_vectors_reproduce_through_our_rng() {
        on_platform_thread(|| {
            for vector in records(include_str!("vectors/mldsa65_siggen.txt")) {
                let key = ExpandedSigningKey::<MlDsa65>::from_expanded(
                    &hex(&vector["sk"]).as_slice().try_into().expect("length"),
                );
                let mut rng = OneBlock::<MLDSA_RND_BYTES>::new(Zeroizing::new(
                    hex(&vector["rnd"]).try_into().expect("32 bytes"),
                ));
                let signature = key
                    .sign_randomized(&hex(&vector["message"]), &hex(&vector["context"]), &mut rng)
                    .expect("signs");
                assert_eq!(
                    signature.encode().as_slice(),
                    hex(&vector["signature"]),
                    "tcId {}",
                    vector["tcId"]
                );
            }
        });
    }

    #[test]
    fn ml_dsa_verification_vectors_reproduce() {
        on_platform_thread(|| {
            let vectors = records(include_str!("vectors/mldsa65_sigver.txt"));
            assert!(vectors.iter().any(|v| v["passed"] == "false"));
            for vector in vectors {
                let key = ml_dsa::VerifyingKey::<MlDsa65>::decode(
                    &hex(&vector["pk"]).as_slice().try_into().expect("length"),
                );
                let verified =
                    ml_dsa::Signature::<MlDsa65>::try_from(hex(&vector["signature"]).as_slice())
                        .is_ok_and(|signature| {
                            key.verify_with_context(
                                &hex(&vector["message"]),
                                &hex(&vector["context"]),
                                &signature,
                            )
                        });
                assert_eq!(
                    verified,
                    vector["passed"] == "true",
                    "tcId {} ({})",
                    vector["tcId"],
                    vector["reason"]
                );
            }
        });
    }

    /// The property `sign` promises and callers rely on: one key, one
    /// message, one signature, whether the key was just generated or read
    /// back from its seeds. Fails loudly if a crate update turns hedging
    /// back on.
    #[test]
    fn signing_is_deterministic() {
        on_platform_thread(|| {
            let secret = SigSecret::generate().expect("rng");
            let first = secret.sign(b"m");
            assert_eq!(secret.sign(b"m"), first);
            let read_back = SigSecret::from_seeds(secret.as_seeds());
            assert_eq!(read_back.sign(b"m"), first);
            assert_ne!(secret.sign(b"n"), first);
        });
    }

    /// The SHA-256 of our signature of the RFC 10073 vector's message under
    /// its key. The vector's own signature differs (it wasn't signed with a
    /// zero `rnd`); this pins the bytes we sign, so a dependency update that
    /// changes them fails here.
    const KNOWN_SIGNATURE_SHA256: &str =
        "15e1344fb8180408e0dd32b1dd16f71e056ab5ae2591b85856de47bee104f8a3";

    #[test]
    fn a_known_key_signs_a_known_signature() {
        on_platform_thread(|| {
            let vector = composite_vector();
            let secret = SigSecret::from_seeds(&hex(&vector["sk"]).try_into().expect("64 bytes"));
            let ours = secret.sign(&hex(&vector["message"]));
            assert_eq!(
                sha2::Sha256::digest(ours).as_slice(),
                hex(KNOWN_SIGNATURE_SHA256).as_slice()
            );
            // The Ed25519 half is deterministic either way, so it is the
            // vector's; the ML-DSA half isn't.
            let theirs = hex(&vector["s"]);
            assert_eq!(ours[MLDSA_SIG_BYTES..], theirs[MLDSA_SIG_BYTES..]);
            assert_ne!(ours[..MLDSA_SIG_BYTES], theirs[..MLDSA_SIG_BYTES]);
        });
    }

    /// The deterministic variant is the hedged one with `rnd` 32 zero bytes
    /// (FIPS 204 Algorithm 2, line 5), so the hedged path the ACVP vectors
    /// pin is the path our signatures take.
    #[test]
    #[allow(deprecated)] // `from_expanded`: ACVP gives the expanded key.
    fn deterministic_signing_is_hedged_signing_with_a_zero_rnd() {
        on_platform_thread(|| {
            for vector in records(include_str!("vectors/mldsa65_siggen.txt")) {
                let key = ExpandedSigningKey::<MlDsa65>::from_expanded(
                    &hex(&vector["sk"]).as_slice().try_into().expect("length"),
                );
                let (message, context) = (hex(&vector["message"]), hex(&vector["context"]));
                let mut zero =
                    OneBlock::<MLDSA_RND_BYTES>::new(Zeroizing::new([0; MLDSA_RND_BYTES]));
                let hedged = key
                    .sign_randomized(&message, &context, &mut zero)
                    .expect("signs");
                let deterministic = key.sign_deterministic(&message, &context).expect("signs");
                assert_eq!(
                    deterministic.encode(),
                    hedged.encode(),
                    "tcId {}",
                    vector["tcId"]
                );
            }
        });
    }

    #[test]
    fn the_message_representative_is_the_rfcs() {
        let representative = representative(b"\x00\x01\x02");
        assert_eq!(&representative[..32], b"CompositeAlgorithmSignatures2025");
        assert_eq!(&representative[32..62], b"COMPSIG-MLDSA65-Ed25519-SHA512");
        assert_eq!(representative[62], 0);
        assert_eq!(representative[63..], Sha512::digest(b"\x00\x01\x02")[..]);
    }

    #[test]
    fn seeds_round_trip_and_never_print() {
        let secret = SigSecret::generate().expect("rng");
        let again = SigSecret::from_seeds(secret.as_seeds());
        assert_eq!(again.public_key(), secret.public_key());
        assert_eq!(format!("{secret:?}"), "SigSecret(<redacted>)");
    }

    #[test]
    fn seeds_leave_no_copy_in_freed_memory() {
        crate::heap_watch::start();
        let secret = SigSecret::generate().expect("rng");
        let (mldsa_seed, ed25519_seed) = secret.as_seeds().split_at(MLDSA_SEED_BYTES);
        crate::heap_watch::register(mldsa_seed);
        crate::heap_watch::register(ed25519_seed);
        let signature = secret.sign(b"m");
        assert!(secret.public_key().verify(b"m", &signature));
        drop(secret);
        assert_eq!(
            crate::heap_watch::finish(),
            0,
            "a block was freed holding a seed"
        );
    }
}
