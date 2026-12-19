//! The recovery key: SLH-DSA-SHA2-128s (FIPS 205), derived from the
//! recovery secret.
//!
//! A separable piece: nothing else in the seam depends on it, so choosing a
//! different recovery signature means deleting this file, its vector file
//! and the `slh-dsa` dependency.

use slh_dsa::Sha2_128s;
use zeroize::Zeroizing;

use super::HybridError;
use crate::kdf::hkdf_sha256;
use crate::keys::RecoverySecret;

/// SLH-DSA-SHA2-128s's security parameter n: each seed is n bytes.
const N: usize = 16;
/// SK.seed, SK.prf and PK.seed, in that order.
const SEEDS_BYTES: usize = 3 * N;
/// A recovery public key: PK.seed then PK.root.
pub const RECOVERY_PUBLIC_BYTES: usize = 2 * N;
/// A recovery signature.
pub const RECOVERY_SIG_BYTES: usize = 7856;
/// The HKDF salt and info that turn the recovery secret into the seeds.
pub(crate) const DERIVATION_SALT: &[u8] = b"keys recovery key v2";
pub(crate) const DERIVATION_INFO: &[u8] = b"slh-dsa-sha2-128s seeds";
/// Keys' application context: always empty; its own domain separation is in
/// the message.
const CONTEXT: &[u8] = b"";

/// The recovery signing key, derived from the recovery secret. Its seeds
/// are wiped on drop; it is never printed.
pub struct RecoverySig(Box<slh_dsa::SigningKey<Sha2_128s>>);

impl RecoverySig {
    /// The recovery key of `secret`: `HKDF-SHA256(salt = "keys recovery key
    /// v2", ikm = secret, info = "slh-dsa-sha2-128s seeds")`, 48 bytes cut
    /// into SK.seed, SK.prf and PK.seed, fed to FIPS 205's
    /// `slh_keygen_internal`.
    #[must_use]
    pub fn derive(secret: &RecoverySecret) -> Self {
        Self::from_seeds(&hkdf_sha256(
            DERIVATION_SALT,
            secret.as_bytes(),
            DERIVATION_INFO,
        ))
    }

    fn from_seeds(seeds: &Zeroizing<[u8; SEEDS_BYTES]>) -> Self {
        let (sk_seed, rest) = seeds.split_at(N);
        let (sk_prf, pk_seed) = rest.split_at(N);
        Self(Box::new(slh_dsa::SigningKey::slh_keygen_internal(
            sk_seed, sk_prf, pk_seed,
        )))
    }

    /// The recovery public key.
    #[must_use]
    pub fn public_key(&self) -> [u8; RECOVERY_PUBLIC_BYTES] {
        self.0.as_ref().as_ref().to_bytes().into()
    }

    /// Signs `message`, hedged: a fresh 16-byte `opt_rand` per signature
    /// (FIPS 205 Algorithm 19).
    ///
    /// # Errors
    /// [`HybridError::Random`] if the system random source fails.
    pub fn sign(&self, message: &[u8]) -> Result<[u8; RECOVERY_SIG_BYTES], HybridError> {
        let mut opt_rand = Zeroizing::new([0; N]);
        crate::random::fill(opt_rand.as_mut()).map_err(|_| HybridError::Random)?;
        Ok(sign_with(&self.0, message, CONTEXT, &opt_rand))
    }

    /// Whether `signature` is `public`'s over `message`.
    #[must_use]
    pub fn verify(public: &[u8; RECOVERY_PUBLIC_BYTES], message: &[u8], signature: &[u8]) -> bool {
        let Ok(key) = slh_dsa::VerifyingKey::<Sha2_128s>::try_from(public.as_slice()) else {
            return false;
        };
        let Ok(signature) = slh_dsa::Signature::<Sha2_128s>::try_from(signature) else {
            return false;
        };
        key.try_verify_with_context(message, CONTEXT, &signature)
            .is_ok()
    }
}

fn sign_with(
    key: &slh_dsa::SigningKey<Sha2_128s>,
    message: &[u8],
    context: &[u8],
    opt_rand: &[u8; N],
) -> [u8; RECOVERY_SIG_BYTES] {
    key.try_sign_with_context(message, context, Some(opt_rand))
        .expect("a context of at most 255 bytes")
        .to_bytes()
        .into()
}

impl std::fmt::Debug for RecoverySig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never the key's own `Debug`, which prints its seeds.
        f.write_str("RecoverySig(<redacted>)")
    }
}

#[cfg(test)]
mod tests {
    use sha2::{Digest as _, Sha256};

    use super::*;
    use crate::hybrid::test_support::{hex, on_platform_thread, records};

    #[test]
    fn the_fips_205_vectors_reproduce() {
        on_platform_thread(|| {
            let vectors = records(include_str!("vectors/slh_dsa_sha2_128s.txt"));
            let mut keygens = 0;
            let mut signatures = 0;
            for vector in vectors {
                if vector.contains_key("pk_seed") {
                    let seeds: Vec<u8> =
                        [&vector["sk_seed"], &vector["sk_prf"], &vector["pk_seed"]]
                            .iter()
                            .flat_map(|field| hex(field))
                            .collect();
                    let key = RecoverySig::from_seeds(&Zeroizing::new(
                        seeds.try_into().expect("48 bytes"),
                    ));
                    assert_eq!(
                        key.public_key().as_slice(),
                        hex(&vector["pk"]),
                        "tcId {}",
                        vector["tcId"]
                    );
                    keygens += 1;
                } else {
                    let key =
                        slh_dsa::SigningKey::<Sha2_128s>::try_from(hex(&vector["sk"]).as_slice())
                            .expect("a signing key");
                    let signature = sign_with(
                        &key,
                        &hex(&vector["message"]),
                        &hex(&vector["context"]),
                        &hex(&vector["opt_rand"]).try_into().expect("16 bytes"),
                    );
                    assert_eq!(
                        signature.as_slice(),
                        hex(&vector["signature"]),
                        "tcId {}",
                        vector["tcId"]
                    );
                    signatures += 1;
                }
            }
            assert!(keygens > 0 && signatures > 0);
        });
    }

    #[test]
    fn the_fips_205_verification_vectors_reproduce() {
        on_platform_thread(|| {
            let vectors = records(include_str!("vectors/slh_dsa_sha2_128s_sigver.txt"));
            assert!(vectors.iter().any(|v| v["passed"] == "true"));
            for vector in vectors {
                let key =
                    slh_dsa::VerifyingKey::<Sha2_128s>::try_from(hex(&vector["pk"]).as_slice())
                        .expect("a verifying key");
                let verified =
                    slh_dsa::Signature::<Sha2_128s>::try_from(hex(&vector["signature"]).as_slice())
                        .is_ok_and(|signature| {
                            key.try_verify_with_context(
                                &hex(&vector["message"]),
                                &hex(&vector["context"]),
                                &signature,
                            )
                            .is_ok()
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

    fn secret(byte: u8) -> RecoverySecret {
        RecoverySecret::from_bytes(&[byte; crate::keys::RECOVERY_SECRET_BYTES])
    }

    #[test]
    fn the_derivation_is_hkdf_then_keygen() {
        let mut seeds = [0u8; SEEDS_BYTES];
        hkdf::Hkdf::<Sha256>::new(
            Some(DERIVATION_SALT),
            &[5; crate::keys::RECOVERY_SECRET_BYTES],
        )
        .expand(DERIVATION_INFO, &mut seeds)
        .expect("within RFC 5869's limit");
        let expected = slh_dsa::SigningKey::<Sha2_128s>::slh_keygen_internal(
            &seeds[..N],
            &seeds[N..2 * N],
            &seeds[2 * N..],
        );
        assert_eq!(
            RecoverySig::derive(&secret(5)).public_key(),
            <[u8; RECOVERY_PUBLIC_BYTES]>::from(expected.as_ref().to_bytes())
        );
        assert_ne!(
            RecoverySig::derive(&secret(6)).public_key(),
            RecoverySig::derive(&secret(5)).public_key()
        );
    }

    /// The recovery code `008J-4CT4-ANK7-F24S-NAXW-SQFE-ZWXR` (the secret
    /// 00 11 22 … ff) derives this key, as keyhole's
    /// `account-recovery-code.sh` checks through a typed code too. The seeds
    /// were computed independently (RFC 5869 over Python's hmac); PK.seed,
    /// the key's first half, is their last sixteen bytes, and PK.root is
    /// the FIPS 205 key generation the ACVP vectors above pin.
    #[test]
    fn a_known_secret_derives_a_known_key() {
        let secret = RecoverySecret::from_bytes(&[
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff,
        ]);
        let seeds = hkdf_sha256::<SEEDS_BYTES>(DERIVATION_SALT, secret.as_bytes(), DERIVATION_INFO);
        assert_eq!(seeds.as_slice(), hex(KNOWN_SEEDS));
        let public = RecoverySig::derive(&secret).public_key();
        assert_eq!(public.as_slice(), hex(KNOWN_PUBLIC));
        assert_eq!(&public[..N], &seeds[2 * N..]);
    }

    const KNOWN_SEEDS: &str = "2d0ed628c1889e40e0db5a7d78ac6f8f8c8e190055132391870bc03ca1c98aaf\
                               9145f1b1ef659d7fb0d53925c2779526";
    const KNOWN_PUBLIC: &str = "9145f1b1ef659d7fb0d53925c2779526012fe341dbb1d97c6634826d7df6e17b";

    /// The known secret's signature of a fixed message under a fixed
    /// `opt_rand`, by SHA-256. The public key doesn't depend on SK.prf, so
    /// only a signature pins where the derivation puts it. This
    /// implementation's own output: it guards against drift.
    #[test]
    fn a_known_secret_signs_a_known_signature() {
        on_platform_thread(|| {
            let secret = RecoverySecret::from_bytes(&[
                0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
                0xee, 0xff,
            ]);
            let key = RecoverySig::derive(&secret);
            let signature = sign_with(&key.0, KNOWN_MESSAGE, CONTEXT, &KNOWN_OPT_RAND);
            assert!(RecoverySig::verify(
                &key.public_key(),
                KNOWN_MESSAGE,
                &signature
            ));
            assert_eq!(
                Sha256::digest(signature).as_slice(),
                hex(KNOWN_SIGNATURE_SHA256)
            );
        });
    }

    const KNOWN_MESSAGE: &[u8] = b"keys recovery known answer";
    const KNOWN_OPT_RAND: [u8; N] = [0x5a; N];
    const KNOWN_SIGNATURE_SHA256: &str =
        "f0a74e70d70be75042fd889e5e6aad18b01a3a7481f3bd2bde7a68b614d9c719";

    #[test]
    fn a_signature_verifies_only_as_signed() {
        on_platform_thread(|| {
            let key = RecoverySig::derive(&secret(1));
            let public = key.public_key();
            let signature = key.sign(b"statement").expect("rng");
            assert!(RecoverySig::verify(&public, b"statement", &signature));
            assert!(!RecoverySig::verify(&public, b"another", &signature));
            assert!(!RecoverySig::verify(
                &RecoverySig::derive(&secret(2)).public_key(),
                b"statement",
                &signature
            ));
            let mut tampered = signature;
            tampered[RECOVERY_SIG_BYTES - 1] ^= 1;
            assert!(!RecoverySig::verify(&public, b"statement", &tampered));
            assert!(!RecoverySig::verify(&public, b"statement", &signature[1..]));
            // Hedged: two signatures differ.
            assert_ne!(key.sign(b"statement").expect("rng"), signature);
        });
    }

    #[test]
    fn it_never_prints_and_a_failing_source_is_an_error() {
        let key = RecoverySig::derive(&secret(1));
        assert_eq!(format!("{key:?}"), "RecoverySig(<redacted>)");
        crate::random::scripted::with_seed(b"failing", || {
            crate::random::scripted::set_failing(true);
            assert_eq!(key.sign(b"m").err(), Some(HybridError::Random));
        });
    }

    #[test]
    fn seeds_leave_no_copy_in_freed_memory() {
        let secret = secret(9);
        let seeds = hkdf_sha256::<SEEDS_BYTES>(DERIVATION_SALT, secret.as_bytes(), DERIVATION_INFO);
        crate::heap_watch::start();
        crate::heap_watch::register(&seeds[..N]);
        crate::heap_watch::register(&seeds[N..2 * N]);
        let key = RecoverySig::derive(&secret);
        let _ = key.sign(b"m").expect("rng");
        drop(key);
        assert_eq!(
            crate::heap_watch::finish(),
            0,
            "a block was freed holding a seed"
        );
    }
}
