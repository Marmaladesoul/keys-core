//! Sealing to a key: HPKE base mode with the X-Wing KEM.

use hpke::aead::AesGcm256;
use hpke::kdf::HkdfSha256;
use hpke::kem::XWing;
use hpke::{Deserializable, Kem as _, OpModeR, OpModeS, Serializable};
use zeroize::Zeroizing;

use super::HybridError;
use crate::random::OneBlock;
use crate::secret::Secret;

/// An X-Wing private key: its 32-byte seed (draft-connolly-cfrg-xwing-kem's
/// decapsulation key).
pub const KEM_SECRET_BYTES: usize = 32;
/// An X-Wing public key: the ML-KEM-768 encapsulation key, then the X25519
/// public key.
pub const KEM_PUBLIC_BYTES: usize = 1216;
/// The X25519 public key at the end of an X-Wing public key.
pub const X25519_PUBLIC_BYTES: usize = 32;
/// An X-Wing ciphertext: the ML-KEM-768 ciphertext, then the X25519
/// ephemeral public key.
pub const KEM_CIPHERTEXT_BYTES: usize = 1120;
/// An X-Wing shared secret.
pub const KEM_SHARED_SECRET_BYTES: usize = 32;
/// The suite byte every envelope starts with: HPKE base mode, X-Wing,
/// HKDF-SHA256, AES-256-GCM. A future suite is a new byte, never a guess.
pub const SUITE_XWING_AES256GCM: u8 = 0x02;
/// AES-256-GCM's tag.
const TAG_BYTES: usize = 16;
/// What [`seal_export`] and [`open_export`] export: one hash length of
/// HKDF-SHA256, a 256-bit key.
pub const EXPORT_BYTES: usize = 32;
/// What [`seal`] adds to a plaintext: the suite byte, the encapsulation and
/// the tag.
pub const SEAL_OVERHEAD_BYTES: usize = 1 + KEM_CIPHERTEXT_BYTES + TAG_BYTES;
/// X-Wing's encapsulation draws 64 bytes in one go: ML-KEM's 32, then the
/// X25519 ephemeral key's 32.
const ENCAPSULATION_RANDOMNESS_BYTES: usize = 64;

type PrivateKey = <XWing as hpke::Kem>::PrivateKey;
type PublicKey = <XWing as hpke::Kem>::PublicKey;
type EncappedKey = <XWing as hpke::Kem>::EncappedKey;

/// An X-Wing private key, held as its seed in an allocation of its own,
/// wiped on drop and never printed.
pub struct KemSecret(Secret<KEM_SECRET_BYTES>);

impl KemSecret {
    /// The key with this seed. The caller still owns, and must wipe, `seed`.
    #[must_use]
    pub fn from_seed(seed: &[u8; KEM_SECRET_BYTES]) -> Self {
        Self(Secret::copy_of(seed))
    }

    /// A fresh key from the system random source.
    ///
    /// # Errors
    /// [`HybridError::Random`] if the system random source fails.
    pub fn generate() -> Result<Self, HybridError> {
        let mut seed = Secret::zeroed();
        crate::random::fill(seed.as_mut()).map_err(|_| HybridError::Random)?;
        Ok(Self(seed))
    }

    /// The seed, for the caller's stored form.
    #[must_use]
    pub fn as_seed(&self) -> &[u8; KEM_SECRET_BYTES] {
        self.0.as_bytes()
    }

    /// The public key.
    #[must_use]
    pub fn public_key(&self) -> KemPublic {
        KemPublic::from_key(XWing::sk_to_pk(&self.private_key()))
    }

    /// The seed as `hpke`'s private key: deserialised directly, never
    /// through `DeriveKeyPair`.
    fn private_key(&self) -> PrivateKey {
        PrivateKey::from_bytes(self.0.as_bytes()).expect("any 32 bytes are an X-Wing seed")
    }
}

impl std::fmt::Debug for KemSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("KemSecret(<redacted>)")
    }
}

/// An X-Wing public key that passed ML-KEM's encapsulation-key check, with
/// its byte form beside it (callers bind and write the bytes far more often
/// than they seal).
#[derive(Clone)]
pub struct KemPublic {
    key: Box<PublicKey>,
    bytes: Box<[u8; KEM_PUBLIC_BYTES]>,
}

impl PartialEq for KemPublic {
    fn eq(&self, other: &Self) -> bool {
        self.bytes == other.bytes
    }
}

impl Eq for KemPublic {}

impl std::fmt::Debug for KemPublic {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // 1,216 bytes: the first eight tell keys apart in a test's output.
        write!(f, "KemPublic(")?;
        for byte in &self.bytes[..8] {
            write!(f, "{byte:02x}")?;
        }
        write!(f, "…)")
    }
}

impl KemPublic {
    fn from_key(key: PublicKey) -> Self {
        let bytes = Box::new(key.to_bytes().into());
        Self {
            key: Box::new(key),
            bytes,
        }
    }

    /// The public key with these bytes.
    ///
    /// # Errors
    /// [`HybridError::InvalidPublicKey`] if the ML-KEM-768 half fails FIPS
    /// 203's encapsulation-key check (a coefficient not reduced mod q), or
    /// the X25519 half isn't a usable key (of small order, or not canonical),
    /// which would leave X-Wing's secret resting on ML-KEM alone.
    ///
    /// # Panics
    /// Never: the X25519 half's length is fixed.
    pub fn from_bytes(bytes: &[u8; KEM_PUBLIC_BYTES]) -> Result<Self, HybridError> {
        let x25519: &[u8; X25519_PUBLIC_BYTES] = bytes[KEM_PUBLIC_BYTES - X25519_PUBLIC_BYTES..]
            .try_into()
            .expect("the X25519 half's length");
        if !crate::keys::x25519_public_key_is_usable(x25519) {
            return Err(HybridError::InvalidPublicKey);
        }
        PublicKey::from_bytes(bytes)
            .map(Self::from_key)
            .map_err(|_| HybridError::InvalidPublicKey)
    }

    /// The key's bytes.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; KEM_PUBLIC_BYTES] {
        *self.bytes
    }

    /// The key's bytes, borrowed.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; KEM_PUBLIC_BYTES] {
        &self.bytes
    }
}

/// Seals `plaintext` to `recipient` under `info`, binding `aad`: HPKE base
/// mode, single shot. The envelope is the suite byte, the encapsulation and
/// the AEAD ciphertext; the suite byte is bound into the associated data.
/// Anyone holding `recipient` can seal, so an envelope says nothing about
/// who sealed it.
///
/// # Errors
/// [`HybridError::Random`] if the system random source fails,
/// [`HybridError::Seal`] if the plaintext is beyond the AEAD's limit.
pub fn seal(
    recipient: &KemPublic,
    info: &[u8],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, HybridError> {
    let rng = OneBlock::draw().map_err(|_| HybridError::Random)?;
    seal_with(recipient, info, aad, plaintext, rng)
}

fn seal_with(
    recipient: &KemPublic,
    info: &[u8],
    aad: &[u8],
    plaintext: &[u8],
    mut rng: OneBlock<ENCAPSULATION_RANDOMNESS_BYTES>,
) -> Result<Vec<u8>, HybridError> {
    let (enc, ciphertext) = hpke::single_shot_seal_with_rng::<AesGcm256, HkdfSha256, XWing>(
        &OpModeS::Base,
        &recipient.key,
        info,
        plaintext,
        &suite_aad(aad),
        &mut rng,
    )
    .map_err(|_| HybridError::Seal)?;
    let mut sealed = Vec::with_capacity(SEAL_OVERHEAD_BYTES + plaintext.len());
    sealed.push(SUITE_XWING_AES256GCM);
    sealed.extend_from_slice(&enc.to_bytes());
    sealed.extend_from_slice(&ciphertext);
    Ok(sealed)
}

/// Opens an envelope sealed to `recipient` under `info`, binding `aad`. The
/// plaintext is wiped when dropped. `None` if it doesn't open: another
/// recipient, `info` or `aad`, another suite, or any change to the envelope.
#[must_use]
pub fn open(
    recipient: &KemSecret,
    info: &[u8],
    aad: &[u8],
    sealed: &[u8],
) -> Option<Zeroizing<Vec<u8>>> {
    let (&suite, rest) = sealed.split_first()?;
    if suite != SUITE_XWING_AES256GCM {
        return None;
    }
    let (enc, ciphertext) = rest.split_at_checked(KEM_CIPHERTEXT_BYTES)?;
    if ciphertext.len() < TAG_BYTES {
        return None;
    }
    let enc = EncappedKey::from_bytes(enc).ok()?;
    hpke::single_shot_open::<AesGcm256, HkdfSha256, XWing>(
        &OpModeR::Base,
        &recipient.private_key(),
        &enc,
        info,
        ciphertext,
        &suite_aad(aad),
    )
    .ok()
    .map(Zeroizing::new)
}

/// The associated data the AEAD sees: the suite byte, then the caller's.
fn suite_aad(aad: &[u8]) -> Vec<u8> {
    [&[SUITE_XWING_AES256GCM], aad].concat()
}

/// Sets up HPKE base mode to `recipient` under `info` and fills `out` from
/// its export interface under `exporter_context`: the key to seal a stream
/// with, for a caller that seals more than one message under one
/// encapsulation. Returns the encapsulation to send beside it. No suite
/// byte is added: the caller binds its own suite into `info`. Every call
/// draws a fresh encapsulation.
///
/// # Errors
/// [`HybridError::Random`] if the system random source fails.
pub fn seal_export(
    recipient: &KemPublic,
    info: &[u8],
    exporter_context: &[u8],
    out: &mut [u8; EXPORT_BYTES],
) -> Result<[u8; KEM_CIPHERTEXT_BYTES], HybridError> {
    let rng = OneBlock::draw().map_err(|_| HybridError::Random)?;
    Ok(seal_export_with(
        recipient,
        info,
        exporter_context,
        out,
        rng,
    ))
}

fn seal_export_with(
    recipient: &KemPublic,
    info: &[u8],
    exporter_context: &[u8],
    out: &mut [u8; EXPORT_BYTES],
    mut rng: OneBlock<ENCAPSULATION_RANDOMNESS_BYTES>,
) -> [u8; KEM_CIPHERTEXT_BYTES] {
    let (enc, context) = hpke::setup_sender_with_rng::<AesGcm256, HkdfSha256, XWing>(
        &OpModeS::Base,
        &recipient.key,
        info,
        &mut rng,
    )
    .expect("X-Wing encapsulation is infallible");
    context
        .export(exporter_context, out)
        .expect("one hash length is within HPKE's export limit");
    enc.to_bytes().into()
}

/// The receiving side of [`seal_export`]: fills `out` from the export
/// interface of the context `enc` sets up for `recipient` under `info`.
/// X-Wing decapsulation never fails, so an encapsulation that wasn't made
/// for `recipient` under `info` gives an unrelated key, which the caller's
/// first authenticated decryption then refuses.
///
/// # Panics
/// Never: the encapsulation's length is fixed, X-Wing decapsulation is
/// total, and one hash length is within HPKE's export limit.
pub fn open_export(
    recipient: &KemSecret,
    enc: &[u8; KEM_CIPHERTEXT_BYTES],
    info: &[u8],
    exporter_context: &[u8],
    out: &mut [u8; EXPORT_BYTES],
) {
    let enc = EncappedKey::from_bytes(enc).expect("the encapsulation's length is fixed");
    hpke::setup_receiver::<AesGcm256, HkdfSha256, XWing>(
        &OpModeR::Base,
        &recipient.private_key(),
        &enc,
        info,
    )
    .expect("X-Wing decapsulation is infallible")
    .export(exporter_context, out)
    .expect("one hash length is within HPKE's export limit");
}

/// The bare X-Wing KEM, for an ephemeral key exchange: one side makes a
/// fresh [`KemSecret`] and sends its public key, the other encapsulates to
/// it, and both hold the same shared secret.
pub mod pairing_kem {
    use hpke::{Deserializable, Kem as _, Serializable};
    use zeroize::Zeroizing;

    use super::{
        ENCAPSULATION_RANDOMNESS_BYTES, EncappedKey, KEM_CIPHERTEXT_BYTES, KEM_SHARED_SECRET_BYTES,
        KemPublic, KemSecret, XWing,
    };
    use crate::hybrid::HybridError;
    use crate::random::OneBlock;

    /// Encapsulates to `recipient`: the ciphertext to send, and the shared
    /// secret, wiped on drop.
    ///
    /// # Errors
    /// [`HybridError::Random`] if the system random source fails.
    pub fn encapsulate(
        recipient: &KemPublic,
    ) -> Result<
        (
            [u8; KEM_CIPHERTEXT_BYTES],
            Zeroizing<[u8; KEM_SHARED_SECRET_BYTES]>,
        ),
        HybridError,
    > {
        let rng = OneBlock::draw().map_err(|_| HybridError::Random)?;
        Ok(encapsulate_with(recipient, rng))
    }

    pub(in crate::hybrid) fn encapsulate_with(
        recipient: &KemPublic,
        mut rng: OneBlock<ENCAPSULATION_RANDOMNESS_BYTES>,
    ) -> (
        [u8; KEM_CIPHERTEXT_BYTES],
        Zeroizing<[u8; KEM_SHARED_SECRET_BYTES]>,
    ) {
        let (shared, enc) = XWing::encap_with_rng(&recipient.key, None, &mut rng)
            .expect("X-Wing encapsulation is infallible");
        (enc.to_bytes().into(), Zeroizing::new(shared.0.into()))
    }

    /// The shared secret `ciphertext` carries to `recipient`, wiped on
    /// drop. X-Wing decapsulation never fails: a ciphertext that wasn't
    /// made for `recipient` gives an unrelated secret (ML-KEM's implicit
    /// rejection), which the protocol's key confirmation then refuses.
    ///
    /// # Panics
    /// Never: the ciphertext's length is fixed and X-Wing decapsulation is
    /// total.
    #[must_use]
    pub fn decapsulate(
        recipient: &KemSecret,
        ciphertext: &[u8; KEM_CIPHERTEXT_BYTES],
    ) -> Zeroizing<[u8; KEM_SHARED_SECRET_BYTES]> {
        let enc = EncappedKey::from_bytes(ciphertext).expect("the ciphertext's length is fixed");
        let shared = XWing::decap(&recipient.private_key(), None, &enc)
            .expect("X-Wing decapsulation is infallible");
        Zeroizing::new(shared.0.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hybrid::test_support::{hex, on_platform_thread, records};

    fn array<const N: usize>(bytes: &[u8]) -> [u8; N] {
        bytes.try_into().expect("the vector's length")
    }

    fn block<const N: usize>(bytes: &[u8]) -> OneBlock<N> {
        OneBlock::new(Zeroizing::new(array(bytes)))
    }

    #[test]
    fn the_x_wing_draft_vectors_reproduce_through_hpke() {
        on_platform_thread(|| {
            let vectors = records(include_str!("vectors/xwing.txt"));
            assert_eq!(vectors.len(), 3);
            for vector in vectors {
                let secret = KemSecret::from_seed(&array(&hex(&vector["seed"])));
                let public = secret.public_key();
                assert_eq!(public.to_bytes().as_slice(), hex(&vector["pk"]));
                let (ciphertext, shared) =
                    pairing_kem::encapsulate_with(&public, block(&hex(&vector["eseed"])));
                assert_eq!(ciphertext.as_slice(), hex(&vector["ct"]));
                assert_eq!(shared.as_slice(), hex(&vector["ss"]));
                assert_eq!(
                    pairing_kem::decapsulate(&secret, &ciphertext).as_slice(),
                    hex(&vector["ss"])
                );
            }
        });
    }

    #[test]
    fn the_hpke_pq_vector_reproduces_and_seal_draws_exactly_its_encapsulation() {
        on_platform_thread(|| {
            let vector = &records(include_str!("vectors/hpke_xwing.txt"))[0];
            let secret = KemSecret::from_seed(&array(&hex(&vector["skRm"])));
            let public = secret.public_key();
            assert_eq!(public.to_bytes().as_slice(), hex(&vector["pkRm"]));
            let (enc, shared) =
                pairing_kem::encapsulate_with(&public, block(&hex(&vector["ikmE"])));
            assert_eq!(enc.as_slice(), hex(&vector["enc"]));
            assert_eq!(shared.as_slice(), hex(&vector["ss"]));
            // `seal` hands hpke the same 64 bytes as the encapsulation's
            // randomness, all of it, in one draw.
            let sealed = seal_with(
                &public,
                b"info",
                b"aad",
                b"hi",
                block(&hex(&vector["ikmE"])),
            )
            .expect("seals");
            assert_eq!(sealed[0], SUITE_XWING_AES256GCM);
            assert_eq!(&sealed[1..=KEM_CIPHERTEXT_BYTES], hex(&vector["enc"]));
            assert_eq!(sealed.len(), SEAL_OVERHEAD_BYTES + 2);
        });
    }

    /// RFC 9180's key schedule for base mode, by hand: `(key, base_nonce)`
    /// for an AEAD with a 32-byte key and a 12-byte nonce, and with
    /// `export`, its export under a context, into the buffer given.
    fn key_schedule(
        aead_id: u16,
        shared_secret: &[u8],
        info: &[u8],
        export: Option<(&[u8], &mut [u8])>,
    ) -> ([u8; 32], [u8; 12]) {
        use hkdf::Hkdf;
        use sha2::Sha256;
        let suite_id = [
            b"HPKE".as_slice(),
            &0x647a_u16.to_be_bytes(),
            &1_u16.to_be_bytes(),
            &aead_id.to_be_bytes(),
        ]
        .concat();
        let extract = |salt: &[u8], label: &[u8], ikm: &[u8]| {
            Hkdf::<Sha256>::extract(
                Some(salt),
                &[b"HPKE-v1".as_slice(), &suite_id, label, ikm].concat(),
            )
            .0
        };
        let expand = |prk: &[u8], label: &[u8], context: &[u8], out: &mut [u8]| {
            let length = u16::try_from(out.len()).expect("short").to_be_bytes();
            Hkdf::<Sha256>::from_prk(prk)
                .expect("a full PRK")
                .expand(
                    &[length.as_slice(), b"HPKE-v1", &suite_id, label, context].concat(),
                    out,
                )
                .expect("short");
        };
        let psk_id_hash = extract(b"", b"psk_id_hash", b"");
        let info_hash = extract(b"", b"info_hash", info);
        let context = [[0u8].as_slice(), &psk_id_hash, &info_hash].concat();
        let secret = extract(shared_secret, b"secret", b"");
        let mut key = [0; 32];
        let mut base_nonce = [0; 12];
        expand(&secret, b"key", &context, &mut key);
        expand(&secret, b"base_nonce", &context, &mut base_nonce);
        if let Some((exporter_context, out)) = export {
            let mut exporter_secret = [0; 32];
            expand(&secret, b"exp", &context, &mut exporter_secret);
            expand(&exporter_secret, b"sec", exporter_context, out);
        }
        (key, base_nonce)
    }

    #[test]
    fn the_envelope_is_frozen_against_an_independent_key_schedule() {
        use aes_gcm::aead::{Aead, KeyInit, Payload};
        on_platform_thread(|| {
            let vector = &records(include_str!("vectors/hpke_xwing.txt"))[0];
            let shared = hex(&vector["ss"]);
            let info = hex(&vector["info"]);
            // The hand-written schedule reproduces the published suite's
            // (ChaCha20-Poly1305, AEAD id 3) key and nonce...
            let (key, nonce) = key_schedule(3, &shared, &info, None);
            assert_eq!(key.as_slice(), hex(&vector["k"]));
            assert_eq!(nonce.as_slice(), hex(&vector["base_nonce"]));
            // ...so it gives Keys' suite (AES-256-GCM, AEAD id 2) too, and the
            // envelope is exactly suite byte, encapsulation, then AES-256-GCM
            // under that schedule with the suite byte before the caller's AAD.
            let (key, nonce) = key_schedule(2, &shared, &info, None);
            let expected_ciphertext = aes_gcm::Aes256Gcm::new(&key.into())
                .encrypt(
                    &nonce.into(),
                    Payload {
                        msg: b"plaintext",
                        aad: &[[SUITE_XWING_AES256GCM].as_slice(), b"aad"].concat(),
                    },
                )
                .expect("seals");
            let secret = KemSecret::from_seed(&array(&hex(&vector["skRm"])));
            let sealed = seal_with(
                &secret.public_key(),
                &info,
                b"aad",
                b"plaintext",
                block(&hex(&vector["ikmE"])),
            )
            .expect("seals");
            let expected = [
                [SUITE_XWING_AES256GCM].as_slice(),
                &hex(&vector["enc"]),
                &expected_ciphertext,
            ]
            .concat();
            assert_eq!(sealed, expected);
            assert_eq!(
                open(&secret, &info, b"aad", &expected)
                    .as_deref()
                    .map(Vec::as_slice),
                Some(b"plaintext".as_slice())
            );
        });
    }

    #[test]
    fn the_export_is_frozen_against_an_independent_key_schedule() {
        on_platform_thread(|| {
            let vector = &records(include_str!("vectors/hpke_xwing.txt"))[0];
            let info = hex(&vector["info"]);
            // The schedule the test above checks against the published
            // vector, taken on to RFC 9180's exporter for Keys' suite.
            let mut expected = [0; 32];
            key_schedule(
                2,
                &hex(&vector["ss"]),
                &info,
                Some((b"context", &mut expected)),
            );
            let secret = KemSecret::from_seed(&array(&hex(&vector["skRm"])));
            let mut exported = [0; 32];
            let enc = seal_export_with(
                &secret.public_key(),
                &info,
                b"context",
                &mut exported,
                block(&hex(&vector["ikmE"])),
            );
            assert_eq!(enc.as_slice(), hex(&vector["enc"]));
            assert_eq!(exported, expected);
            let mut opened = [0; 32];
            open_export(&secret, &enc, &info, b"context", &mut opened);
            assert_eq!(opened, expected);
        });
    }

    #[test]
    fn an_export_agrees_only_for_its_recipient_info_and_context() {
        let (secret, public) = pair();
        let mut sent = [0; 32];
        let enc = seal_export(&public, b"info", b"context", &mut sent).expect("exports");
        let opened = |secret: &KemSecret, info: &[u8], context: &[u8]| {
            let mut out = [0; 32];
            open_export(secret, &enc, info, context, &mut out);
            out
        };
        assert_eq!(opened(&secret, b"info", b"context"), sent);
        assert_ne!(opened(&secret, b"infp", b"context"), sent);
        assert_ne!(opened(&secret, b"info", b"contexu"), sent);
        let (stranger, _) = pair();
        assert_ne!(opened(&stranger, b"info", b"context"), sent);
        // A fresh encapsulation, and so a fresh key, every time.
        let mut again = [0; 32];
        assert_ne!(
            seal_export(&public, b"info", b"context", &mut again).expect("exports"),
            enc
        );
        assert_ne!(again, sent);
    }

    #[test]
    fn an_unusable_x25519_half_is_refused() {
        let (_, public) = pair();
        let mut bytes = public.to_bytes();
        // A point of small order (zero).
        bytes[KEM_PUBLIC_BYTES - X25519_PUBLIC_BYTES..].fill(0);
        assert_eq!(
            KemPublic::from_bytes(&bytes),
            Err(HybridError::InvalidPublicKey)
        );
    }

    #[test]
    fn ml_kem_encapsulation_key_check_is_applied() {
        on_platform_thread(|| {
            let vectors = records(include_str!("vectors/mlkem768_ek_check.txt"));
            assert!(vectors.iter().any(|v| v["passed"] == "true"));
            assert!(vectors.iter().any(|v| v["passed"] == "false"));
            for vector in vectors {
                // X-Wing's public key is the ML-KEM-768 key, then X25519's.
                let mut bytes = hex(&vector["ek"]);
                // X25519's base point (u = 9): a usable key.
                let mut base_point = [0; X25519_PUBLIC_BYTES];
                base_point[0] = 9;
                bytes.extend_from_slice(&base_point);
                let accepted = KemPublic::from_bytes(&array(&bytes)).is_ok();
                assert_eq!(
                    accepted,
                    vector["passed"] == "true",
                    "tcId {}",
                    vector["tcId"]
                );
            }
        });
    }

    fn pair() -> (KemSecret, KemPublic) {
        let secret = KemSecret::generate().expect("rng");
        let public = secret.public_key();
        (secret, public)
    }

    #[test]
    fn an_envelope_opens_for_its_recipient_and_nothing_else() {
        on_platform_thread(|| {
            let (alice, alice_public) = pair();
            let (bob, _) = pair();
            let sealed = seal(&alice_public, b"info", b"aad", b"secret").expect("seals");
            assert_eq!(
                open(&alice, b"info", b"aad", &sealed)
                    .as_deref()
                    .map(Vec::as_slice),
                Some(b"secret".as_slice())
            );
            assert!(open(&bob, b"info", b"aad", &sealed).is_none());
            assert!(open(&alice, b"other", b"aad", &sealed).is_none());
            assert!(open(&alice, b"info", b"other", &sealed).is_none());
            for index in [0, 1, KEM_CIPHERTEXT_BYTES, sealed.len() - 1] {
                let mut tampered = sealed.clone();
                tampered[index] ^= 1;
                assert!(
                    open(&alice, b"info", b"aad", &tampered).is_none(),
                    "byte {index}"
                );
            }
            for length in [0, 1, SEAL_OVERHEAD_BYTES - 1] {
                assert!(open(&alice, b"info", b"aad", &sealed[..length]).is_none());
            }
        });
    }

    #[test]
    fn the_suite_byte_is_bound_into_the_associated_data() {
        on_platform_thread(|| {
            let (alice, alice_public) = pair();
            // Sealed with the suite byte's place in the AAD taken by the
            // caller's own bytes: the same AEAD input only if unbound.
            let sealed = seal(&alice_public, b"info", b"", b"secret").expect("seals");
            assert!(open(&alice, b"info", &[SUITE_XWING_AES256GCM], &sealed).is_none());
        });
    }

    #[test]
    fn a_seed_round_trips_and_keys_are_fresh() {
        let (secret, public) = pair();
        assert_eq!(KemSecret::from_seed(secret.as_seed()).public_key(), public);
        assert_eq!(
            KemPublic::from_bytes(&public.to_bytes()),
            Ok(public.clone())
        );
        assert_ne!(pair().1, public);
        assert_eq!(format!("{secret:?}"), "KemSecret(<redacted>)");
    }

    #[test]
    fn a_failing_random_source_is_an_error() {
        let (_, public) = pair();
        crate::random::scripted::with_seed(b"failing", || {
            crate::random::scripted::set_failing(true);
            assert_eq!(KemSecret::generate().err(), Some(HybridError::Random));
            assert_eq!(
                seal(&public, b"", b"", b"").err(),
                Some(HybridError::Random)
            );
            assert_eq!(
                pairing_kem::encapsulate(&public).err(),
                Some(HybridError::Random)
            );
            let mut exported = [0; EXPORT_BYTES];
            assert_eq!(
                seal_export(&public, b"", b"", &mut exported).err(),
                Some(HybridError::Random)
            );
        });
    }

    #[test]
    fn the_pairing_kem_agrees_and_a_wrong_ciphertext_does_not() {
        on_platform_thread(|| {
            let (secret, public) = pair();
            let (ciphertext, shared) = pairing_kem::encapsulate(&public).expect("rng");
            assert_eq!(*pairing_kem::decapsulate(&secret, &ciphertext), *shared);
            let mut wrong = ciphertext;
            wrong[0] ^= 1;
            assert_ne!(*pairing_kem::decapsulate(&secret, &wrong), *shared);
        });
    }

    #[test]
    fn a_seed_leaves_no_copy_in_freed_memory() {
        crate::heap_watch::start();
        let secret = KemSecret::generate().expect("rng");
        crate::heap_watch::register(secret.as_seed());
        let public = secret.public_key();
        let sealed = seal(&public, b"info", b"aad", b"secret").expect("seals");
        drop(open(&secret, b"info", b"aad", &sealed));
        let mut exported = [0; EXPORT_BYTES];
        let enc = seal_export(&public, b"info", b"context", &mut exported).expect("seals");
        open_export(&secret, &enc, b"info", b"context", &mut exported);
        drop(pairing_kem::decapsulate(
            &secret,
            &[0; KEM_CIPHERTEXT_BYTES],
        ));
        drop(secret);
        assert_eq!(
            crate::heap_watch::finish(),
            0,
            "a block was freed holding a seed"
        );
    }
}
