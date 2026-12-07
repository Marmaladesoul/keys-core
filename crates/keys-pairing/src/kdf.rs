//! The crate's HKDF.

use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use zeroize::Zeroizing;

type HmacSha256 = Hmac<Sha256>;

/// HMAC-SHA256's output: one HKDF-SHA256 block.
const HKDF_BLOCK_BYTES: usize = 32;
/// RFC 5869's ceiling: at most 255 blocks of output.
const HKDF_MAX_BLOCKS: usize = 255;

/// `HKDF-SHA256(salt, ikm, info)` (RFC 5869), `N` bytes of output, wiped
/// when dropped.
pub(crate) fn hkdf_sha256<const N: usize>(
    salt: &[u8],
    ikm: &[u8],
    info: &[u8],
) -> Zeroizing<[u8; N]> {
    const {
        assert!(
            N <= HKDF_MAX_BLOCKS * HKDF_BLOCK_BYTES,
            "RFC 5869's output limit"
        );
    };
    let mut prk = Zeroizing::new([0u8; HKDF_BLOCK_BYTES]);
    let mut extract = HmacSha256::new_from_slice(salt).expect("HMAC accepts any key length");
    extract.update(ikm);
    hmac::digest::FixedOutput::finalize_into(extract, (&mut *prk).into());
    let mut out = Zeroizing::new([0u8; N]);
    let mut block = Zeroizing::new([0u8; HKDF_BLOCK_BYTES]);
    for (index, chunk) in out.chunks_mut(HKDF_BLOCK_BYTES).enumerate() {
        let mut expand = HmacSha256::new_from_slice(&*prk).expect("HMAC accepts any key length");
        if index > 0 {
            expand.update(&*block);
        }
        expand.update(info);
        expand.update(&[u8::try_from(index + 1).expect("at most 255 blocks")]);
        hmac::digest::FixedOutput::finalize_into(expand, (&mut *block).into());
        chunk.copy_from_slice(&block[..chunk.len()]);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_hkdf_is_rfc_5869() {
        // Cross-checked against an independent implementation.
        let ours = hkdf_sha256::<32>(b"salt", b"input key material", b"info");
        let mut theirs = [0u8; 32];
        hkdf::Hkdf::<Sha256>::new(Some(b"salt"), b"input key material")
            .expand(b"info", &mut theirs)
            .expect("within RFC 5869's limit");
        assert_eq!(*ours, theirs);
        let short = hkdf_sha256::<16>(b"s", b"k", b"i");
        let mut theirs = [0u8; 16];
        hkdf::Hkdf::<Sha256>::new(Some(b"s"), b"k")
            .expand(b"i", &mut theirs)
            .expect("within RFC 5869's limit");
        assert_eq!(*short, theirs);
    }

    #[test]
    fn rfc_5869_appendix_a_vectors() {
        // A.1: 42 bytes (two blocks).
        let okm = hkdf_sha256::<42>(
            &crate::hex::decode("000102030405060708090a0b0c").expect("hex"),
            &[0x0b; 22],
            &crate::hex::decode("f0f1f2f3f4f5f6f7f8f9").expect("hex"),
        );
        assert_eq!(
            crate::hex::encode(okm.as_slice()),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
        );
        // A.2: 82 bytes (three blocks), long inputs.
        let range = |from: u8, to: u8| (from..=to).collect::<Vec<u8>>();
        let okm = hkdf_sha256::<82>(&range(0x60, 0xaf), &range(0x00, 0x4f), &range(0xb0, 0xff));
        assert_eq!(
            crate::hex::encode(okm.as_slice()),
            "b11e398dc80327a1c8e7f78c596a49344f012eda2d4efad8a050cc4c19afa97c59045a99cac7827271cb41c65e590e09da3275600c2f09b8367793a9aca3db71cc30c58179ec3e87c14c01d5c1f3434f1d87"
        );
    }

    #[test]
    fn more_than_one_block_is_rfc_5869() {
        let ours = hkdf_sha256::<48>(b"salt", b"input key material", b"info");
        let mut theirs = [0u8; 48];
        hkdf::Hkdf::<Sha256>::new(Some(b"salt"), b"input key material")
            .expand(b"info", &mut theirs)
            .expect("within RFC 5869's limit");
        assert_eq!(*ours, theirs);
    }
}
