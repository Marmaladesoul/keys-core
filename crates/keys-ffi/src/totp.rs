//! TOTP (RFC 6238) FFI surface.
//!
//! Thin wrapper over [`keys_engine::totp`]. Translates the FFI-friendly
//! `TotpParams` record into the engine's native struct and forwards.

use std::collections::HashMap;

use keys_engine as eng;
use zeroize::Zeroizing;

/// HMAC algorithm used by the HOTP/TOTP construction.
#[derive(uniffi::Enum, Debug, Clone, Copy, PartialEq, Eq)]
pub enum TotpAlgorithm {
    Sha1,
    Sha256,
    Sha512,
}

impl From<TotpAlgorithm> for eng::TotpAlgorithm {
    fn from(a: TotpAlgorithm) -> Self {
        match a {
            TotpAlgorithm::Sha1 => Self::Sha1,
            TotpAlgorithm::Sha256 => Self::Sha256,
            TotpAlgorithm::Sha512 => Self::Sha512,
        }
    }
}

impl From<eng::TotpAlgorithm> for TotpAlgorithm {
    fn from(a: eng::TotpAlgorithm) -> Self {
        match a {
            eng::TotpAlgorithm::Sha1 => Self::Sha1,
            eng::TotpAlgorithm::Sha256 => Self::Sha256,
            eng::TotpAlgorithm::Sha512 => Self::Sha512,
        }
    }
}

/// FFI-mirrored TOTP parameters. Matches [`keys_engine::TotpParams`].
///
/// `Debug` leaves out the secret and whose account it is for.
#[derive(uniffi::Record, Clone)]
pub struct TotpParams {
    pub secret: Vec<u8>,
    pub algorithm: TotpAlgorithm,
    pub digits: u32,
    pub period: u32,
    pub issuer: String,
    pub account_name: String,
}

impl std::fmt::Debug for TotpParams {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TotpParams")
            .field("algorithm", &self.algorithm)
            .field("digits", &self.digits)
            .field("period", &self.period)
            .finish_non_exhaustive()
    }
}

impl From<TotpParams> for eng::TotpParams {
    fn from(p: TotpParams) -> Self {
        Self {
            secret: Zeroizing::new(p.secret),
            algorithm: p.algorithm.into(),
            digits: p.digits,
            period: p.period,
            issuer: p.issuer,
            account_name: p.account_name,
        }
    }
}

impl From<eng::TotpParams> for TotpParams {
    fn from(mut p: eng::TotpParams) -> Self {
        Self {
            // Moved out, not copied: the record's lowering takes it from here.
            secret: std::mem::take(&mut *p.secret),
            algorithm: p.algorithm.into(),
            digits: p.digits,
            period: p.period,
            issuer: p.issuer,
            account_name: p.account_name,
        }
    }
}

/// Why a TOTP code can't be generated. Mirrors [`keys_engine::TotpError`],
/// whose message it carries.
#[derive(Debug, thiserror::Error, uniffi::Error)]
#[uniffi(flat_error)]
pub enum TotpFfiError {
    /// `digits` is outside [`keys_engine::totp::DIGITS`].
    #[error("{}", eng::TotpError::DigitsOutOfRange { digits: *digits })]
    DigitsOutOfRange {
        /// The rejected code length.
        digits: u32,
    },
}

impl From<eng::TotpError> for TotpFfiError {
    fn from(e: eng::TotpError) -> Self {
        match e {
            eng::TotpError::DigitsOutOfRange { digits } => Self::DigitsOutOfRange { digits },
        }
    }
}

/// Generate a TOTP code for the given `unix_seconds`.
///
/// # Errors
///
/// [`TotpFfiError::DigitsOutOfRange`] when `params.digits` is outside
/// [`keys_engine::totp::DIGITS`]. The record can carry any `u32`, so this
/// is checked here rather than trusted.
#[uniffi::export]
pub fn totp_generate_code(params: TotpParams, unix_seconds: u64) -> Result<String, TotpFfiError> {
    let engine_params: eng::TotpParams = params.into();
    Ok(eng::totp_generate_code(&engine_params, unix_seconds)?)
}

/// Seconds remaining until the current TOTP code expires.
#[uniffi::export]
#[must_use]
pub fn totp_seconds_remaining(period: u32, unix_seconds: u64) -> u32 {
    eng::totp_seconds_remaining(period, unix_seconds)
}

/// Progress fraction (0.0 = just generated, ~1.0 = about to expire).
#[uniffi::export]
#[must_use]
pub fn totp_progress(period: u32, unix_seconds: u64) -> f64 {
    eng::totp_progress(period, unix_seconds)
}

/// Parse an `otpauth://totp/...` URI into [`TotpParams`].
#[uniffi::export]
#[must_use]
pub fn totp_parse_uri(uri: &str) -> Option<TotpParams> {
    eng::totp_parse_uri(uri).map(Into::into)
}

/// Parse the `KeePassXC` `TOTP Seed` + optional `TOTP Settings`
/// (`<period>;<digits>`) pair into [`TotpParams`]. `None` when the seed
/// isn't base32 or the digits aren't a number in
/// [`keys_engine::totp::DIGITS`]. See [`keys_engine::totp::parse_keepassxc`].
// uniffi hands an optional string over owned; it can't lend an `Option<&str>`.
#[allow(clippy::needless_pass_by_value)]
#[uniffi::export]
#[must_use]
pub fn totp_parse_keepassxc(seed: &str, settings: Option<String>) -> Option<TotpParams> {
    eng::totp_parse_keepassxc(seed, settings.as_deref()).map(Into::into)
}

/// Parse `KeePass` 2's own TOTP fields into [`TotpParams`]. Pass every custom
/// field of the entry whose name starts with `TimeOtp-`, revealed, by name:
/// which one is the secret when there are several, and what a missing setting
/// means, is decided here. `None` when no secret decodes or a setting can't
/// be followed. See [`keys_engine::totp::parse_keepass`].
// An owned map for the reason `totp_parse_keepassxc` gives, and of one hasher
// because an exported function can't be generic.
#[allow(clippy::needless_pass_by_value, clippy::implicit_hasher)]
#[uniffi::export]
#[must_use]
pub fn totp_parse_keepass(fields: HashMap<String, String>) -> Option<TotpParams> {
    eng::totp_parse_keepass(&fields).map(Into::into)
}

/// Decode a base32 string (RFC 4648).
#[uniffi::export]
#[must_use]
pub fn totp_base32_decode(input: &str) -> Option<Vec<u8>> {
    eng::totp_base32_decode(input)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_leaves_out_the_secret_and_the_account() {
        let params = TotpParams {
            secret: b"12345678901234567890".to_vec(),
            algorithm: TotpAlgorithm::Sha1,
            digits: 6,
            period: 30,
            issuer: "ACME Co".to_owned(),
            account_name: "alice@example.com".to_owned(),
        };
        assert_eq!(
            format!("{params:?}"),
            "TotpParams { algorithm: Sha1, digits: 6, period: 30, .. }"
        );
    }

    #[test]
    fn ffi_generate_matches_rfc6238_sha1_t59() {
        let params = TotpParams {
            secret: b"12345678901234567890".to_vec(),
            algorithm: TotpAlgorithm::Sha1,
            digits: 8,
            period: 30,
            issuer: String::new(),
            account_name: String::new(),
        };
        assert_eq!(totp_generate_code(params, 59).unwrap(), "94287082");
    }

    #[test]
    fn ffi_generate_refuses_digits_out_of_range_as_an_error() {
        for digits in [5, 11, 32, u32::MAX] {
            let params = TotpParams {
                secret: b"12345678901234567890".to_vec(),
                algorithm: TotpAlgorithm::Sha1,
                digits,
                period: 30,
                issuer: String::new(),
                account_name: String::new(),
            };
            assert!(
                matches!(
                    totp_generate_code(params, 59),
                    Err(TotpFfiError::DigitsOutOfRange { digits: d }) if d == digits
                ),
                "digits={digits}"
            );
        }
    }

    #[test]
    fn ffi_parsers_refuse_digits_out_of_range() {
        assert!(totp_parse_uri("otpauth://totp/x?secret=MZXW6&digits=32").is_none());
        assert!(totp_parse_keepassxc("MZXW6", Some("30;32".into())).is_none());
        let p = totp_parse_keepassxc("MZXW6", Some("60;8".into())).unwrap();
        assert_eq!((p.period, p.digits), (60, 8));
    }

    #[test]
    fn ffi_parse_keepass_reads_the_fields_by_name() {
        let fields = |pairs: &[(&str, &str)]| {
            pairs
                .iter()
                .map(|&(name, value)| (name.to_owned(), value.to_owned()))
                .collect::<HashMap<_, _>>()
        };
        let p = totp_parse_keepass(fields(&[
            ("TimeOtp-Secret-Base32", "MZXW6"),
            ("TimeOtp-Length", "8"),
            ("TimeOtp-Period", "60"),
            ("TimeOtp-Algorithm", "HMAC-SHA-512"),
        ]))
        .unwrap();
        assert_eq!(p.secret, b"foo");
        assert_eq!((p.digits, p.period), (8, 60));
        assert_eq!(p.algorithm, TotpAlgorithm::Sha512);
        assert!(totp_parse_keepass(fields(&[("HmacOtp-Secret", "s")])).is_none());
    }

    #[test]
    fn ffi_parse_uri_roundtrip() {
        let p = totp_parse_uri(
            "otpauth://totp/Example:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Example&algorithm=SHA256&digits=8&period=60",
        )
        .unwrap();
        assert_eq!(p.issuer, "Example");
        assert_eq!(p.account_name, "alice@example.com");
        assert_eq!(p.digits, 8);
        assert_eq!(p.period, 60);
        assert_eq!(p.algorithm, TotpAlgorithm::Sha256);
    }

    #[test]
    fn ffi_base32_decode_known_vector() {
        assert_eq!(totp_base32_decode("MZXW6YTBOI"), Some(b"foobar".to_vec()));
    }

    #[test]
    fn ffi_seconds_remaining_and_progress() {
        assert_eq!(totp_seconds_remaining(30, 0), 30);
        assert_eq!(totp_seconds_remaining(30, 29), 1);
        assert!((totp_progress(30, 15) - 0.5).abs() < 1e-9);
    }
}
