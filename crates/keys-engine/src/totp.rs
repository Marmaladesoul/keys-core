// Pedantic clippy lints that fire on idiomatic TOTP/HOTP code:
// - `cast_possible_truncation` on `u64 % period as u32` — the modulo
//   is mathematically bounded by `period: u32`, so the truncation
//   can never happen.
// - `cast_lossless` / `cast_possible_truncation` on `char as u32` and
//   `usize as u32` inside the base32 decoder — bounded by the 32-char
//   alphabet, never overflows.
// - `assigning_clones` on `params.issuer = issuer.to_owned()` — the
//   suggested `clone_into` would be a marginal optimisation on
//   strings that are decoded once per URI; not worth the readability
//   hit.
#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_lossless,
    clippy::assigning_clones
)]

//! TOTP (RFC 6238) — presence detection plus code generation.
//!
//! Two surfaces live in this module:
//!
//! 1. **Presence detection** (`is_totp_field`, `url_is_otpauth`) for the
//!    precomputed `entry.has_totp` column, surfaced on both
//!    [`crate::EntrySummary::has_totp`] and [`crate::EntryFull::has_totp`]
//!    so clients read the flag rather than mirroring the rule. Migration
//!    0005's backfill has the names known when it shipped; the column of an
//!    entry holding one added since is set by the next edit to its content, or
//!    when a vault file or a merge next writes the entry here.
//!    `is_login_code_secret` adds the HOTP names, for withholding
//!    a secret this module doesn't make codes from.
//!
//! 2. **Code generation** (`generate_code`, `parse_uri`,
//!    `parse_keepassxc`, `parse_keepass`, `base32_decode`, …) implementing
//!    RFC 6238 on top of RFC 4226, validated against the RFC 6238 Appendix B
//!    test vectors.
//!
//! Every TOTP parameter here can come from vault data — an `otpauth://`
//! URI or a settings field written by another client, an import or
//! a sync peer — so the code-length bound ([`DIGITS`]) is enforced at
//! every entry point: every parser, [`TotpParams::new`] and
//! [`generate_code`] itself, which a caller can reach with hand-built
//! params.

use std::collections::HashMap;
use std::num::NonZeroU32;
use std::ops::RangeInclusive;

use hmac::{Hmac, KeyInit, Mac};
use sha1::Sha1;
use sha2::{Sha256, Sha512};
use zeroize::Zeroizing;

use crate::util::codec::{b64_decode, hex_to_bytes};

// ────────────────────────────────────────────────────────────────────────
// Presence detection
// ────────────────────────────────────────────────────────────────────────

/// Case-sensitive set of custom-field names that indicate a TOTP
/// secret, beside `KeePass` 2's own ([`KEEPASS_TOTP_SECRET`]).
const TOTP_FIELD_NAMES: &[&str] = &["otp", "TOTP", "OTPAuth", "TOTP Seed"];

/// `KeePass` 2 keeps a secret in the field named by this prefix, or by it and
/// the suffix naming its encoding ([`SecretEncoding::suffix`]).
const KEEPASS_TOTP_SECRET: &str = "TimeOtp-Secret";
/// [`KEEPASS_TOTP_SECRET`] for HOTP (RFC 4226), the counter-based codes.
const KEEPASS_HOTP_SECRET: &str = "HmacOtp-Secret";

/// How `KeePass` 2 writes a login-code secret as text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SecretEncoding {
    Utf8,
    Hex,
    Base32,
    Base64,
}

impl SecretEncoding {
    /// Every encoding, in the order `KeePass` looks for them.
    const IN_KEEPASS_ORDER: [Self; 4] = [Self::Utf8, Self::Hex, Self::Base32, Self::Base64];

    /// What the name of a field written this way ends in.
    fn suffix(self) -> &'static str {
        match self {
            Self::Utf8 => "",
            Self::Hex => "-Hex",
            Self::Base32 => "-Base32",
            Self::Base64 => "-Base64",
        }
    }
}

/// `true` when `name` is `prefix` (case-sensitive) with one of `KeePass` 2's
/// encoding suffixes.
fn is_keepass_secret(prefix: &str, name: &str) -> bool {
    name.strip_prefix(prefix).is_some_and(|suffix| {
        SecretEncoding::IN_KEEPASS_ORDER
            .iter()
            .any(|encoding| encoding.suffix() == suffix)
    })
}

/// `true` when the named custom field (protected or not) holds a TOTP
/// secret per the shared convention.
pub(crate) fn is_totp_field(name: &str) -> bool {
    TOTP_FIELD_NAMES.contains(&name) || is_keepass_secret(KEEPASS_TOTP_SECRET, name)
}

/// `true` when the named custom field holds a login-code secret of either
/// kind: a TOTP one (`otp`, `TOTP`, `OTPAuth`, `TOTP Seed` or `KeePass` 2's
/// `TimeOtp-Secret*`) or a `KeePass` 2 HOTP one (`HmacOtp-Secret*`). A
/// listing withholds its value even when the file doesn't protect it.
#[must_use]
pub fn is_login_code_secret(name: &str) -> bool {
    is_totp_field(name) || is_keepass_secret(KEEPASS_HOTP_SECRET, name)
}

/// Every name [`is_login_code_secret`] answers `true` for, for a query to
/// leave those fields' values out.
pub(crate) fn login_code_secret_names() -> impl Iterator<Item = String> {
    let keepass = [KEEPASS_TOTP_SECRET, KEEPASS_HOTP_SECRET]
        .into_iter()
        .flat_map(|prefix| {
            SecretEncoding::IN_KEEPASS_ORDER
                .map(|encoding| format!("{prefix}{}", encoding.suffix()))
        });
    TOTP_FIELD_NAMES
        .iter()
        .map(|name| (*name).to_owned())
        .chain(keepass)
}

/// How an `otpauth://` URI starts.
pub(crate) const OTPAUTH_PREFIX: &str = "otpauth://";

/// `true` when the entry's URL is itself an `otpauth://` URI.
/// `KeePass` clients sometimes shove the whole TOTP URI into the URL slot
/// rather than a custom field.
pub(crate) fn url_is_otpauth(url: &str) -> bool {
    url.starts_with(OTPAUTH_PREFIX)
}

/// SQL for [`url_is_otpauth`] being false of an `entry` row, for a query to
/// match a URL's text without matching a login-code secret in it.
pub(crate) fn url_is_not_otpauth_sql() -> String {
    format!("entry.url NOT GLOB '{OTPAUTH_PREFIX}*'")
}

// ────────────────────────────────────────────────────────────────────────
// Code generation (RFC 6238 / RFC 4226)
// ────────────────────────────────────────────────────────────────────────

/// HMAC algorithm used by the HOTP/TOTP construction.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum TotpAlgorithm {
    #[default]
    Sha1,
    Sha256,
    Sha512,
}

/// The code lengths this module generates. RFC 4226 sets 6 as the floor;
/// 10 is the most a 31-bit dynamic-truncation value can fill.
pub const DIGITS: RangeInclusive<u32> = 6..=10;

/// Why a TOTP code can't be generated from the given parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum TotpError {
    /// `digits` is outside [`DIGITS`].
    #[error(
        "TOTP codes are {} to {} digits long, not {digits}",
        DIGITS.start(),
        DIGITS.end()
    )]
    DigitsOutOfRange {
        /// The rejected code length.
        digits: u32,
    },
}

/// `10^digits`, the modulus that cuts the truncated HMAC to `digits`
/// decimal places, or why `digits` is unusable.
fn code_modulus(digits: u32) -> Result<u64, TotpError> {
    let out_of_range = TotpError::DigitsOutOfRange { digits };
    if !DIGITS.contains(&digits) {
        return Err(out_of_range);
    }
    10u64.checked_pow(digits).ok_or(out_of_range)
}

/// Parameters for generating a TOTP code. Defaults are SHA-1, 6 digits,
/// 30s period.
///
/// The fields are public so the struct can be built and inspected
/// directly; [`TotpParams::new`] is the checked way to build one, and
/// [`generate_code`] re-checks whatever it's handed.
///
/// `Debug` leaves out the secret and whose account it is for.
#[derive(Clone)]
pub struct TotpParams {
    /// Raw secret bytes, decoded. Zeroed when dropped.
    pub secret: Zeroizing<Vec<u8>>,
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

impl Default for TotpParams {
    fn default() -> Self {
        Self {
            secret: Zeroizing::default(),
            algorithm: TotpAlgorithm::Sha1,
            digits: 6,
            period: 30,
            issuer: String::new(),
            account_name: String::new(),
        }
    }
}

impl TotpParams {
    /// Build parameters, refusing a `digits` outside [`DIGITS`].
    ///
    /// # Errors
    ///
    /// [`TotpError::DigitsOutOfRange`] when `digits` is outside [`DIGITS`].
    pub fn new(
        secret: Zeroizing<Vec<u8>>,
        algorithm: TotpAlgorithm,
        digits: u32,
        period: u32,
        issuer: String,
        account_name: String,
    ) -> Result<Self, TotpError> {
        code_modulus(digits)?;
        Ok(Self {
            secret,
            algorithm,
            digits,
            period,
            issuer,
            account_name,
        })
    }
}

/// Generate the TOTP code for `unix_seconds` (seconds since the Unix
/// epoch).
///
/// # Errors
///
/// [`TotpError::DigitsOutOfRange`] when `params.digits` is outside
/// [`DIGITS`].
pub fn generate_code(params: &TotpParams, unix_seconds: u64) -> Result<String, TotpError> {
    let period = u64::from(params.period.max(1));
    let counter = unix_seconds / period;
    generate_hotp(&params.secret, counter, params.digits, params.algorithm)
}

/// Seconds remaining until the current TOTP code expires.
#[must_use]
pub fn seconds_remaining(period: u32, unix_seconds: u64) -> u32 {
    let period = period.max(1);
    let elapsed = (unix_seconds % u64::from(period)) as u32;
    period - elapsed
}

/// Progress fraction across the current period — 0.0 = just generated,
/// approaching 1.0 = about to expire.
#[must_use]
pub fn progress(period: u32, unix_seconds: u64) -> f64 {
    let period = period.max(1);
    let elapsed = (unix_seconds % u64::from(period)) as u32;
    f64::from(elapsed) / f64::from(period)
}

/// The MAC of `message` under the TOTP `secret`, wiped when dropped.
///
/// The tag is keyed with the shared secret, so it is copied straight out of
/// the MAC's output (which wipes itself on drop) into a [`Zeroizing`] buffer
/// rather than through an unwiped intermediate.
fn secret_keyed_tag<M: Mac + KeyInit>(secret: &[u8], message: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut mac =
        <M as KeyInit>::new_from_slice(secret).expect("HMAC accepts arbitrary key length");
    mac.update(message);
    Zeroizing::new(mac.finalize().as_bytes().to_vec())
}

fn generate_hotp(
    secret: &[u8],
    counter: u64,
    digits: u32,
    algorithm: TotpAlgorithm,
) -> Result<String, TotpError> {
    let modulus = code_modulus(digits)?;
    let counter_bytes = counter.to_be_bytes();
    let hmac = match algorithm {
        TotpAlgorithm::Sha1 => secret_keyed_tag::<Hmac<Sha1>>(secret, &counter_bytes),
        TotpAlgorithm::Sha256 => secret_keyed_tag::<Hmac<Sha256>>(secret, &counter_bytes),
        TotpAlgorithm::Sha512 => secret_keyed_tag::<Hmac<Sha512>>(secret, &counter_bytes),
    };

    // RFC 4226 dynamic truncation.
    let offset = (hmac[hmac.len() - 1] & 0x0F) as usize;
    let truncated = ((u32::from(hmac[offset]) & 0x7F) << 24)
        | (u32::from(hmac[offset + 1]) << 16)
        | (u32::from(hmac[offset + 2]) << 8)
        | u32::from(hmac[offset + 3]);

    let code = u64::from(truncated) % modulus;
    Ok(format!("{:0width$}", code, width = digits as usize))
}

/// Parse a `digits` value from vault data into `params.digits`. An empty
/// value counts as absent and keeps the default. Anything else must be a
/// number in [`DIGITS`]: `None` otherwise, refusing the whole
/// configuration rather than falling back to a default, which would show
/// a code of the wrong length.
fn parse_digits_into(params: &mut TotpParams, value: &str) -> Option<()> {
    let value = value.trim();
    if value.is_empty() {
        return Some(());
    }
    let digits = value.parse::<u32>().ok()?;
    code_modulus(digits).ok()?;
    params.digits = digits;
    Some(())
}

// ────────────────────────────────────────────────────────────────────────
// otpauth:// URI parsing
// ────────────────────────────────────────────────────────────────────────

/// Parse an `otpauth://totp/...` URI into [`TotpParams`].
///
/// Returns `None` for non-`otpauth` schemes, non-`totp` hosts, when
/// the `secret` query parameter is missing or fails to decode, or when a
/// non-empty `digits` parameter is not a number in [`DIGITS`].
#[must_use]
pub fn parse_uri(uri: &str) -> Option<TotpParams> {
    let parsed = url::Url::parse(uri).ok()?;
    if parsed.scheme() != "otpauth" {
        return None;
    }
    if parsed.host_str() != Some("totp") {
        return None;
    }

    // Path is `/Issuer:account` or `/account` (already percent-decoded
    // by url::Url::path() — no, path is NOT percent-decoded. We have
    // to decode it ourselves.)
    let raw_path = parsed.path().trim_start_matches('/');
    let path = percent_decode(raw_path);

    let mut params = TotpParams::default();

    if let Some((issuer, account)) = path.split_once(':') {
        params.issuer = issuer.to_owned();
        params.account_name = account.to_owned();
    } else {
        params.account_name = path;
    }

    let mut secret: Option<Zeroizing<Vec<u8>>> = None;
    for (key, value) in parsed.query_pairs() {
        match key.as_ref() {
            "secret" => {
                secret = Some(Zeroizing::new(base32_decode(value.as_ref())?));
            }
            "issuer" => {
                params.issuer = value.into_owned();
            }
            "algorithm" => match value.to_ascii_uppercase().as_str() {
                "SHA256" => params.algorithm = TotpAlgorithm::Sha256,
                "SHA512" => params.algorithm = TotpAlgorithm::Sha512,
                _ => params.algorithm = TotpAlgorithm::Sha1,
            },
            "digits" => parse_digits_into(&mut params, value.as_ref())?,
            "period" => {
                if let Ok(p) = value.parse::<u32>() {
                    params.period = p;
                }
            }
            _ => {}
        }
    }

    params.secret = secret?;
    Some(params)
}

// ────────────────────────────────────────────────────────────────────────
// KeePassXC `TOTP Seed` + `TOTP Settings`
// ────────────────────────────────────────────────────────────────────────

/// Parse the `KeePassXC` pair: a base32 `TOTP Seed` plus an optional
/// `TOTP Settings` of the form `<period>;<digits>` (SHA-1 always).
///
/// An empty or missing part keeps its default (30 s, 6 digits); a period
/// that isn't a number does too, as in [`parse_uri`]. Returns `None` when
/// the seed fails to decode or the digits part is non-empty but not a
/// number in [`DIGITS`] — which includes `KeePassXC`'s `S` (Steam) marker,
/// a different code alphabet this module doesn't generate.
#[must_use]
pub fn parse_keepassxc(seed: &str, settings: Option<&str>) -> Option<TotpParams> {
    let mut params = TotpParams {
        secret: Zeroizing::new(base32_decode(seed)?),
        ..TotpParams::default()
    };
    let mut parts = settings.unwrap_or_default().split(';').map(str::trim);
    if let Some(Ok(period)) = parts.next().map(str::parse::<u32>) {
        params.period = period;
    }
    if let Some(digits) = parts.next() {
        parse_digits_into(&mut params, digits)?;
    }
    Some(params)
}

// ────────────────────────────────────────────────────────────────────────
// KeePass 2 `TimeOtp-*`
// ────────────────────────────────────────────────────────────────────────

/// Parse `KeePass` 2's own TOTP fields, given an entry's custom fields by
/// name. It uses those whose names start with `TimeOtp-` and ignores the
/// rest.
///
/// The secret is in one of four fields, named for how it is written:
/// `TimeOtp-Secret` (the text itself), or that with `-Hex`, `-Base32` or
/// `-Base64` after it. An entry should have one of them. Of several, the
/// first in that order that isn't empty is the secret, as in `KeePass`.
/// `TimeOtp-Length`, `TimeOtp-Period` and `TimeOtp-Algorithm` are the
/// settings; an empty or missing one keeps its default (6 digits, 30 s,
/// `HMAC-SHA-1`).
///
/// Returns `None` for a missing secret or one that doesn't decode, a length
/// that isn't a number in [`DIGITS`], a period that isn't a positive number,
/// or an algorithm other than `HMAC-SHA-1`, `HMAC-SHA-256` and
/// `HMAC-SHA-512`. `KeePass` goes on with its default for a length or period
/// it can't read; this refuses it, as it does an algorithm, rather than show
/// a code the entry's settings don't describe.
#[must_use]
pub fn parse_keepass<S: std::hash::BuildHasher>(
    fields: &HashMap<String, String, S>,
) -> Option<TotpParams> {
    let set = |name: &str| {
        fields
            .get(name)
            .map(String::as_str)
            .filter(|v| !v.is_empty())
    };
    let (encoding, secret) = SecretEncoding::IN_KEEPASS_ORDER
        .into_iter()
        .find_map(|encoding| {
            let name = format!("{KEEPASS_TOTP_SECRET}{}", encoding.suffix());
            set(&name).map(|secret| (encoding, secret))
        })?;
    let secret = Zeroizing::new(match encoding {
        SecretEncoding::Utf8 => secret.as_bytes().to_vec(),
        SecretEncoding::Hex => hex_to_bytes(secret.trim())?,
        SecretEncoding::Base32 => base32_decode(secret.trim())?,
        // Wrapped text decodes, as in `KeePass`.
        SecretEncoding::Base64 => {
            // Room for it all, so it never moves and leaves a copy unwiped.
            let mut unwrapped = Zeroizing::new(String::with_capacity(secret.len()));
            unwrapped.extend(secret.split_ascii_whitespace());
            b64_decode(&unwrapped).ok()?
        }
    });
    if secret.is_empty() {
        return None;
    }
    let mut params = TotpParams {
        secret,
        ..TotpParams::default()
    };
    parse_digits_into(&mut params, set("TimeOtp-Length").unwrap_or_default())?;
    match set("TimeOtp-Period").unwrap_or_default().trim() {
        "" => {}
        period => params.period = period.parse::<NonZeroU32>().ok()?.get(),
    }
    params.algorithm = match set("TimeOtp-Algorithm").unwrap_or_default().trim() {
        "" | "HMAC-SHA-1" => TotpAlgorithm::Sha1,
        "HMAC-SHA-256" => TotpAlgorithm::Sha256,
        "HMAC-SHA-512" => TotpAlgorithm::Sha512,
        _ => return None,
    };
    Some(params)
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(h), Some(l)) = (hex_digit(bytes[i + 1]), hex_digit(bytes[i + 2]))
        {
            out.push((h << 4) | l);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_digit(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

// ────────────────────────────────────────────────────────────────────────
// Base32 (RFC 4648 §6)
// ────────────────────────────────────────────────────────────────────────

/// Decode a base32 string (RFC 4648). Case-insensitive, spaces ignored,
/// padding (`=`) optional. Returns `None` if a non-alphabet character is
/// encountered.
#[must_use]
pub fn base32_decode(input: &str) -> Option<Vec<u8>> {
    let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut bits: u32 = 0;
    let mut value: u32 = 0;
    let mut out: Vec<u8> = Vec::with_capacity(input.len() * 5 / 8);

    for ch in input.chars() {
        if ch == '=' || ch == ' ' {
            continue;
        }
        let upper = ch.to_ascii_uppercase();
        let byte = upper as u32;
        if byte > 0x7F {
            return None;
        }
        let idx = alphabet.iter().position(|&c| c as u32 == byte)?;
        value = (value << 5) | (idx as u32);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((value >> bits) & 0xFF) as u8);
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    // ── Presence-detection tests (pre-existing) ─────────────────────

    #[test]
    fn recognised_field_names() {
        for name in [
            "otp",
            "TOTP",
            "OTPAuth",
            "TOTP Seed",
            "TimeOtp-Secret",
            "TimeOtp-Secret-Hex",
            "TimeOtp-Secret-Base32",
            "TimeOtp-Secret-Base64",
        ] {
            assert!(is_totp_field(name), "{name} should be recognised");
            assert!(is_login_code_secret(name), "{name} should be withheld");
        }
    }

    /// An HOTP secret is a login-code secret, but no TOTP code comes of it.
    #[test]
    fn hotp_secrets_are_withheld_but_are_not_totp() {
        for name in [
            "HmacOtp-Secret",
            "HmacOtp-Secret-Hex",
            "HmacOtp-Secret-Base32",
            "HmacOtp-Secret-Base64",
        ] {
            assert!(is_login_code_secret(name), "{name} should be withheld");
            assert!(!is_totp_field(name), "{name} is not TOTP");
        }
    }

    /// A query leaves out the names a listing withholds: four TOTP names, and
    /// each of `KeePass` 2's two prefixes in its four encodings.
    #[test]
    fn the_listed_secret_names_are_the_recognised_ones() {
        let names: Vec<String> = login_code_secret_names().collect();
        assert_eq!(names.len(), 4 + 2 * 4, "{names:?}");
        for name in names {
            assert!(is_login_code_secret(&name), "{name} should be withheld");
        }
    }

    #[test]
    fn unrecognised_field_names() {
        // Case matters — Swift uses a literal Set<String>, not
        // case-insensitive comparison. Match that.
        for name in [
            "",
            "Password",
            "TOTP_Seed",
            "otpauth",
            "OTP",
            "totp",
            "TimeOtp-Period",
            "TimeOtp-Secret-",
            "TimeOtp-Secret-hex",
            "HmacOtp-Counter",
        ] {
            assert!(
                !is_login_code_secret(name),
                "{name} should not be recognised"
            );
        }
    }

    #[test]
    fn otpauth_url_detection() {
        assert!(url_is_otpauth("otpauth://totp/Acme:alice?secret=ABC"));
        assert!(!url_is_otpauth("https://example.com"));
        assert!(!url_is_otpauth(""));
        assert!(!url_is_otpauth("OTPAUTH://"));
    }

    // ── RFC 6238 Appendix B — canonical vectors ──────────────────────
    //
    // Secrets are the ASCII string "12345678901234567890" (and longer
    // repeats for SHA-256/SHA-512), 8-digit codes, period=30.

    fn sha1_secret() -> Zeroizing<Vec<u8>> {
        Zeroizing::new(b"12345678901234567890".to_vec())
    }
    fn sha256_secret() -> Zeroizing<Vec<u8>> {
        Zeroizing::new(b"12345678901234567890123456789012".to_vec())
    }
    fn sha512_secret() -> Zeroizing<Vec<u8>> {
        Zeroizing::new(b"1234567890123456789012345678901234567890123456789012345678901234".to_vec())
    }

    fn vector_code(secret: Zeroizing<Vec<u8>>, alg: TotpAlgorithm, time: u64) -> String {
        let params = TotpParams {
            secret,
            algorithm: alg,
            digits: 8,
            period: 30,
            ..Default::default()
        };
        generate_code(&params, time).expect("8 digits is in range")
    }

    #[test]
    fn rfc6238_sha1() {
        let s = sha1_secret();
        assert_eq!(vector_code(s.clone(), TotpAlgorithm::Sha1, 59), "94287082");
        assert_eq!(
            vector_code(s.clone(), TotpAlgorithm::Sha1, 1_111_111_109),
            "07081804"
        );
        assert_eq!(
            vector_code(s.clone(), TotpAlgorithm::Sha1, 1_111_111_111),
            "14050471"
        );
        assert_eq!(
            vector_code(s.clone(), TotpAlgorithm::Sha1, 1_234_567_890),
            "89005924"
        );
        assert_eq!(
            vector_code(s.clone(), TotpAlgorithm::Sha1, 2_000_000_000),
            "69279037"
        );
        assert_eq!(
            vector_code(s, TotpAlgorithm::Sha1, 20_000_000_000),
            "65353130"
        );
    }

    #[test]
    fn rfc6238_sha256() {
        let s = sha256_secret();
        assert_eq!(
            vector_code(s.clone(), TotpAlgorithm::Sha256, 59),
            "46119246"
        );
        assert_eq!(
            vector_code(s.clone(), TotpAlgorithm::Sha256, 1_111_111_109),
            "68084774"
        );
        assert_eq!(
            vector_code(s.clone(), TotpAlgorithm::Sha256, 1_111_111_111),
            "67062674"
        );
        assert_eq!(
            vector_code(s.clone(), TotpAlgorithm::Sha256, 1_234_567_890),
            "91819424"
        );
        assert_eq!(
            vector_code(s.clone(), TotpAlgorithm::Sha256, 2_000_000_000),
            "90698825"
        );
        assert_eq!(
            vector_code(s, TotpAlgorithm::Sha256, 20_000_000_000),
            "77737706"
        );
    }

    #[test]
    fn rfc6238_sha512() {
        let s = sha512_secret();
        assert_eq!(
            vector_code(s.clone(), TotpAlgorithm::Sha512, 59),
            "90693936"
        );
        assert_eq!(
            vector_code(s.clone(), TotpAlgorithm::Sha512, 1_111_111_109),
            "25091201"
        );
        assert_eq!(
            vector_code(s.clone(), TotpAlgorithm::Sha512, 1_111_111_111),
            "99943326"
        );
        assert_eq!(
            vector_code(s.clone(), TotpAlgorithm::Sha512, 1_234_567_890),
            "93441116"
        );
        assert_eq!(
            vector_code(s.clone(), TotpAlgorithm::Sha512, 2_000_000_000),
            "38618901"
        );
        assert_eq!(
            vector_code(s, TotpAlgorithm::Sha512, 20_000_000_000),
            "47863826"
        );
    }

    // ── Default-parameter check ──────────────────────────────────────

    #[test]
    fn defaults_match_swift() {
        let p = TotpParams::default();
        assert_eq!(p.algorithm, TotpAlgorithm::Sha1);
        assert_eq!(p.digits, 6);
        assert_eq!(p.period, 30);
        assert!(p.secret.is_empty(), "got {:?}", p.secret);
        assert!(p.issuer.is_empty(), "got {:?}", p.issuer);
        assert!(p.account_name.is_empty(), "got {:?}", p.account_name);
    }

    // ── Base32 decoding (RFC 4648 §10) ───────────────────────────────

    #[test]
    fn base32_empty() {
        assert_eq!(base32_decode(""), Some(Vec::new()));
    }

    #[test]
    fn base32_f() {
        assert_eq!(base32_decode("MY"), Some(b"f".to_vec()));
        assert_eq!(base32_decode("MY======"), Some(b"f".to_vec()));
    }

    #[test]
    fn base32_foo() {
        assert_eq!(base32_decode("MZXW6"), Some(b"foo".to_vec()));
        assert_eq!(base32_decode("MZXW6==="), Some(b"foo".to_vec()));
    }

    #[test]
    fn base32_foobar() {
        assert_eq!(base32_decode("MZXW6YTBOI"), Some(b"foobar".to_vec()));
        assert_eq!(base32_decode("MZXW6YTBOI======"), Some(b"foobar".to_vec()));
    }

    #[test]
    fn base32_case_insensitive_and_spaces() {
        assert_eq!(base32_decode("mzxw6ytboi"), Some(b"foobar".to_vec()));
        assert_eq!(base32_decode("MZ XW 6Y TB OI"), Some(b"foobar".to_vec()));
    }

    #[test]
    fn base32_invalid_returns_none() {
        assert_eq!(base32_decode("MZXW6!"), None);
        // '1' is not in the base32 alphabet.
        assert_eq!(base32_decode("1234"), None);
    }

    // ── URI parsing ──────────────────────────────────────────────────

    #[test]
    fn parse_uri_full_example() {
        let uri = "otpauth://totp/Example:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=Example&algorithm=SHA256&digits=8&period=60";
        let p = parse_uri(uri).expect("parse should succeed");
        assert_eq!(p.issuer, "Example");
        assert_eq!(p.account_name, "alice@example.com");
        assert_eq!(p.digits, 8);
        assert_eq!(p.period, 60);
        assert_eq!(p.algorithm, TotpAlgorithm::Sha256);
        assert_eq!(*p.secret, base32_decode("JBSWY3DPEHPK3PXP").unwrap());
    }

    #[test]
    fn parse_uri_with_percent_encoded_label() {
        let uri = "otpauth://totp/ACME%20Co:alice@example.com?secret=JBSWY3DPEHPK3PXP&issuer=ACME%20Co&period=60&digits=8";
        let p = parse_uri(uri).expect("parse should succeed");
        assert_eq!(p.issuer, "ACME Co");
        assert_eq!(p.account_name, "alice@example.com");
        assert_eq!(p.digits, 8);
        assert_eq!(p.period, 60);
    }

    #[test]
    fn parse_uri_empty_secret_decodes_to_empty() {
        let p = parse_uri("otpauth://totp/test?secret=").expect("parse should succeed");
        assert!(p.secret.is_empty(), "got {:?}", p.secret);
    }

    #[test]
    fn parse_uri_account_only() {
        let p = parse_uri("otpauth://totp/alice?secret=MZXW6").expect("parse should succeed");
        assert_eq!(p.issuer, "");
        assert_eq!(p.account_name, "alice");
    }

    #[test]
    fn parse_uri_rejects_non_otpauth_scheme() {
        assert!(parse_uri("https://totp/x?secret=MY").is_none());
    }

    #[test]
    fn parse_uri_rejects_non_totp_host() {
        assert!(parse_uri("otpauth://hotp/x?secret=MY").is_none());
    }

    #[test]
    fn parse_uri_missing_secret_returns_none() {
        assert!(parse_uri("otpauth://totp/x?issuer=foo").is_none());
    }

    #[test]
    fn parse_uri_unknown_algorithm_defaults_to_sha1() {
        let p = parse_uri("otpauth://totp/x?secret=MY&algorithm=MD5").unwrap();
        assert_eq!(p.algorithm, TotpAlgorithm::Sha1);
    }

    // ── Period boundary behaviour ───────────────────────────────────

    #[test]
    fn seconds_remaining_boundaries() {
        // At t=0 (period boundary), a full period remains.
        assert_eq!(seconds_remaining(30, 0), 30);
        assert_eq!(seconds_remaining(30, 30), 30);
        // Just-past boundary → period - 1 seconds remaining.
        assert_eq!(seconds_remaining(30, 1), 29);
        assert_eq!(seconds_remaining(30, 29), 1);
        assert_eq!(seconds_remaining(60, 59), 1);
    }

    #[test]
    fn progress_boundaries() {
        assert!((progress(30, 0) - 0.0).abs() < 1e-9);
        assert!((progress(30, 15) - 0.5).abs() < 1e-9);
        // Just before rollover.
        assert!((progress(30, 29) - (29.0 / 30.0)).abs() < 1e-9);
        // Rollover wraps back to 0.
        assert!((progress(30, 30) - 0.0).abs() < 1e-9);
    }

    #[test]
    fn default_digits_padding() {
        // The default 6-digit setting should zero-pad short codes.
        let secret = Zeroizing::new(base32_decode("MZXW6YTBOI").unwrap());
        let params = TotpParams {
            secret,
            ..Default::default()
        };
        let code = generate_code(&params, 0).expect("6 digits is in range");
        assert_eq!(code.len(), 6);
        assert!(code.chars().all(|c| c.is_ascii_digit()));
    }

    #[test]
    fn debug_leaves_out_the_secret_and_the_account() {
        let params = TotpParams {
            secret: sha1_secret(),
            issuer: "ACME Co".to_owned(),
            account_name: "alice@example.com".to_owned(),
            ..Default::default()
        };
        assert_eq!(
            format!("{params:?}"),
            "TotpParams { algorithm: Sha1, digits: 6, period: 30, .. }"
        );
    }

    // ── The `digits` bound, on every entry point ─────────────────────

    /// Below, inside and above [`DIGITS`], plus the values that used to
    /// wrap `10u32.pow` to zero (32) or ask for a gigabyte of padding.
    const BELOW: [u32; 1] = [5];
    const INSIDE: [u32; 2] = [6, 10];
    const ABOVE: [u32; 3] = [11, 32, u32::MAX];

    fn params_with_digits(digits: u32) -> TotpParams {
        TotpParams {
            secret: sha1_secret(),
            digits,
            ..Default::default()
        }
    }

    #[test]
    fn generate_code_refuses_digits_out_of_range() {
        for digits in BELOW.into_iter().chain(ABOVE) {
            assert_eq!(
                generate_code(&params_with_digits(digits), 59),
                Err(TotpError::DigitsOutOfRange { digits }),
                "digits={digits}"
            );
        }
    }

    #[test]
    fn generate_code_fills_every_digit_in_range() {
        for digits in INSIDE {
            let code = generate_code(&params_with_digits(digits), 59).expect("in range");
            assert_eq!(code.len(), digits as usize, "digits={digits}");
            assert!(code.chars().all(|c| c.is_ascii_digit()), "{code}");
        }
    }

    #[test]
    fn ten_digits_is_the_whole_truncated_value() {
        // 10^10 doesn't fit a u32. The RFC 4226 31-bit truncated value for
        // this secret at T=59 is 1094287082 (its last 8 digits are the
        // RFC 6238 vector 94287082), so 10 digits is that value padded.
        let code = generate_code(&params_with_digits(10), 59).expect("in range");
        assert_eq!(code, "1094287082");
    }

    #[test]
    fn constructor_refuses_digits_out_of_range() {
        let build = |digits| {
            TotpParams::new(
                sha1_secret(),
                TotpAlgorithm::Sha1,
                digits,
                30,
                String::new(),
                String::new(),
            )
        };
        for digits in BELOW.into_iter().chain(ABOVE) {
            assert_eq!(
                build(digits).map(|p| p.digits),
                Err(TotpError::DigitsOutOfRange { digits }),
                "digits={digits}"
            );
        }
        for digits in INSIDE {
            assert_eq!(build(digits).map(|p| p.digits), Ok(digits));
        }
    }

    #[test]
    fn parse_uri_refuses_digits_out_of_range() {
        for digits in BELOW.into_iter().chain(ABOVE) {
            let uri = format!("otpauth://totp/x?secret=MZXW6&digits={digits}");
            assert!(parse_uri(&uri).is_none(), "digits={digits}");
        }
        for digits in INSIDE {
            let uri = format!("otpauth://totp/x?secret=MZXW6&digits={digits}");
            assert_eq!(parse_uri(&uri).map(|p| p.digits), Some(digits));
        }
    }

    #[test]
    fn parse_uri_refuses_digits_that_are_not_a_number() {
        for bad in ["six", "-6", "4294967296"] {
            let uri = format!("otpauth://totp/x?secret=MZXW6&digits={bad}");
            assert!(parse_uri(&uri).is_none(), "digits={bad:?}");
        }
    }

    #[test]
    fn parse_uri_without_digits_defaults_to_six() {
        for uri in [
            "otpauth://totp/x?secret=MZXW6",
            "otpauth://totp/x?secret=MZXW6&digits=",
        ] {
            assert_eq!(parse_uri(uri).map(|p| p.digits), Some(6), "{uri}");
        }
    }

    #[test]
    fn keepassxc_refuses_digits_out_of_range() {
        for digits in BELOW.into_iter().chain(ABOVE) {
            let settings = format!("30;{digits}");
            assert!(
                parse_keepassxc("MZXW6", Some(&settings)).is_none(),
                "settings={settings}"
            );
        }
        for digits in INSIDE {
            let settings = format!("30;{digits}");
            let p = parse_keepassxc("MZXW6", Some(&settings)).expect("in range");
            assert_eq!(p.digits, digits);
        }
    }

    #[test]
    fn keepassxc_settings() {
        let p = parse_keepassxc("MZXW6YTBOI", Some("60;8")).unwrap();
        assert_eq!(*p.secret, b"foobar");
        assert_eq!((p.period, p.digits), (60, 8));
        assert_eq!(p.algorithm, TotpAlgorithm::Sha1);
        // Missing or empty parts keep their defaults.
        for settings in [None, Some(""), Some("30"), Some("30;"), Some(" 30 ; ")] {
            let p = parse_keepassxc("MZXW6", settings).unwrap();
            assert_eq!((p.period, p.digits), (30, 6), "settings={settings:?}");
        }
        // An empty period part keeps the default; the digits part still counts.
        let p = parse_keepassxc("MZXW6", Some(";8")).unwrap();
        assert_eq!((p.period, p.digits), (30, 8));
    }

    /// RFC 6238's SHA-1 secret as `KeePass` 2 writes it in each field. The
    /// secret scan is told to pass it, as it is the RFC's published one.
    const KEEPASS_SECRETS: [(&str, &str); 4] = [
        ("TimeOtp-Secret", "12345678901234567890"),
        (
            "TimeOtp-Secret-Hex",
            "3132333435363738393031323334353637383930",
        ),
        ("TimeOtp-Secret-Base32", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"), // gitleaks:allow
        ("TimeOtp-Secret-Base64", "MTIzNDU2Nzg5MDEyMzQ1Njc4OTA="),     // gitleaks:allow
    ];

    fn keepass_fields(fields: &[(&str, &str)]) -> HashMap<String, String> {
        fields
            .iter()
            .map(|&(name, value)| (name.to_owned(), value.to_owned()))
            .collect()
    }

    #[test]
    fn keepass_reads_every_encoding_of_the_secret() {
        for (field, secret) in KEEPASS_SECRETS {
            let fields = keepass_fields(&[(field, secret), ("TimeOtp-Length", "8")]);
            let p = parse_keepass(&fields).expect(field);
            assert_eq!(p.secret, sha1_secret(), "{field}");
            assert_eq!(generate_code(&p, 59).expect("code"), "94287082", "{field}");
        }
    }

    /// `KeePass` takes the first in its own order that isn't empty, and gives
    /// no code when that one doesn't decode.
    #[test]
    fn keepass_picks_one_of_several_secrets() {
        let secret = |fields: &[(&str, &str)]| {
            parse_keepass(&keepass_fields(fields)).map(|p| p.secret.to_vec())
        };
        let (base32, base64) = (
            ("TimeOtp-Secret-Base32", "MZXW6"),
            ("TimeOtp-Secret-Base64", "YmFy"),
        );
        assert_eq!(secret(&[base64, base32]).as_deref(), Some(&b"foo"[..]));
        let hex = ("TimeOtp-Secret-Hex", "7a");
        assert_eq!(secret(&[base32, hex]).as_deref(), Some(&b"z"[..]));
        let text = ("TimeOtp-Secret", "text");
        assert_eq!(secret(&[hex, text]).as_deref(), Some(&b"text"[..]));
        let empty = ("TimeOtp-Secret", "");
        assert_eq!(secret(&[empty, base32]).as_deref(), Some(&b"foo"[..]));
        assert_eq!(secret(&[("TimeOtp-Secret-Hex", "zz"), base32]), None);
    }

    #[test]
    fn keepass_reads_wrapped_base64() {
        let fields = keepass_fields(&[("TimeOtp-Secret-Base64", " Zm9v\r\nYmFy ")]);
        assert_eq!(*parse_keepass(&fields).expect("params").secret, b"foobar");
    }

    #[test]
    fn keepass_settings() {
        let with = |settings: &[(&str, &str)]| {
            let mut fields = keepass_fields(settings);
            fields.insert("TimeOtp-Secret".into(), "s".into());
            parse_keepass(&fields).map(|p| (p.digits, p.period, p.algorithm))
        };
        assert_eq!(with(&[]), Some((6, 30, TotpAlgorithm::Sha1)));
        for unset in ["", " "] {
            assert_eq!(
                with(&[
                    ("TimeOtp-Length", unset),
                    ("TimeOtp-Period", unset),
                    ("TimeOtp-Algorithm", unset),
                ]),
                Some((6, 30, TotpAlgorithm::Sha1)),
                "{unset:?}"
            );
        }
        assert_eq!(
            with(&[
                ("TimeOtp-Length", "8"),
                ("TimeOtp-Period", "60"),
                ("TimeOtp-Algorithm", "HMAC-SHA-256"),
            ]),
            Some((8, 60, TotpAlgorithm::Sha256))
        );
        assert_eq!(
            with(&[("TimeOtp-Algorithm", "HMAC-SHA-512")]),
            Some((6, 30, TotpAlgorithm::Sha512))
        );
        // A setting this module can't follow refuses the whole configuration.
        for (field, value) in [
            ("TimeOtp-Length", "5"),
            ("TimeOtp-Length", "11"),
            ("TimeOtp-Length", "eight"),
            ("TimeOtp-Period", "0"),
            ("TimeOtp-Period", "-30"),
            ("TimeOtp-Period", "half"),
            ("TimeOtp-Algorithm", "SHA256"),
            ("TimeOtp-Algorithm", "HMAC-MD5"),
        ] {
            assert_eq!(with(&[(field, value)]), None, "{field} {value}");
        }
    }

    #[test]
    fn keepass_refuses_a_bad_secret_and_other_fields() {
        for (field, secret) in [
            ("TimeOtp-Secret", ""),
            ("TimeOtp-Secret-Hex", "313"),
            ("TimeOtp-Secret-Base32", "not base32!"),
            ("TimeOtp-Secret-Base64", "*"),
            ("HmacOtp-Secret", "12345678901234567890"),
            ("TOTP Seed", "GEZDGNBVGY3TQOJQ"),
        ] {
            assert!(
                parse_keepass(&keepass_fields(&[(field, secret)])).is_none(),
                "{field}"
            );
        }
    }

    #[test]
    fn keepassxc_refuses_steam_and_bad_seed() {
        assert!(parse_keepassxc("MZXW6", Some("30;S")).is_none());
        assert!(parse_keepassxc("not base32!", None).is_none());
    }
}
