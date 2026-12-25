//! A device's code: twelve characters the user reads off one of their
//! devices and types into another, to say which device they have to hand.
//!
//! A device's name is no use for that, since any device of the account can
//! rename any other, and the rest of what the account says about a device is
//! that device's own word. Its id is the account's, so the code is made from
//! the id: the first 60 bits of `SHA-256(label || device id)`, both parts of
//! fixed length, as twelve characters of the recovery code's alphabet in
//! three groups of four ([`crate::recovery_code`]: no lookalikes, and read
//! back in any case, with or without its dashes).
//!
//! It isn't a secret, but a device shows only its own code, and nothing
//! shows the one expected: a code on the screen that asks for it proves
//! nothing. So [`DeviceCode`]'s `Debug` doesn't give it.
//!
//! Whoever holds the account identity key can enrol devices of their own
//! until one's code matches another device's, which is why it is twelve
//! characters and not fewer.

use std::fmt;

use sha2::{Digest, Sha256};

use crate::fleet::DeviceId;
use crate::recovery_code::{
    BITS_PER_CHARACTER, GROUP_LENGTH, is_separator, symbol, symbol_value, write_groups,
};

/// Groups in a device code.
const GROUPS: usize = 3;
/// Characters in a device code, separators aside.
const CHARACTERS: usize = GROUPS * GROUP_LENGTH;
/// What the hash is of, before the id. A change to it changes every
/// device's code.
const LABEL: &[u8] = b"keys device code v1";

/// A device's code.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct DeviceCode([u8; CHARACTERS]);

impl DeviceCode {
    /// The code of the device `id`. Show it only on that device.
    #[must_use]
    pub fn of(id: &DeviceId) -> Self {
        let digest = Sha256::new()
            .chain_update(LABEL)
            .chain_update(id.as_bytes())
            .finalize();
        let mut first = [0; size_of::<u128>()];
        first.copy_from_slice(&digest[..size_of::<u128>()]);
        let bits = u128::from_be_bytes(first);
        let top = u128::BITS as usize;
        Self(std::array::from_fn(|index| {
            symbol(bits >> (top - (index + 1) * BITS_PER_CHARACTER))
        }))
    }

    /// The code the user typed; `None` if it isn't one: another length, or a
    /// character no code has.
    #[must_use]
    pub fn parse(typed: &str) -> Option<Self> {
        let values: Option<Vec<u8>> = typed
            .chars()
            .filter(|&character| !is_separator(character))
            .take(CHARACTERS + 1)
            .map(symbol_value)
            .collect();
        values?.try_into().ok().map(Self)
    }
}

/// As the device shows it: `XXXX-XXXX-XXXX`.
impl fmt::Display for DeviceCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&write_groups(&self.0))
    }
}

impl fmt::Debug for DeviceCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DeviceCode(..)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(byte: u8) -> DeviceId {
        DeviceId::from_bytes([byte; 32])
    }

    /// Worked out by a separate implementation (Python's `hashlib`): every
    /// client must show the same code for a device.
    #[test]
    fn a_device_has_the_same_code_everywhere() {
        assert_eq!(DeviceCode::of(&id(0)).to_string(), "TSRF-9B9R-39PE");
        assert_eq!(DeviceCode::of(&id(7)).to_string(), "NZ06-A990-NNEM");
        let counting = DeviceId::from_bytes(std::array::from_fn(|i| u8::try_from(i).expect("32")));
        assert_eq!(DeviceCode::of(&counting).to_string(), "A4SS-9HCV-81D5");
    }

    #[test]
    fn a_code_is_read_however_it_is_typed() {
        let code = DeviceCode::of(&id(7));
        let shown = code.to_string();
        for typed in [
            shown.clone(),
            shown.to_lowercase(),
            shown.replace('-', ""),
            shown.replace('-', " "),
            shown.replace('-', "\u{2013}"),
            format!("  {shown}\n"),
            shown.replace('0', "o").replace('1', "l"),
        ] {
            assert!(DeviceCode::parse(&typed) == Some(code), "{typed:?}");
        }
    }

    #[test]
    fn what_isnt_a_code_is_refused() {
        let shown = DeviceCode::of(&id(7)).to_string();
        for typed in [
            String::new(),
            shown[1..].to_owned(),
            format!("{shown}0"),
            format!("U{}", &shown[1..]),
            format!("é{}", &shown[1..]),
        ] {
            assert!(DeviceCode::parse(&typed).is_none(), "{typed:?}");
        }
    }

    #[test]
    fn a_code_isnt_in_its_debug() {
        assert_eq!(format!("{:?}", DeviceCode::of(&id(7))), "DeviceCode(..)");
    }
}
