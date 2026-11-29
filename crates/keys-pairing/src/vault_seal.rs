//! Sealing a vault's secrets to one of the account's devices.
//!
//! HPKE (RFC 9180) in its authenticated mode, with one suite:
//! DHKEM(X25519, HKDF-SHA256), HKDF-SHA256 and AES-256-GCM, one message per
//! envelope. The sender's static key is the sealing device's vault key, so
//! an envelope opens only with the key of the device it was sealed to, and
//! only as from the device that sealed it.
//!
//! Two things are sealed ([`SealedSecret`]), each to one of the recipient's
//! two encryption keys, under an HPKE `info` of its own: a vault document's
//! write ticket to the relay key, which a locked device can use, so it goes
//! on syncing; and the vault's keyfile key to the vault key, behind the
//! app's unlock. The caller binds what an envelope is for (the vault, its
//! epoch and document, the recipient) as the associated data.
//!
//! An envelope is `enc ‖ ciphertext ‖ tag`: the 32-byte encapsulated key,
//! then AES-256-GCM's output, [`SEALED_OVERHEAD_BYTES`] longer than the
//! plaintext.

/// The encapsulated key at the front of every envelope: an X25519 public key.
pub const ENCAPPED_KEY_BYTES: usize = 32;
/// AES-256-GCM's tag at the end of every envelope.
pub const TAG_BYTES: usize = 16;
/// What an envelope adds to its plaintext.
pub const SEALED_OVERHEAD_BYTES: usize = ENCAPPED_KEY_BYTES + TAG_BYTES;
/// Length of a vault's keyfile key: the 32 bytes a KDBX keyfile reduces to,
/// which a raw 32-byte keyfile is verbatim.
pub const KEYFILE_KEY_BYTES: usize = 32;
/// Length of a sealed keyfile key.
pub const SEALED_KEYFILE_KEY_BYTES: usize = SEALED_OVERHEAD_BYTES + KEYFILE_KEY_BYTES;

/// What a device seals to another: which of the recipient's keys it is
/// sealed to, and the HPKE `info` it is sealed under, so an envelope of one
/// can't be opened as the other.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SealedSecret {
    /// A vault document's write ticket, to the recipient's relay key.
    Ticket,
    /// A vault's keyfile key, to the recipient's vault key.
    KeyfileKey,
}

impl SealedSecret {
    /// The HPKE `info`. Each is distinct from every other label in the
    /// crate.
    #[must_use]
    pub const fn info(self) -> &'static [u8] {
        match self {
            Self::Ticket => b"keys vault ticket",
            Self::KeyfileKey => b"keys vault keyfile key",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_two_infos_differ() {
        assert_ne!(SealedSecret::Ticket.info(), SealedSecret::KeyfileKey.info());
    }
}
