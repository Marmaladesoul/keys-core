//! Taking up a re-key: what a member does once the account moves a vault
//! it syncs to a new document under a new keyfile, as a removal that
//! re-keys the vault does to leave the removed device out.
//!
//! A device sees the move in its reads: the account indexes the vault, by
//! the id the client's list names it by, on a document other than the one
//! the list syncs it on. From then on it publishes nothing more to the old
//! document, which the removed device may still read, and says so
//! ([`crate::PublishStatus::MovedOn`]). Nothing about the move is stored:
//! each read says it again, and until the account is first read after it
//! is named (at each launch), a vault the list names an id for publishes
//! nothing ([`crate::PublishStatus::AwaitingFleetRead`]), so a move seen
//! before a relaunch still holds after it.
//!
//! The device takes it up in three steps, the device that re-keyed
//! included:
//!
//! 1. [`crate::SyncService::rekeyed_keyfile`] opens the new keyfile's key
//!    sealed to it at the new epoch. That key is itself a keyfile the vault
//!    can open with: the client changes its own copy of the vault to it
//!    (the password stays as it is) and gives it to its key provider.
//! 2. [`crate::SyncService::take_up_rekey`] checks the key provider now
//!    gives that same key, so nothing reaches the new document under the
//!    old one, then joins the new document with the ticket sealed to this
//!    device (which never leaves the core) and switches the vault to it,
//!    letting go of the old one. The client records the document it
//!    returns, as for [`crate::SyncService::join`].
//! 3. [`crate::SyncService::take_part`], as at each unlock, says this
//!    device holds the vault at the new epoch.
//!
//! A device the re-key left out has nothing sealed to it at the new epoch,
//! so both verbs refuse it ([`RekeyRefused::NotSealedHere`]).
//!
//! Whoever holds the account identity key can sign an epoch, so the epoch
//! alone doesn't say a holder of the vault re-keyed it. The device that
//! re-keys marks the vault's old document under its own author with a
//! hash of the new document ([`rekey_mark`]), and a member takes a re-key
//! only from a sealer that is itself or that left that mark there: writing
//! to the old document takes its ticket, which the fleet gives only the
//! vault's holders.

use std::fmt;
use std::sync::Arc;

use keys_pairing::DeviceVaultKey;

use crate::ids::{ContentHash, DocId, VaultId};

/// The key a re-key's mark goes under on the vault's old document.
pub const REKEY_MARK_KEY: &[u8] = b"keys/v1/vault/rekey-mark";

/// The keys a take-up lists on the old document: only the mark's.
pub(crate) const REKEY_MARK_KEYS: &[&[u8]] = &[REKEY_MARK_KEY];

/// The domain the mark's hash is derived in.
const REKEY_MARK_CONTEXT: &str = "keys v1 vault rekey mark";

/// What a re-key marks the vault's old document with: a hash of the new
/// document, never its id, since the removed device may still read the old
/// one and a document's id is what it takes to ask for its entries.
#[must_use]
pub fn rekey_mark(new_doc: DocId) -> [u8; 32] {
    blake3::derive_key(REKEY_MARK_CONTEXT, &new_doc.0)
}

/// The content hash an entry carrying [`rekey_mark`] for `new_doc` names,
/// so a mark is checked without fetching it.
pub(crate) fn rekey_mark_hash(new_doc: DocId) -> ContentHash {
    ContentHash::of(&rekey_mark(new_doc))
}

const _: () = assert!(REKEY_MARK_KEY.len() <= keys_account::statement::MAX_ENTRY_KEY_BYTES);

/// What taking up a re-key takes: the vault, and this device's vault key
/// (the app is unlocked).
pub struct RekeyedVault {
    pub vault: VaultId,
    pub vault_key: Arc<DeviceVaultKey>,
}

impl fmt::Debug for RekeyedVault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RekeyedVault")
            .field("vault", &self.vault)
            .finish_non_exhaustive()
    }
}

/// Why a re-key can't be taken up.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RekeyRefused {
    /// The account doesn't index the vault, by the id the client's list
    /// names it by, on a document other than the one the list syncs it on:
    /// there is no re-key to take up.
    #[error("the account hasn't moved the vault to another document")]
    NotMovedOn,
    /// Nothing sealed to this device at the vault's new epoch opens here:
    /// the re-key left it out, or the account has moved to a later fleet
    /// document its sealer hasn't carried the seal into yet.
    #[error("nothing sealed to this device at the vault's new epoch opens")]
    NotSealedHere,
    /// What opens at the new epoch was sealed only by devices that haven't
    /// marked the document this one syncs the vault on for this re-key, as
    /// the device that re-keys does: anyone with the account identity key
    /// can sign an epoch, so a re-key is taken only from a holder. The mark
    /// syncs with that document, so one that hasn't reached this device yet
    /// may still: ask again once the document has synced. A re-key sealed
    /// by hand, with no mark, never is.
    #[error("the re-key was sealed only by devices not known to hold the vault")]
    SealerNotHeld,
    /// Two of the new epoch's sealers sealed this device different keyfile
    /// keys, so neither is taken.
    #[error("the new epoch's sealers sealed this device different keyfile keys")]
    SealersDisagree,
    /// The key provider doesn't give the new keyfile's key for the vault
    /// yet: change the vault to the keyfile
    /// [`crate::SyncService::rekeyed_keyfile`] gives, and give that to the
    /// key provider, first.
    #[error("the vault doesn't open with the new keyfile here yet")]
    KeyfileNotRekeyed,
}
