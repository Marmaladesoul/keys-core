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
//! is named (at each launch), and while the account is moving to a new
//! fleet document, a vault the list names an id for publishes nothing
//! ([`crate::PublishStatus::AwaitingFleetRead`]), so a move seen before a
//! relaunch still holds after it, and nothing goes to a document the next
//! read may show the vault has left.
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
//! alone doesn't say a holder of the vault moved it. The device that
//! re-keys proves the move (the vault, the document moved from, the new
//! document, the new epoch's number and its keyfile commitment) with an
//! HMAC under a key derived from the keyfile key of the document moved
//! from, and the epoch carries that proof
//! ([`keys_account::fleet::RekeyProof`]). A member takes a re-key only if it
//! is proven from the document it syncs the vault on, under the keyfile key
//! it holds the vault with there. The account's claim of a move, with no
//! proof checked, is enough to stop publishing or sharing the old document,
//! which fails safe.

use std::fmt;
use std::sync::Arc;

use keys_pairing::DeviceVaultKey;

use crate::ids::VaultId;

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
    /// The account's move of the vault isn't proven from the document this
    /// device syncs it on, under the keyfile key it holds the vault with
    /// there: anyone with the account identity key can sign an epoch, so a
    /// move is taken only on a holder's word.
    /// The device that re-keys always proves its move; a move from a
    /// document this device has yet to take up a re-key to (it skipped an
    /// earlier one) is refused this way too, and the vault is paired again.
    #[error("the vault's move isn't proven by the document it syncs on here")]
    MoveUnproven,
    /// The key provider doesn't give the new keyfile's key for the vault
    /// yet: change the vault to the keyfile
    /// [`crate::SyncService::rekeyed_keyfile`] gives, and give that to the
    /// key provider, first.
    #[error("the vault doesn't open with the new keyfile here yet")]
    KeyfileNotRekeyed,
}
