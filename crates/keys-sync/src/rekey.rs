//! Re-keying a vault, and taking a re-key up: what a member does once the
//! account moves a vault it syncs to a new document under a new keyfile. A
//! removal re-keys the vaults the removed device may hold, to leave it out
//! ([`crate::SyncService::remove_device`]);
//! [`crate::SyncService::rekey_vault`] re-keys one vault on its own, for the
//! members the user chooses, and every device stays in the account.
//!
//! **Re-keying one vault** makes the vault's new document, mints its new
//! keyfile's key, seals each member both, and last writes the epoch, which is
//! what moves the vault ([`keys_account::fleet::plan_vault_rekey`]). The key
//! is minted here, a new one for each ask, and never handed to the client: a
//! device left out by an ask made again may have been sealed the key of the
//! one that failed. Nothing about a re-key is stored here: cut short before
//! the epoch is in, nothing has moved and it is asked again; once it is in,
//! the device that re-keyed takes it up as every member does. A chosen member
//! that doesn't sync the vault yet takes it up as a vault switched on for it
//! ([`crate::switch`]).
//!
//! **Taking it up.**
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
//! ([`keys_account::fleet::RekeyProof`]), beside one from each of the last
//! few documents the vault left before
//! ([`keys_account::fleet::MAX_MOVE_PROOFS`]), so a member that was away for
//! a few re-keys takes up the latest. A member takes a re-key only if it is
//! proven to have left the document it syncs the vault on, under the keyfile
//! key it holds the vault with. The account's claim of a move, with no
//! proof checked, is enough to stop publishing or sharing the old document,
//! which fails safe.
//!
//! **On the user's word.** Honest devices can lack the proof as well:
//! one that took up the other of two re-keys made at once, or missed more
//! re-keys than an epoch carries proofs of. The user can vouch for the move
//! instead ([`MoveWord::User`]), by the device that gave this one the
//! vault's new secrets: they say it is theirs, and with them, by typing the
//! code it shows ([`DeviceCode`]). Its name can't say it, since any device
//! of the account can rename any other. [`RekeyOffer`] is what they are
//! asked about, and their [`Vouch`] counts for that move and that device
//! alone: if either has changed since, it is refused and asked again. It
//! shows the device is to hand, not that it can be trusted: one somebody
//! else controls still shows its code.
//!
//! Every other check stands. This device must be a current one, and take
//! what that device sealed to it at the vault's current epoch, so neither a
//! removed device nor one the re-key left out gets anything by it; and it
//! writes nothing for any other device. Nothing is published to the document
//! until another device's copy from it has merged, which shows it holds this
//! vault, as for a vault switched on ([`crate::switch`]).

use std::fmt;
use std::sync::Arc;

use keys_account::DeviceCode;
use keys_account::fleet::{DeviceId as FleetDeviceId, FleetVault, VaultRekeyRefused};
use keys_pairing::vault_seal::KEYFILE_COMMITMENT_BYTES;
use keys_pairing::{AccountKeys, DeviceVaultKey};

use crate::ids::{DocId, VaultId};
use crate::service::VerbError;

/// What re-keying one vault takes: the vault, as this device's list syncs
/// it; the account's keys and this device's vault key (re-keying is
/// user-present, so the app is unlocked); and the current devices the user
/// chose as its members, this one among them.
pub struct RekeyVault {
    pub vault: VaultId,
    pub account: Arc<AccountKeys>,
    pub vault_key: Arc<DeviceVaultKey>,
    pub members: Vec<FleetDeviceId>,
}

impl fmt::Debug for RekeyVault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RekeyVault")
            .field("vault", &self.vault)
            .field("members", &self.members.len())
            .finish_non_exhaustive()
    }
}

/// Why re-keying a vault didn't finish.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RekeyVaultError {
    /// The vault can't be re-keyed as asked; nothing was written.
    #[error(transparent)]
    Refused(#[from] VaultRekeyRefused),
    /// The verb failed; ask again.
    #[error(transparent)]
    Verb(#[from] VerbError),
}

/// What taking up a re-key takes: the vault, this device's vault key (the
/// app is unlocked), and on whose word the move is taken.
pub struct RekeyedVault {
    pub vault: VaultId,
    pub vault_key: Arc<DeviceVaultKey>,
    pub word: MoveWord,
}

/// On whose word a device takes a vault's move.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MoveWord {
    /// A holder's: the proof it left from the document this device syncs
    /// the vault on. Without one, [`RekeyRefused::MoveUnproven`].
    Proof,
    /// The user's, after that refusal. It stands in for the proof and nothing
    /// else.
    User(Vouch),
}

/// The move of a vault to its current epoch, as the user is asked about it:
/// the epoch's number, its document and the keyfile the account committed to
/// for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OfferedMove {
    pub epoch: u64,
    pub doc: DocId,
    pub keyfile_commitment: [u8; KEYFILE_COMMITMENT_BYTES],
}

impl OfferedMove {
    pub(crate) fn of(vault: &FleetVault) -> Self {
        Self {
            epoch: vault.epoch,
            doc: DocId(vault.doc_id),
            keyfile_commitment: vault.keyfile_commitment,
        }
    }
}

/// What the user can vouch for: a vault's move, and the other current
/// devices that sealed this one the vault's secrets there, in ascending order
/// of id and never none. They gave it the new keyfile; the account doesn't
/// say which of them, if any, moved the vault.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RekeyOffer {
    pub moved: OfferedMove,
    pub from: Vec<FleetDeviceId>,
}

/// The user's word for `moved`: that `device`, one of the offer's, is theirs
/// and with them, by the `code` they typed from it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Vouch {
    pub moved: OfferedMove,
    pub device: FleetDeviceId,
    pub code: DeviceCode,
}

impl fmt::Debug for RekeyedVault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RekeyedVault")
            .field("vault", &self.vault)
            .field("word", &self.word)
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
    /// The device that re-keys always proves its move, and those from the
    /// last few documents the vault left. A device that missed more re-keys
    /// than that, or one before a removal re-keyed the vault, or that took
    /// up the other of two re-keys made at once, is refused this way too,
    /// and takes the vault up on the user's word ([`MoveWord::User`]).
    #[error("the vault's move isn't proven by the document it syncs on here")]
    MoveUnproven,
    /// The user vouched for another move than the account's latest, or for a
    /// device whose secrets for it no longer open here: ask them again, about
    /// a new [`RekeyOffer`].
    #[error("the vault's move isn't the one the user vouched for any more")]
    OfferChanged,
    /// The code the user typed isn't the device's.
    #[error("the code typed isn't that device's")]
    CodeDiffers,
    /// The key provider doesn't give the new keyfile's key for the vault
    /// yet: change the vault to the keyfile
    /// [`crate::SyncService::rekeyed_keyfile`] gives, and give that to the
    /// key provider, first.
    #[error("the vault doesn't open with the new keyfile here yet")]
    KeyfileNotRekeyed,
}
