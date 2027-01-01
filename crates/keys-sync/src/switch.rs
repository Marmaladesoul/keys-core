//! Switching an indexed vault on or off for one of the account's devices,
//! run by the sync service: the device that holds it seals the other its
//! secrets ([`crate::SyncService::switch_on`]), and the other takes it up
//! ([`crate::SyncService::switched_on`],
//! [`crate::SyncService::switched_on_factors`],
//! [`crate::SyncService::take_up_switch_on`]); any device says a device
//! should or shouldn't sync it ([`crate::SyncService::write_switch`]), and
//! a device switched off lets it go ([`crate::SyncService::switched_off`],
//! [`crate::SyncService::release_switched_off`]).
//!
//! **What the user wants** is a switch intent per vault and device
//! ([`keys_account::fleet::SwitchIntent`]), the latest from any current
//! device winning; **what a device has** is its holding. Every switch
//! writes the intent: switching on, switching off from another device, and
//! a device letting a vault go itself ([`crate::SyncService::release_and_remove`]).
//! A device converges on what its intent says when it next reads the
//! fleet document, whether its user is there or not. A client adding a
//! vault back on a device, or switching it on there, writes that device's
//! switch-on first ([`crate::SyncService::write_switch`]): nothing else
//! tells the core the user asked.
//!
//! **Switching on** is the user's choice of a device, on a device that
//! holds the vault: the core seals the chosen device the vault's secrets at
//! its current epoch ([`keys_account::fleet::plan_switch_on`]): the
//! document's ticket from the node, the keyfile's key, and the key the
//! vault's password is sealed under. The keyfile and password the client's
//! key provider gives must be the account's, so what the member is given is
//! what the account's members hold, and a vault the user has shut isn't
//! switched on from here. The client names the member by its device id as it knows it from
//! outside the fleet (the rule, "Whom to seal to", is in
//! KNOWN-SECURITY-LIMITATIONS.md §5); the core checks it is a current
//! device other than this one. A device that let the vault go at its
//! current epoch is sealed nothing afresh: the seal it let go of still
//! stands there, and the intent, later than its release, brings it back.
//! An intent alone does the same from any current device, but never seals:
//! a device never sealed the vault is switched on only from one holding
//! it.
//!
//! **Switching off** another device writes an intent alone; the writer
//! refuses one that would leave no device holding the vault, counting
//! switch-offs already written as carried out, and one for itself (a
//! device switches itself off by letting the vault go). The device switched off
//! lists the vault ([`crate::SyncService::switched_off`]) and lets it go
//! ([`crate::SyncService::release_switched_off`]) once another device, not
//! itself switched off, says it holds this device's present copy (the
//! intent's writer among them, so a lone custodian can switch off the one
//! other holder). The core asks no more of it. However a vault is let go,
//! by another device's switch-off or by the user here, the client then keeps
//! the copy **out of sync but recoverable as a file** until the user
//! discards it: on a desktop with a system Trash (macOS, Windows' Recycle
//! Bin, the freedesktop Trash) it goes to the Trash; on a mobile client
//! with no Trash it can reach, a list of vaults removed from sync in
//! app-private storage keeps it, with no expiry. The exception is a copy
//! the user let go here that the account's read then shows to be the only
//! one: it stays where it is, its keyfile with it
//! ([`crate::SyncService::release_and_remove`]). Otherwise its keyfile is handled as
//! for any vault the user removes, never put beside the file, and the copy
//! is never re-keyed to open with the password alone. Until the vault is
//! re-keyed or written off, switching the device on again gives the
//! keyfile back
//! ([`crate::SyncService::switched_on_factors`]); after a re-key or a
//! write-off, only a backup that carries the keyfile opens the copy. So
//! it recovers a raced switch-off, whose seal still stands; a forged one
//! followed by a re-key or write-off (KNOWN-SECURITY-LIMITATIONS.md §5)
//! leaves the copy openable only from such a backup.
//!
//! **Taking it up** is the member's half, done once the app is unlocked,
//! in the steps a re-key is taken up in ([`crate::rekey`]):
//!
//! 1. [`crate::SyncService::switched_on`] lists, from the latest read, the
//!    vaults sealed to this device that its list doesn't name.
//! 2. The client names one by its id in the account with no document yet
//!    ([`crate::VaultSyncWanted::fleet_vault`]): no device syncs a vault its
//!    list doesn't name by its id, as only a named vault stops publishing
//!    to a document a re-key moves it off.
//! 3. [`crate::SyncService::switched_on_factors`] opens the keyfile's key
//!    sealed to it, and the vault's password. The key is itself a keyfile the
//!    vault opens with: the client changes any copy of the vault it has to
//!    both and gives them to its key provider.
//! 4. [`crate::SyncService::take_up_switch_on`] checks the key provider now
//!    gives those, then joins the epoch's document with the ticket
//!    sealed beside it (which never leaves the core). The client records
//!    the document it returns, as for [`crate::SyncService::join`], then
//!    takes its part ([`crate::SyncService::take_part`]).
//!
//! **A device that had the vault before must be given its password**
//! ([`TakeUpRefused::PasswordNeeded`]): one whose own seal stands at the
//! vault's epoch, or that says it holds the vault or let it go, at any epoch
//! ([`keys_account::fleet::FleetVault::had_by`]). A vault the user has shut
//! takes its password to open, and removing it and adding it back must not
//! get round that.
//!
//! The device's own copy and the copies on the document are merged as any
//! sync round merges them: switching on combines, it doesn't choose. A
//! device with no copy takes a first one from the document
//! ([`crate::first_copy`]). But the
//! document is joined awaiting a copy
//! ([`crate::state_file::Proof::AwaitingCopy`]): nothing is published there
//! until a peer's copy from it merges, whatever standing the account's
//! index gives it. The index names a vault's document on the word of
//! whoever signs as the account, so only a merge shows the document holds
//! the vault this device's copy is.

use std::fmt;
use std::sync::Arc;

use keys_account::fleet::{DeviceId as FleetDeviceId, SwitchRefused};
use keys_pairing::DeviceVaultKey;
use zeroize::Zeroizing;

use crate::ids::VaultId;
use crate::service::VerbError;

/// What switching a vault on for a device takes: the vault, as this
/// device's list syncs it; the device the user chose, by its device id; and
/// this device's vault key (the app is unlocked).
pub struct SwitchOn {
    pub vault: VaultId,
    pub member: FleetDeviceId,
    pub vault_key: Arc<DeviceVaultKey>,
}

impl fmt::Debug for SwitchOn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SwitchOn")
            .field("vault", &self.vault)
            .finish_non_exhaustive()
    }
}

/// What switching a vault on for a device did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SwitchedOn {
    /// This device sealed the device the vault's secrets.
    Sealed,
    /// A record of this device's sealing the device the vault's secrets at
    /// its current epoch is there already (whether it opens is the
    /// member's to find): nothing was written.
    AlreadySealed,
}

/// Why switching a vault on didn't finish.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SwitchOnError {
    /// The vault can't be switched on for the device as asked; nothing was
    /// written.
    #[error(transparent)]
    Refused(#[from] SwitchRefused),
    /// The verb failed; ask again.
    #[error(transparent)]
    Verb(#[from] VerbError),
}

/// What taking up a vault switched on for this device takes: the vault, as
/// the client's list names it, and this device's vault key (the app is
/// unlocked).
pub struct SwitchedOnVault {
    pub vault: VaultId,
    pub vault_key: Arc<DeviceVaultKey>,
    /// The password the user typed, once asked for it
    /// ([`TakeUpRefused::PasswordNeeded`]).
    pub typed_password: Option<Zeroizing<Vec<u8>>>,
}

impl fmt::Debug for SwitchedOnVault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SwitchedOnVault")
            .field("vault", &self.vault)
            .finish_non_exhaustive()
    }
}

/// Why a vault switched off for this device
/// ([`crate::SyncService::release_switched_off`]), or let go only if it's
/// held elsewhere ([`crate::SyncService::release_if_held_elsewhere`]), isn't
/// let go.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SwitchOffRefused {
    /// The latest switch intent for this device doesn't say off.
    #[error("the vault isn't switched off for this device")]
    NotSwitchedOff,
    /// No other device, not switched off itself, says it holds this
    /// device's present copy: keep syncing, and ask again once one does.
    #[error("no other device vouches for this device's present copy")]
    NotUpToDateElsewhere,
}

/// Why a vault switched on for this device can't be taken up.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum TakeUpRefused {
    /// The client's list doesn't name the vault by an id in the account:
    /// name it by the id [`crate::SyncService::switched_on`] gives first.
    #[error("the list names the vault by no id in the account")]
    NotNamed,
    /// The list, or the core, already syncs the vault on a document: it is
    /// this device's to take its part in, or to take a re-key up for.
    #[error("the vault already syncs on a document here")]
    AlreadySynced,
    /// The account doesn't have the vault, by the id the list names it by,
    /// switched on for this device: no current device sealed it the
    /// vault's secrets at its current epoch, or it let the vault go there.
    #[error("the vault isn't switched on for this device")]
    NotSwitchedOn,
    /// Nothing sealed to this device at the vault's current epoch opens as
    /// a ticket for the epoch's document with a keyfile key beside it.
    #[error("nothing sealed to this device at the vault's epoch opens")]
    NotSealedHere,
    /// This device had the vault before: ask the user for its password.
    #[error("the vault's password must be typed")]
    PasswordNeeded,
    /// The password the user typed isn't the vault's.
    #[error("the password typed isn't the vault's")]
    PasswordWrong,
    /// The key provider doesn't give the sealed keyfile's key for the vault
    /// yet: change the vault to the factors
    /// [`crate::SyncService::switched_on_factors`] gives, and give those to
    /// the key provider, first.
    #[error("the vault doesn't open with the sealed keyfile here yet")]
    KeyfileNotTaken,
    /// As [`Self::KeyfileNotTaken`], of the vault's password.
    #[error("the vault doesn't open with its password in the account here yet")]
    PasswordNotTaken,
}
