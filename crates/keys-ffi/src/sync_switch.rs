//! Switching an indexed vault on for another of the account's devices,
//! across the FFI ([`keys_sync::switch`]).
//!
//! **Switching on** ([`SyncService::switch_on`]) is the user's choice of a
//! device, made on a device that holds the vault: the core seals the chosen
//! device the vault's secrets at its current epoch (its document's ticket
//! from the node, its keyfile's key from [`crate::SyncVaultKeys`], and the
//! key its password is sealed under in the account). The
//! vault is one the list syncs by its id in the account on the document the
//! account indexes it on, and this device has taken its part
//! ([`SyncService::take_part`]). Name the device by its device id as this
//! client knows it from outside the fleet: an id that device sent this one
//! over a pairing's session (Add Device or a check between two devices, see
//! [`PairingOtherDevice`](crate::PairingOtherDevice)), or one the user
//! checked in full against what that device shows on its own screen. Never
//! pick it from anything the fleet says (its members, their states, a
//! device's name or details): the rule, "Whom to seal to", is in
//! KNOWN-SECURITY-LIMITATIONS.md §5. A device may be shown by name beside
//! an id the client already knows.
//!
//! **Taking it up**, on the device it was switched on for, once the app is
//! unlocked (at each unlock, as for taking part):
//!
//! 1. [`SyncService::switched_on`] lists the vaults switched on for this
//!    device that the list doesn't name, by their id in the account.
//! 2. Keep the id beside the copy of the vault it goes with, and name it in
//!    the list with no document yet ([`crate::SyncVaultWanted`],
//!    `fleet_vault_id` set, `doc_id` none).
//! 3. [`SyncService::switched_on_factors`] gives the vault's keyfile (a
//!    `KeePass` `.keyx`) and its password. Store them beside any the copy
//!    opens with now, change the copy to both (keeping its password where
//!    none is given), then make them the vault's so
//!    [`crate::SyncVaultKeys`] gives them.
//!    A device that had the vault before is refused
//!    [`SyncTakeUpRefused::PasswordNeeded`]: ask the user for the vault's
//!    password, never showing or hinting at it, and ask again with it. A
//!    vault shut here takes its password to open, and removing it and
//!    switching it on again mustn't get round that.
//! 4. [`SyncService::take_up_switch_on`] joins the vault's document (the
//!    ticket never leaves the core) once the key store gives those.
//!    Record the document it returns in the list, as for
//!    [`SyncService::join`], then [`SyncService::take_part`].
//!
//! A client may do this unasked only where every device that gave the vault
//! is one it knows from outside the fleet and this device never had it, and
//! checks that again between joining and taking part
//! (KNOWN-SECURITY-LIMITATIONS.md §5). Otherwise it asks the user first.
//!
//! The copy this device had and the copies on the document are merged as
//! any sync round merges them: switching on combines two copies of one
//! vault, it doesn't choose between them. A device with no copy takes one
//! from the document instead ([`crate::sync_first_copy`]).
//!
//! Nothing is published to the document until a copy from it has merged
//! (the vault's status reads `AwaitingSwitchOnCopy`): until then nothing shows
//! the document holds the vault the copy is. Keep the keyfile and password
//! step 3 replaced until then, and put them back if the user abandons the
//! take-up before a copy merges.

// uniffi exports take owned arguments.
#![allow(clippy::needless_pass_by_value)]

use std::sync::Arc;

use keys_account::fleet::{SwitchIntent, SwitchIntentRefused, SwitchRefused};
use keys_sync as ks;
use zeroize::Zeroizing;

use crate::account::{DeviceVaultKey, id32, key32};
use crate::sync_service::{
    SyncIdKind, SyncRemoval, SyncSealedFactors, SyncService, SyncVerbError, vault_id,
};

/// Why a vault can't be switched on for a device as asked; nothing was
/// written.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum SyncSwitchRefused {
    /// This device isn't a current device of the account.
    NotCurrent,
    /// The device named is this one: a device switches a vault on for
    /// itself by taking its part.
    ThisDevice,
    /// The device named isn't a current device of the account.
    MemberNotCurrent,
    /// The account doesn't index the vault, by the id the list names it by,
    /// on the document this device syncs it on: index it, take its re-key
    /// up, or name it by its id first.
    NotIndexedHere,
    /// This device hasn't taken its part in the vault at its current epoch:
    /// [`SyncService::take_part`] first.
    NotMemberHere,
    /// The keyfile the vault opens with here isn't the one sealed for it in
    /// the account (or it opens with none).
    KeyfileDiffers,
    /// The password the vault opens with here isn't the account's current
    /// one for it.
    PasswordDiffers,
}

impl From<SwitchRefused> for SyncVerbError {
    fn from(refused: SwitchRefused) -> Self {
        use SyncSwitchRefused as R;
        let reason = match refused {
            SwitchRefused::NotCurrent => R::NotCurrent,
            SwitchRefused::ThisDevice => R::ThisDevice,
            SwitchRefused::MemberNotCurrent => R::MemberNotCurrent,
            SwitchRefused::NotIndexedHere => R::NotIndexedHere,
            SwitchRefused::NotMemberHere => R::NotMemberHere,
            SwitchRefused::KeyfileDiffers => R::KeyfileDiffers,
            SwitchRefused::PasswordDiffers => R::PasswordDiffers,
            // Sealing failed: no record was made.
            SwitchRefused::Seal(_) => return Self::Unsealable,
        };
        Self::SwitchRefused { reason }
    }
}

impl From<ks::SwitchOnError> for SyncVerbError {
    fn from(error: ks::SwitchOnError) -> Self {
        match error {
            ks::SwitchOnError::Refused(refused) => refused.into(),
            ks::SwitchOnError::Verb(verb) => verb.into(),
        }
    }
}

/// What switching a vault on for a device did ([`SyncService::switch_on`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum SyncSwitchedOn {
    /// This device sealed the device the vault's secrets.
    Sealed,
    /// A record of this device's sealing the device the vault's secrets at
    /// its current epoch is there already (whether it opens is the
    /// member's to find): nothing was written.
    AlreadySealed,
}

impl From<ks::SwitchedOn> for SyncSwitchedOn {
    fn from(switched: ks::SwitchedOn) -> Self {
        match switched {
            ks::SwitchedOn::Sealed => Self::Sealed,
            ks::SwitchedOn::AlreadySealed => Self::AlreadySealed,
        }
    }
}

/// Why a switch intent can't be written as asked
/// ([`SyncService::write_switch`]); nothing was written.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum SyncSwitchIntentRefused {
    /// This device isn't a current device of the account.
    NotCurrent,
    /// The device named isn't a current device of the account.
    DeviceNotCurrent,
    /// The account doesn't index the vault.
    NotIndexed,
    /// On, for a device never sealed the vault at its current epoch: switch
    /// it on with [`SyncService::switch_on`] from a device holding it.
    NotMember,
    /// Off, where no device would be left holding the vault, counting
    /// switch-offs already written as carried out.
    WouldLeaveNoHolder,
    /// Off, for this device itself while it syncs the vault: let the vault
    /// go here with `release_and_remove` instead. Syncing none of it (a
    /// switch-on it never took up), it may write one, declining the vault;
    /// with a holding it never released still standing, decline it from
    /// another device.
    ThisDevice,
}

impl From<SwitchIntentRefused> for SyncVerbError {
    fn from(refused: SwitchIntentRefused) -> Self {
        use SyncSwitchIntentRefused as R;
        let reason = match refused {
            SwitchIntentRefused::NotCurrent => R::NotCurrent,
            SwitchIntentRefused::DeviceNotCurrent => R::DeviceNotCurrent,
            SwitchIntentRefused::NotIndexed => R::NotIndexed,
            SwitchIntentRefused::NotMember => R::NotMember,
            SwitchIntentRefused::WouldLeaveNoHolder => R::WouldLeaveNoHolder,
            SwitchIntentRefused::ThisDevice => R::ThisDevice,
        };
        Self::SwitchIntentRefused { reason }
    }
}

/// Why a vault switched off for this device
/// ([`SyncService::release_switched_off`]), or let go only if it's held
/// elsewhere ([`SyncService::release_if_held_elsewhere`]), isn't let go yet;
/// nothing was written.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum SyncSwitchOffRefused {
    /// The latest switch intent for this device doesn't say off.
    NotSwitchedOff,
    /// No other device, not switched off itself, says it holds this
    /// device's present copy: keep syncing, and ask again after a later
    /// read.
    NotUpToDateElsewhere,
}

impl From<ks::SwitchOffRefused> for SyncVerbError {
    fn from(refused: ks::SwitchOffRefused) -> Self {
        use SyncSwitchOffRefused as R;
        let reason = match refused {
            ks::SwitchOffRefused::NotSwitchedOff => R::NotSwitchedOff,
            ks::SwitchOffRefused::NotUpToDateElsewhere => R::NotUpToDateElsewhere,
        };
        Self::SwitchOffRefused { reason }
    }
}

/// Why a vault switched on for this device can't be taken up.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum SyncTakeUpRefused {
    /// The list names the vault by no id in the account: name it by the id
    /// [`SyncService::switched_on`] gives first.
    NotNamed,
    /// The list, or the core, already syncs the vault on a document: take
    /// part, or take its re-key up, instead.
    AlreadySynced,
    /// The account doesn't have the vault, by the id the list names it by,
    /// switched on for this device (or this device let it go).
    NotSwitchedOn,
    /// Nothing sealed to this device at the vault's current epoch opens
    /// here.
    NotSealedHere,
    /// This device had the vault before: ask the user for its password, and
    /// ask again with what they type.
    PasswordNeeded,
    /// What the user typed isn't the vault's password.
    PasswordWrong,
    /// The key store doesn't give the sealed keyfile for the vault yet:
    /// change the vault to the factors [`SyncService::switched_on_factors`]
    /// gives, and store them, first.
    KeyfileNotTaken,
    /// As [`Self::KeyfileNotTaken`], of the vault's password.
    PasswordNotTaken,
}

impl From<ks::TakeUpRefused> for SyncVerbError {
    fn from(refused: ks::TakeUpRefused) -> Self {
        use SyncTakeUpRefused as R;
        let reason = match refused {
            ks::TakeUpRefused::NotNamed => R::NotNamed,
            ks::TakeUpRefused::AlreadySynced => R::AlreadySynced,
            ks::TakeUpRefused::NotSwitchedOn => R::NotSwitchedOn,
            ks::TakeUpRefused::NotSealedHere => R::NotSealedHere,
            ks::TakeUpRefused::PasswordNeeded => R::PasswordNeeded,
            ks::TakeUpRefused::PasswordWrong => R::PasswordWrong,
            ks::TakeUpRefused::KeyfileNotTaken => R::KeyfileNotTaken,
            ks::TakeUpRefused::PasswordNotTaken => R::PasswordNotTaken,
        };
        Self::TakeUpRefused { reason }
    }
}

#[uniffi::export(async_runtime = "tokio")]
impl SyncService {
    /// Switches the vault `vault_id` on for the device `member` (its device
    /// id, as this client knows it from outside the fleet): seals it the
    /// vault's secrets at the vault's current epoch, unless this device has
    /// already ([`SyncSwitchedOn::AlreadySealed`]). `my_key` is this
    /// device's vault key (the app is unlocked).
    ///
    /// # Errors
    /// [`SyncVerbError::SwitchRefused`] with the reason (nothing written);
    /// [`SyncVerbError::InvalidId`] for a `member` that isn't a device id;
    /// [`SyncVerbError::KeyUnavailable`] if the key store can't give the
    /// vault's keyfile now (ask again);
    /// [`SyncVerbError::KeyFactorsUnusable`]; [`SyncVerbError::NoDoc`]
    /// unless the list syncs the vault on a document the core holds it on;
    /// [`SyncVerbError::FleetUnread`] (ask again);
    /// [`SyncVerbError::MoveInFlight`], [`SyncVerbError::ReleaseInFlight`],
    /// [`SyncVerbError::NoAccount`], [`SyncVerbError::NotEnrolled`],
    /// [`SyncVerbError::Superseded`] (the vault moved meanwhile),
    /// [`SyncVerbError::NodeUnavailable`], [`SyncVerbError::Unsealable`], or
    /// a write's.
    pub async fn switch_on(
        &self,
        vault_id: String,
        member: Vec<u8>,
        my_key: Arc<DeviceVaultKey>,
    ) -> Result<SyncSwitchedOn, SyncVerbError> {
        let request = ks::SwitchOn {
            vault: self::vault_id(vault_id)?,
            member: id32(&member).map_err(|_| SyncVerbError::InvalidId {
                kind: SyncIdKind::Device,
            })?,
            vault_key: my_key.shared(),
        };
        Ok(self.inner.switch_on(request).await?.into())
    }

    /// The vaults switched on for this device that the list doesn't name by
    /// their id in the account, by that id: each whose current epoch has
    /// secrets some current device sealed to this device, unless this
    /// device let it go there. Ask at each unlock; listing one opens
    /// nothing.
    ///
    /// # Errors
    /// [`SyncVerbError::FleetUnread`] (ask again);
    /// [`SyncVerbError::MoveInFlight`], [`SyncVerbError::NoAccount`],
    /// [`SyncVerbError::NotEnrolled`] (also if this device isn't a current
    /// device), [`SyncVerbError::NodeUnavailable`] (ask again).
    pub async fn switched_on(&self) -> Result<Vec<Vec<u8>>, SyncVerbError> {
        let vaults = self.inner.switched_on().await?;
        Ok(vaults.into_iter().map(|vault| vault.to_vec()).collect())
    }

    /// Says whether the current device `device_id` (this one or another)
    /// should sync the vault the account indexes as `fleet_vault_id`. Any
    /// current device may say it, holding the vault or not; the latest
    /// wins. On, it seals nothing: it brings back a seal already standing
    /// for that device at the vault's current epoch (a device that let the
    /// vault go). Off, the device lets the vault go when it next reads the
    /// fleet, once another device vouches for its copy. On is refused
    /// (`NotMember`) where no seal stands (a re-key since the device let the
    /// vault go): a device holding the vault then calls `switch_on`, which
    /// writes the switch-on itself.
    ///
    /// When the user adds a vault back on this device, or switches it on
    /// here, write it on for this device first. That matters where a
    /// switch-off another device wrote is the latest (written after this
    /// device let the vault go, ahead of it by clock, or this device's own
    /// carried by a removal another device ran, which makes that device its
    /// writer): `take_part` can't
    /// tell an add-back from a routine unlock and leaves it standing, so the
    /// vault would be let go again. The switch-on is latest only by its
    /// writer's clock (KNOWN-SECURITY-LIMITATIONS.md §5).
    ///
    /// # Errors
    /// [`SyncVerbError::SwitchIntentRefused`] with the reason;
    /// [`SyncVerbError::InvalidId`]; [`SyncVerbError::ReleaseInFlight`] (on,
    /// for this device while it lets the vault go);
    /// [`SyncVerbError::FleetUnread`] (ask again);
    /// [`SyncVerbError::MoveInFlight`], [`SyncVerbError::NoAccount`],
    /// [`SyncVerbError::NotEnrolled`], [`SyncVerbError::NodeUnavailable`], or
    /// a write's.
    pub async fn write_switch(
        &self,
        fleet_vault_id: Vec<u8>,
        device_id: Vec<u8>,
        on: bool,
    ) -> Result<(), SyncVerbError> {
        let switch = SwitchIntent {
            vault_id: crate::fleet::vault_id(&fleet_vault_id).map_err(|_| {
                SyncVerbError::InvalidId {
                    kind: SyncIdKind::Vault,
                }
            })?,
            device_id: id32(&device_id).map_err(|_| SyncVerbError::InvalidId {
                kind: SyncIdKind::Device,
            })?,
            on,
        };
        Ok(self.inner.write_switch(switch).await?)
    }

    /// The vaults the list syncs, by the list's ids, that another device
    /// switched off for this one and that aren't let go yet. Ask at each unlock and after
    /// each fleet read; give each to [`Self::release_switched_off`].
    ///
    /// # Errors
    /// [`SyncVerbError::FleetUnread`] (ask again);
    /// [`SyncVerbError::MoveInFlight`], [`SyncVerbError::NoAccount`],
    /// [`SyncVerbError::NotEnrolled`] (also if this device isn't a current
    /// device), [`SyncVerbError::NodeUnavailable`] (ask again).
    pub async fn switched_off(&self) -> Result<Vec<String>, SyncVerbError> {
        let vaults = self.inner.switched_off().await?;
        Ok(vaults
            .into_iter()
            .map(|vault| vault.as_str().to_owned())
            .collect())
    }

    /// Lets the vault `vault_id` go as another device asked, once another
    /// device (the one that asked or not), not switched off itself, holds
    /// `present_head` (the content hash of this device's present copy, as
    /// for `last_copy`), both when it is asked and by the read begun after
    /// one heard the release; [`SyncVerbError::ReleaseUnseen`] if not by
    /// the second. As [`SyncService::release_and_remove`] otherwise, but
    /// there is no read for the caller to look at again.
    ///
    /// Once it returns `Done`, keep the vault's copy out of sync but
    /// recoverable as a file until the user discards it, never deleted: on
    /// a desktop with a system Trash (macOS, Windows' Recycle Bin, the
    /// freedesktop Trash), move it to the Trash; on a mobile client with no
    /// Trash it can reach, keep it in app-private storage on a list of
    /// vaults removed from sync, with no expiry. Handle its keyfile as for
    /// any vault the user removes: never put it beside the file, and never
    /// re-key the copy to open with the password alone. Until the vault is
    /// re-keyed or written off, switching this device on again gives the
    /// keyfile back (`switched_on_factors`); after, only a backup that
    /// carries it opens the copy.
    ///
    /// # Errors
    /// [`SyncVerbError::SwitchOffRefused`] with the reason (keep syncing);
    /// [`SyncVerbError::InvalidId`] if `present_head` isn't 32 bytes; else
    /// as for [`SyncService::release_and_remove`].
    pub async fn release_switched_off(
        &self,
        vault_id: String,
        present_head: Vec<u8>,
    ) -> Result<SyncRemoval, SyncVerbError> {
        let present_head = key32(&present_head).map_err(|_| SyncVerbError::InvalidId {
            kind: SyncIdKind::ContentHash,
        })?;
        Ok(self
            .inner
            .release_switched_off(self::vault_id(vault_id)?, present_head)
            .await?
            .into())
    }

    /// Lets the vault go from this device as
    /// [`SyncService::release_and_remove`] does, but only while another
    /// device holds `present_head` (the content hash of this device's
    /// present copy, as for `last_copy`), both when it is asked and by the
    /// read begun after such a device heard the release. Use it where the
    /// user was told only that the vault stays on their other devices; on a
    /// refusal, warn them in full and ask again before removing it another
    /// way. That device may have let its copy go with its word of that still
    /// on its way, so keep the vault's copy as after `release_and_remove`,
    /// and don't change the vault while this waits.
    ///
    /// # Errors
    /// [`SyncVerbError::SwitchOffRefused`] with `NotUpToDateElsewhere`
    /// (nothing was written); [`SyncVerbError::InvalidId`] if
    /// `present_head` isn't 32 bytes; else as for
    /// [`SyncService::release_and_remove`], [`SyncVerbError::ReleaseUnseen`]
    /// also if no device that answered holds the copy any more: the usual
    /// answer where the only device that has the copy is off. This device
    /// then reads as having let the vault go while it syncs on, so take its
    /// part again ([`SyncService::take_part`]).
    pub async fn release_if_held_elsewhere(
        &self,
        vault_id: String,
        present_head: Vec<u8>,
    ) -> Result<SyncRemoval, SyncVerbError> {
        let present_head = key32(&present_head).map_err(|_| SyncVerbError::InvalidId {
            kind: SyncIdKind::ContentHash,
        })?;
        Ok(self
            .inner
            .release_if_held_elsewhere(self::vault_id(vault_id)?, present_head)
            .await?
            .into())
    }

    /// The keyfile sealed to this device for the vault `vault_id`, switched
    /// on for it, and the vault's password. The list names the vault by its
    /// id in the account with no document yet. `my_key` is this device's
    /// vault key (the app is unlocked), and `typed_password` what the user
    /// typed once asked for the vault's password. Change this device's copy
    /// of the vault to both (keeping its password where none is given), and
    /// store them as the vault's, then [`Self::take_up_switch_on`].
    ///
    /// # Errors
    /// [`SyncVerbError::TakeUpRefused`] with the reason;
    /// [`SyncVerbError::FleetUnread`] (ask again);
    /// [`SyncVerbError::MoveInFlight`], [`SyncVerbError::NoAccount`],
    /// [`SyncVerbError::NotEnrolled`] (also if this device isn't a current
    /// device), [`SyncVerbError::NodeUnavailable`].
    pub async fn switched_on_factors(
        &self,
        vault_id: String,
        my_key: Arc<DeviceVaultKey>,
        typed_password: Option<Vec<u8>>,
    ) -> Result<SyncSealedFactors, SyncVerbError> {
        let typed_password = typed_password.map(Zeroizing::new);
        let sealed = self
            .inner
            .switched_on_factors(ks::SwitchedOnVault {
                vault: self::vault_id(vault_id)?,
                vault_key: my_key.shared(),
                typed_password,
            })
            .await?;
        Ok(sealed.into())
    }

    /// Takes up the vault `vault_id`, switched on for this device: once the
    /// key store gives the factors [`Self::switched_on_factors`] gives,
    /// joins the vault's document with the ticket sealed to this device
    /// beside it. Record the document it returns in the list, as for
    /// [`Self::join`], then [`Self::take_part`]. Asked again once the vault
    /// syncs, it is refused [`SyncTakeUpRefused::AlreadySynced`].
    ///
    /// This works from the latest read, which can be newer than the status a
    /// client last saw. A client that takes a vault up unasked, going by who
    /// sealed it, checks that again once this returns, from a fresh status
    /// and for the document returned, before [`Self::take_part`]
    /// (KNOWN-SECURITY-LIMITATIONS.md §5).
    ///
    /// # Errors
    /// [`SyncVerbError::TakeUpRefused`] with the reason
    /// ([`SyncTakeUpRefused::KeyfileNotTaken`] while the key store gives
    /// another keyfile or none, [`SyncTakeUpRefused::PasswordNotTaken`]
    /// while it gives another password); [`SyncVerbError::KeyUnavailable`]
    /// (ask again); [`SyncVerbError::KeyFactorsUnusable`];
    /// [`SyncVerbError::FleetUnread`] (ask again);
    /// [`SyncVerbError::MoveInFlight`], [`SyncVerbError::NoAccount`],
    /// [`SyncVerbError::NotEnrolled`], [`SyncVerbError::NodeUnavailable`],
    /// [`SyncVerbError::PairingInFlight`], or a join's
    /// ([`crate::SyncTransportFailure::ContentUnavailable`] if no device that
    /// has the vault answered in time: ask again later).
    pub async fn take_up_switch_on(
        &self,
        vault_id: String,
        my_key: Arc<DeviceVaultKey>,
    ) -> Result<Vec<u8>, SyncVerbError> {
        let doc = self
            .inner
            .take_up_switch_on(ks::SwitchedOnVault {
                vault: self::vault_id(vault_id)?,
                vault_key: my_key.shared(),
                typed_password: None,
            })
            .await?;
        Ok(doc.0.to_vec())
    }
}
