//! The last-copy guard: before this device stops holding a vault (sync
//! switched off here), where each other device that holds it stands with
//! this device's latest changes.
//!
//! [`FleetCopies::last_copy`] reports facts, never a verdict: each other
//! device holding the vault's current copy is up to date, behind or still
//! setting up, with when it last said it was seen. If one is up to date,
//! switching off can go ahead without asking; otherwise the client shows
//! the facts and the user decides (Check now · Switch Off Anyway · Cancel).
//! A vault no other device holds is [`FleetLastCopy::OnlyHere`]: the switch
//! stays off-limits, and deleting the vault is a different act. A device
//! switched off isn't counted, as it may be letting the vault go too.
//!
//! Every fact is the other device's own word, from its holding statement:
//! an honest device's word is true, but a current device can claim to be up
//! to date. A device that has let the vault go (a released holding) holds
//! no copy, but says so only once its released holding reaches this device,
//! so read the fleet afresh right before asking.

// uniffi exports take owned arguments.
#![allow(clippy::needless_pass_by_value)]

use std::sync::Arc;

use keys_account::fleet::{CopyState, FleetDevice, FleetVault, LastCopy};

use crate::account::{AccountFfiError, id32, key32};
use crate::fleet::vault_id;

/// The content hash a copy of a vault is named by, from the vault file's
/// bytes as they are now: this device's present head, as
/// [`FleetCopies::last_copy`], `SyncService::release_switched_off` and
/// `SyncService::release_if_held_elsewhere` take it. Hash the file once the
/// engine has saved, so it is the copy this device would publish now; a copy
/// published and unchanged since hashes to the head its status names
/// (`own_copy`).
#[uniffi::export]
#[must_use]
pub fn copy_head(copy: Vec<u8>) -> Vec<u8> {
    keys_sync::ContentHash::of(&copy).0.to_vec()
}

/// Where another device stands with this device's latest changes to a
/// vault, as it says.
#[derive(uniffi::Enum, Debug, Clone, Copy, PartialEq, Eq)]
pub enum FleetCopyState {
    /// It can open the vault and has this device's present copy.
    UpToDate,
    /// It can open the vault but hasn't said it has this device's present
    /// copy ("hasn't got your latest changes yet").
    Behind,
    /// It holds the copy but can't open it until the app is next unlocked
    /// there.
    StillSettingUp,
}

impl From<CopyState> for FleetCopyState {
    fn from(state: CopyState) -> Self {
        match state {
            CopyState::UpToDate => Self::UpToDate,
            CopyState::Behind => Self::Behind,
            CopyState::StillSettingUp => Self::StillSettingUp,
        }
    }
}

/// Another device that holds the vault's copy.
#[derive(uniffi::Record, Debug, Clone, PartialEq, Eq)]
pub struct FleetOtherCopy {
    pub device_id: Vec<u8>,
    pub state: FleetCopyState,
    /// When it last said it was seen, in microseconds since the Unix epoch
    /// by its own clock, if it has said.
    pub last_seen: Option<u64>,
}

/// Where a vault's copies are, apart from this device's.
#[derive(uniffi::Enum, Debug, Clone, PartialEq, Eq)]
pub enum FleetLastCopy {
    /// No other device holds the vault's current copy: switching sync off
    /// here would lose the vault. A device switched off isn't counted
    /// though it may still hold a copy; switching it on again counts it
    /// once more.
    OnlyHere,
    /// Each other device that holds it, in ascending order of device id;
    /// `up_to_date_elsewhere` if one of them is up to date, so switching
    /// off here needn't ask.
    Elsewhere {
        copies: Vec<FleetOtherCopy>,
        up_to_date_elsewhere: bool,
    },
}

impl From<LastCopy> for FleetLastCopy {
    fn from(report: LastCopy) -> Self {
        let up_to_date_elsewhere = report.up_to_date_elsewhere();
        match report {
            LastCopy::OnlyHere => Self::OnlyHere,
            LastCopy::Elsewhere(copies) => Self::Elsewhere {
                copies: copies
                    .into_iter()
                    .map(|copy| FleetOtherCopy {
                        device_id: copy.device_id.as_bytes().to_vec(),
                        state: copy.state.into(),
                        last_seen: copy.last_seen,
                    })
                    .collect(),
                up_to_date_elsewhere,
            },
        }
    }
}

/// What a fleet read holds of where the account's vaults are.
#[derive(uniffi::Object)]
pub struct FleetCopies {
    devices: Vec<FleetDevice>,
    vaults: Vec<FleetVault>,
}

impl FleetCopies {
    pub(crate) fn new(devices: Vec<FleetDevice>, vaults: Vec<FleetVault>) -> Arc<Self> {
        Arc::new(Self { devices, vaults })
    }
}

#[uniffi::export]
impl FleetCopies {
    /// Where vault `vault_id`'s copies are, apart from this device's (`me`,
    /// its device id), judged against `present_head`: the content hash of
    /// this device's present copy of the vault, the vault file's bytes as
    /// its own head names them (or would, published now). A member whose
    /// latest switch intent says off isn't counted, as it may be letting
    /// the vault go too. Read it fresh when sync is about to be switched off
    /// here, and again after Check now.
    ///
    /// # Errors
    /// [`AccountFfiError::InvalidVaultIdLength`];
    /// [`AccountFfiError::InvalidKeyLength`] if `me` or `present_head` isn't
    /// 32 bytes; [`AccountFfiError::VaultUnknown`] if the vault isn't in
    /// this read.
    pub fn last_copy(
        &self,
        vault_id: Vec<u8>,
        me: Vec<u8>,
        present_head: Vec<u8>,
    ) -> Result<FleetLastCopy, AccountFfiError> {
        let id = self::vault_id(&vault_id)?;
        let me = id32(&me)?;
        let present_head = key32(&present_head)?;
        let vault = self
            .vaults
            .iter()
            .find(|vault| vault.vault_id == id)
            .ok_or(AccountFfiError::VaultUnknown)?;
        Ok(vault.last_copy(&self.devices, &me, &present_head).into())
    }
}
