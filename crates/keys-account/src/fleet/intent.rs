//! Which of the account's devices should sync a vault: the user's word,
//! from any of them.
//!
//! A **switch intent** ([`SwitchIntent`]) says whether one device should
//! sync one vault. Any current device may set it, for itself or for another
//! device, and the latest wins ([`super::read`]): a device the user isn't
//! at (a custodian with no screen, one asleep) is switched from another,
//! and acts on it when it next reads the fleet document. An intent is what
//! the user wants; what a device has is its holding, so the two can
//! differ until the device acts.
//!
//! An intent gives nothing: a device gets a vault only from a seal of its
//! secrets ([`super::secrets`]), which is a user-authorised act for that
//! named device ([`super::plan_switch_on`]), never a response to an
//! intent.
//!
//! It is keyed by vault and device alone, not by epoch or document, so it
//! stands across a re-key or a move, and a removal carries it into the new
//! fleet document with the other records any device may set.

use keys_pairing::keys::PUBLIC_KEY_BYTES;

use super::read::FleetVault;
use super::record::{DeviceId, Reader, RecordError, VAULT_ID_BYTES, VaultId};

/// Switch intent flags.
const ON: u8 = 1;
/// A switch intent's byte form: the vault, the device and the flags.
pub(super) const SWITCH_INTENT_BYTES: usize = VAULT_ID_BYTES + PUBLIC_KEY_BYTES + 1;

/// Whether `device_id` should sync `vault_id`, as the user last said on any
/// of the account's devices. Any current device may set it; the latest
/// wins.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SwitchIntent {
    pub vault_id: VaultId,
    pub device_id: DeviceId,
    /// Whether the device should sync the vault.
    pub on: bool,
}

impl SwitchIntent {
    /// What it is about: one slot per (vault, device) for each writer.
    pub(super) fn subject(&self) -> [&[u8]; 2] {
        [&self.vault_id, self.device_id.as_bytes()]
    }

    pub(super) fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.vault_id);
        out.extend_from_slice(self.device_id.as_bytes());
        out.push(if self.on { ON } else { 0 });
    }

    pub(super) fn decode(reader: &mut Reader<'_>) -> Result<Self, RecordError> {
        let vault_id = reader.array()?;
        let device_id = reader.device_id()?;
        let [flags] = reader.array()?;
        if flags & !ON != 0 {
            return Err(RecordError::Malformed);
        }
        reader.finish()?;
        Ok(Self {
            vault_id,
            device_id,
            on: flags & ON != 0,
        })
    }
}

/// The latest switch intent for one device, as read: whether it should
/// sync the vault, and which device said so.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeviceSwitch {
    pub device_id: DeviceId,
    /// Whether the device should sync the vault.
    pub on: bool,
    /// The device that wrote the intent.
    pub by: DeviceId,
}

impl FleetVault {
    /// The latest switch intent for `device`, if any current device has
    /// written one.
    #[must_use]
    pub fn switch_of(&self, device: &DeviceId) -> Option<&DeviceSwitch> {
        self.switches.iter().find(|s| s.device_id == *device)
    }

    /// Whether the latest switch intent for `device` says it should not
    /// sync the vault.
    #[must_use]
    pub fn switched_off_for(&self, device: &DeviceId) -> bool {
        self.switch_of(device).is_some_and(|s| !s.on)
    }

    /// The latest switch intent for `device`, if it says off and another
    /// device wrote it: a switch-off for `device` to act on. Its own is its
    /// release's, acted on there and then.
    #[must_use]
    pub fn switched_off_by_another(&self, device: &DeviceId) -> Option<&DeviceSwitch> {
        self.switch_of(device)
            .filter(|switch| !switch.on && switch.by != *device)
    }
}
