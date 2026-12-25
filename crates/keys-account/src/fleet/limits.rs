//! The size of account supported: how many of its own devices and vaults it
//! may grow to.
//!
//! A reader takes at most so many entries from each writer, and an account
//! whose device ran a removal past that cap would never be read in full
//! again, so no later removal could run in it. So the account stops growing
//! at a size bounded in advance: adding a device or a vault past these is
//! refused, with this reason, before anything is written. A removal that
//! would still carry over more than one writer's cap is refused too
//! ([`super::RemovalRefused::TooLarge`]). The sync core's cap on entries
//! kept between reads is softer: an account at these limits may pass it,
//! and then keeps what it read for that run only.
//!
//! Only adding is refused. An account already past either (two devices
//! adding at once can take it there) opens, syncs and removes as any
//! other.
//!
//! Counted from the account's own fleet document alone: a friend's devices
//! are listed in the friendship's document, and capped there, so they don't
//! count here.

use crate::vault_readers::MAX_DEVICES_PER_OTHER_ACCOUNT;

use super::MAX_SURVIVORS;
use super::read::FleetView;

/// The most of its own devices an account may enrol.
pub const MAX_ACCOUNT_DEVICES: usize = 16;
/// The most vaults an account may index, checked only where the index
/// grows. Deliberately below the sync core's state-file bound
/// (`keys_sync::state_file::MAX_VAULTS`, 256), which limits decoding and
/// must take an account already past this one: two devices indexing the
/// last vault at once both succeed, and nothing already in may be dropped.
/// Keep the two apart.
pub const MAX_ACCOUNT_VAULTS: usize = 50;

// An account lists every one of its devices to a friend: one at the limit
// is read in full on the other side too.
const _: () = assert!(MAX_ACCOUNT_DEVICES <= MAX_DEVICES_PER_OTHER_ACCOUNT);
// An account at the limit that loses a device keeps every other through
// Lost or Stolen.
const _: () = assert!(MAX_ACCOUNT_DEVICES <= MAX_SURVIVORS + 1);

/// The account holds the most it may of something; nothing more of it can
/// be added.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum AccountFull {
    /// It has [`MAX_ACCOUNT_DEVICES`] current devices.
    #[error("the account has the most devices it can")]
    Devices,
    /// It indexes [`MAX_ACCOUNT_VAULTS`] vaults.
    #[error("the account has the most vaults it can")]
    Vaults,
}

impl FleetView {
    /// Whether the account, as read, may enrol one more device.
    ///
    /// # Errors
    /// [`AccountFull::Devices`] once it has [`MAX_ACCOUNT_DEVICES`] current
    /// devices.
    pub fn room_for_device(&self) -> Result<(), AccountFull> {
        if self.devices.len() >= MAX_ACCOUNT_DEVICES {
            return Err(AccountFull::Devices);
        }
        Ok(())
    }

    /// Whether the account, as read, may index one more vault.
    ///
    /// # Errors
    /// [`AccountFull::Vaults`] once it indexes [`MAX_ACCOUNT_VAULTS`].
    pub fn room_for_vault(&self) -> Result<(), AccountFull> {
        if self.vaults.len() >= MAX_ACCOUNT_VAULTS {
            return Err(AccountFull::Vaults);
        }
        Ok(())
    }
}
