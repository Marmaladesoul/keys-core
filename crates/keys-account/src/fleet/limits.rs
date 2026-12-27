//! The size of account supported: how many of its own devices, vaults and
//! People it may grow to.
//!
//! A reader takes at most so many entries from each writer, and an account
//! whose device ran a removal past that cap would never be read in full
//! again, so no later removal could run in it. So the account stops growing
//! at a size bounded in advance: adding a device, a vault or a Person past
//! these is refused, with this reason, before anything is written. A removal that
//! would still carry over more than one writer's cap is refused too
//! ([`super::RemovalRefused::TooLarge`]). The sync core's cap on entries
//! kept between reads is softer: an account at these limits may pass it,
//! and then keeps what it read for that run only.
//!
//! Only adding is refused. An account already past one (two devices
//! adding at once can take it there) opens, syncs and removes as any
//! other.
//!
//! Counted from the account's own fleet document alone: a friend's devices
//! are listed in the friendship's document, and capped there, so they don't
//! count here.

use crate::vault_readers::MAX_DEVICES_PER_OTHER_ACCOUNT;

use super::MAX_SURVIVORS;
use super::read::{FleetView, PersonState};

/// The most of its own devices an account may enrol.
pub const MAX_ACCOUNT_DEVICES: usize = 16;
/// The most vaults an account may index, checked only where the index
/// grows. Deliberately below the sync core's state-file bound
/// (`keys_sync::state_file::MAX_VAULTS`, 256), which limits decoding and
/// must take an account already past this one: two devices indexing the
/// last vault at once both succeed, and nothing already in may be dropped.
/// Keep the two apart.
pub const MAX_ACCOUNT_VAULTS: usize = 50;

/// The most entries about People an account may hold, as one device writes
/// them when it moves the account: checked only where someone new comes in.
/// Fifty People at [`ENTRIES_PER_PERSON`] each. Someone retired counts for one
/// entry until the next removal of a device leaves it behind, and someone
/// removed for one until every device that had verified them or linked their
/// friendship has gone.
pub const MAX_PEOPLE_ENTRIES: usize = 200;
/// What each Person counts for at least: two devices' pins, a link and a
/// name.
pub const ENTRIES_PER_PERSON: usize = 4;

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
    /// It holds [`MAX_PEOPLE_ENTRIES`] entries about People.
    #[error("the account has the most People it can")]
    People,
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

    /// Whether the account, as read, may invite one more Person, or take up
    /// one more invite. Each of the People to be verified again, beyond the
    /// invites already waiting, makes room for one: the invite may be for
    /// them, and a full account must be able to verify them.
    ///
    /// # Errors
    /// [`AccountFull::People`] once another would take it past
    /// that, or past [`MAX_PEOPLE_ENTRIES`] with nobody to verify again.
    pub fn room_for_person(&self) -> Result<(), AccountFull> {
        let (mut again, mut invited) = (0_usize, 0_usize);
        for person in &self.people.people {
            match person.state {
                PersonState::Connected(_) => {}
                PersonState::VerifyAgain(_) => again += 1,
                PersonState::AwaitingVerification(_)
                | PersonState::Invited(_)
                | PersonState::TheyInvited(_) => invited += 1,
            }
        }
        let most = MAX_PEOPLE_ENTRIES + ENTRIES_PER_PERSON * again.saturating_sub(invited);
        if self.people.entries + ENTRIES_PER_PERSON > most {
            return Err(AccountFull::People);
        }
        Ok(())
    }
}
