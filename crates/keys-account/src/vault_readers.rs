//! Whose copies of one vault a device reads.
//!
//! A vault only this account syncs is read from the account's own devices.
//! A vault two accounts write is read from the other account's devices too,
//! and those are bound by the other account's identity key: this account
//! says nothing about them, and the other account can say anything it likes
//! about its own. [`VaultReaders`] keeps the two apart, so that a caller
//! can't take another account's device for one of its own.
//!
//! What another account can and can't do with its list:
//!
//! - It can't name a device with keys or ids that device didn't choose:
//!   every enrolment carries the device's own signature over them
//!   ([`crate::enrolment`]). It can list someone else's device exactly as
//!   that device enrolled itself. One of this account's own devices listed
//!   so is still this account's.
//! - It can list a device of its own that claims an author id someone else
//!   writes under. Where one of this account's own devices writes under it,
//!   the claim is ignored. Where a third account's does, both bindings
//!   stand, each in its own account's list, and a head is taken only from
//!   the device that signed it. So each account's devices are read on their
//!   own, against that account's list alone, and what is wrong with one
//!   account's says nothing of another's.
//! - It can list up to [`MAX_DEVICES_PER_OTHER_ACCOUNT`] devices, and new
//!   ones each time. Anything a reader limits per device it must therefore
//!   limit per account for these.

use std::collections::BTreeMap;
use std::sync::Arc;

use keys_pairing::keys::PUBLIC_KEY_BYTES;

use crate::enrolment::DeviceEnrolment;
use crate::vault_head::Roster;

/// An account, by its identity key.
pub type AccountIdentity = [u8; PUBLIC_KEY_BYTES];

/// The most devices another account may list. Reading a vault costs each
/// member something for every device listed, so an account can't be let list
/// them without end.
pub const MAX_DEVICES_PER_OTHER_ACCOUNT: usize = 16;

/// The most other accounts one vault is read from. Each costs a reader a
/// turn and a share of what it remembers, so their number is bounded too.
pub const MAX_OTHER_ACCOUNTS: usize = 6;

/// Why another account isn't added.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum OtherAccountRefused {
    /// It lists more than [`MAX_DEVICES_PER_OTHER_ACCOUNT`] devices.
    #[error("another account lists more devices than are read")]
    TooManyDevices,
    /// There are [`MAX_OTHER_ACCOUNTS`] already.
    #[error("too many other accounts to read a vault from")]
    TooManyAccounts,
}

/// The other accounts that write a vault, each with the devices it lists.
#[derive(Debug, Clone, Default)]
pub struct OtherAccounts(BTreeMap<AccountIdentity, Roster>);

impl OtherAccounts {
    /// Adds `account`, listing the devices in `roster`, in place of what it
    /// listed before.
    ///
    /// # Errors
    /// [`OtherAccountRefused`]: nothing is added or replaced.
    pub fn insert(
        &mut self,
        account: AccountIdentity,
        roster: Roster,
    ) -> Result<(), OtherAccountRefused> {
        if roster.devices().len() > MAX_DEVICES_PER_OTHER_ACCOUNT {
            return Err(OtherAccountRefused::TooManyDevices);
        }
        if self.0.len() >= MAX_OTHER_ACCOUNTS && !self.0.contains_key(&account) {
            return Err(OtherAccountRefused::TooManyAccounts);
        }
        self.0.insert(account, roster);
        Ok(())
    }

    /// How many accounts there are.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether there are none.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The devices `account` lists, if it is one of them.
    #[must_use]
    pub fn get(&self, account: &AccountIdentity) -> Option<&Roster> {
        self.0.get(account)
    }

    /// Each account with the devices it lists.
    pub fn iter(&self) -> impl Iterator<Item = (&AccountIdentity, &Roster)> {
        self.0.iter()
    }
}

/// The devices whose copies of one vault this device reads: the account's
/// own, and those of the other accounts that write it.
#[derive(Debug, Clone)]
pub struct VaultReaders {
    own: Arc<Roster>,
    others: Arc<OtherAccounts>,
}

impl VaultReaders {
    #[must_use]
    pub fn new(own: Arc<Roster>, others: Arc<OtherAccounts>) -> Self {
        Self { own, others }
    }

    /// The account's own devices.
    #[must_use]
    pub fn own(&self) -> &Roster {
        &self.own
    }

    /// The other accounts that write the vault.
    #[must_use]
    pub fn others(&self) -> &OtherAccounts {
        &self.others
    }

    /// The authors the devices write under, an author more than once if more
    /// than one of them claims it.
    pub fn authors(&self) -> impl Iterator<Item = [u8; PUBLIC_KEY_BYTES]> {
        self.rosters()
            .flat_map(Roster::devices)
            .map(DeviceEnrolment::author_id)
    }

    /// Whether `device` is one of the account's own.
    #[must_use]
    pub fn is_own(&self, device: &[u8; PUBLIC_KEY_BYTES]) -> bool {
        lists(&self.own, device)
    }

    /// Whether any account lists `device`.
    #[must_use]
    pub fn names(&self, device: &[u8; PUBLIC_KEY_BYTES]) -> bool {
        self.rosters().any(|roster| lists(roster, device))
    }

    /// Whether `author` is one of the account's own devices': no other
    /// account's device is read under it.
    #[must_use]
    pub fn is_own_author(&self, author: &[u8; PUBLIC_KEY_BYTES]) -> bool {
        self.own.device_by_author(author).is_some()
    }

    /// Whether `author` is bound to `device`: by the account's own list
    /// where that binds it, or else by any other account's. An own device
    /// is bound only by the account's own list, whatever author another
    /// account lists it under.
    #[must_use]
    pub fn binds(&self, author: &[u8; PUBLIC_KEY_BYTES], device: &[u8; PUBLIC_KEY_BYTES]) -> bool {
        let bound = |roster: &Roster| {
            roster
                .device_by_author(author)
                .is_some_and(|bound| bound.device_id() == *device)
        };
        if self.is_own_author(author) || self.is_own(device) {
            bound(&self.own)
        } else {
            self.others.iter().any(|(_, roster)| bound(roster))
        }
    }

    /// The account's own roster, then the others'.
    fn rosters(&self) -> impl Iterator<Item = &Roster> {
        std::iter::once(&*self.own).chain(self.others.0.values())
    }
}

fn lists(roster: &Roster, device: &[u8; PUBLIC_KEY_BYTES]) -> bool {
    roster.devices().iter().any(|d| d.device_id() == *device)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::enrolment::EnrolmentRequest;
    use crate::test_support::usable_ed25519;
    use keys_pairing::{AccountKeys, DeviceKeys};

    struct Device {
        request: EnrolmentRequest,
        id: [u8; PUBLIC_KEY_BYTES],
        author: [u8; PUBLIC_KEY_BYTES],
    }

    impl Device {
        fn writing_under(author: [u8; PUBLIC_KEY_BYTES]) -> Self {
            Self::of(&DeviceKeys::generate().expect("rng"), author)
        }

        fn of(keys: &DeviceKeys, author: [u8; PUBLIC_KEY_BYTES]) -> Self {
            Self {
                request: EnrolmentRequest::sign(keys, usable_ed25519(), author),
                id: keys.public_keys().signing,
                author,
            }
        }

        fn new() -> Self {
            Self::writing_under(usable_ed25519())
        }
    }

    struct Account(AccountKeys);

    impl Account {
        fn new() -> Self {
            Self(AccountKeys::generate().expect("rng").0)
        }

        fn identity(&self) -> AccountIdentity {
            self.0.public_keys().identity
        }

        fn roster(&self, devices: &[&Device]) -> Roster {
            Roster::from_checked(
                devices
                    .iter()
                    .map(|d| DeviceEnrolment::sign(&self.0, &d.request).expect("enrols"))
                    .collect(),
            )
            .expect("roster")
        }
    }

    /// The devices `own` lists, and those each of `others` does.
    fn readers(own: &[&Device], others: &[(&Account, &[&Device])]) -> VaultReaders {
        let mut listed = OtherAccounts::default();
        for (account, devices) in others {
            listed
                .insert(account.identity(), account.roster(devices))
                .expect("few enough");
        }
        VaultReaders::new(Arc::new(Account::new().roster(own)), Arc::new(listed))
    }

    #[test]
    fn another_accounts_devices_are_read_and_are_not_this_accounts() {
        let (mine, theirs, stranger) = (Device::new(), Device::new(), Device::new());
        let them = Account::new();
        let readers = readers(&[&mine], &[(&them, &[&theirs])]);
        for device in [&mine, &theirs] {
            assert!(readers.names(&device.id));
            assert!(readers.binds(&device.author, &device.id));
        }
        assert!(readers.is_own(&mine.id) && readers.is_own_author(&mine.author));
        assert!(!readers.is_own(&theirs.id) && !readers.is_own_author(&theirs.author));
        assert!(!readers.names(&stranger.id));
        assert!(!readers.binds(&stranger.author, &stranger.id));
        assert_eq!(readers.authors().count(), 2);
        assert!(readers.others().get(&them.identity()).is_some());
    }

    /// Another account's device claiming the author id of one of this
    /// account's own is never read under it; one claiming a third account's
    /// is bound to it beside that account's own, whichever comes first.
    #[test]
    fn a_claim_to_someone_elses_author_takes_it_from_nobody() {
        let (mine, honest) = (Device::new(), Device::new());
        let of_mine = Device::writing_under(mine.author);
        let of_theirs = Device::writing_under(honest.author);
        let (them, hostile) = (Account::new(), Account::new());
        for (one, two) in [(&them, &hostile), (&hostile, &them)] {
            // Which identity sorts first is chance, so each account takes
            // each part.
            let readers = readers(
                &[&mine],
                &[(one, &[&honest]), (two, &[&of_mine, &of_theirs])],
            );
            assert!(readers.binds(&mine.author, &mine.id));
            assert!(!readers.binds(&mine.author, &of_mine.id));
            assert!(readers.binds(&honest.author, &honest.id));
            assert!(readers.binds(&honest.author, &of_theirs.id));
        }
    }

    /// One of this account's own devices that another account lists too is
    /// still this account's.
    #[test]
    fn an_own_device_listed_elsewhere_stays_own() {
        let mine = Device::new();
        let copier = Account::new();
        let readers = readers(&[&mine], &[(&copier, &[&mine])]);
        assert!(readers.is_own(&mine.id));
        assert!(readers.binds(&mine.author, &mine.id));
    }

    #[test]
    fn an_account_listing_too_many_devices_is_refused_and_changes_nothing() {
        let them = Account::new();
        let devices: Vec<_> = (0..=MAX_DEVICES_PER_OTHER_ACCOUNT)
            .map(|_| Device::new())
            .collect();
        let listed: Vec<_> = devices.iter().collect();
        let mut others = OtherAccounts::default();
        let most = them.roster(&listed[..MAX_DEVICES_PER_OTHER_ACCOUNT]);
        others.insert(them.identity(), most).expect("the most");
        assert_eq!(
            others.insert(them.identity(), them.roster(&listed)),
            Err(OtherAccountRefused::TooManyDevices)
        );
        let kept: Vec<_> = others.iter().map(|(_, r)| r.devices().len()).collect();
        assert_eq!(kept, [MAX_DEVICES_PER_OTHER_ACCOUNT]);
    }

    #[test]
    fn one_account_too_many_is_refused_but_one_there_is_replaced() {
        let accounts: Vec<_> = (0..=MAX_OTHER_ACCOUNTS).map(|_| Account::new()).collect();
        let (last, most) = accounts.split_last().expect("some");
        let mut others = OtherAccounts::default();
        for account in most {
            others
                .insert(account.identity(), account.roster(&[]))
                .expect("room");
        }
        assert_eq!(
            others.insert(last.identity(), last.roster(&[])),
            Err(OtherAccountRefused::TooManyAccounts)
        );
        let device = Device::new();
        others
            .insert(most[0].identity(), most[0].roster(&[&device]))
            .expect("replaced");
        assert_eq!(others.len(), MAX_OTHER_ACCOUNTS);
    }

    /// An own device that has signed for another author too isn't read under
    /// it, though another account lists it so.
    #[test]
    fn an_own_device_under_another_author_is_not_bound() {
        let keys = DeviceKeys::generate().expect("rng");
        let (mine, again) = (
            Device::of(&keys, usable_ed25519()),
            Device::of(&keys, usable_ed25519()),
        );
        let hostile = Account::new();
        let readers = readers(&[&mine], &[(&hostile, &[&again])]);
        assert!(readers.binds(&mine.author, &mine.id));
        assert!(!readers.binds(&again.author, &mine.id));
    }
}
