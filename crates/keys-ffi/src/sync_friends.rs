//! The account's friendships across the FFI ([`keys_sync::friends`]): the
//! document it shares with each verified Person.
//!
//! **Making one.** When a Person pairing is confirmed on both sides, each
//! side pins the other ([`PairingAccountKeys::sign_person_pin`]) and writes
//! the pin with [`SyncService::write_fleet`]. Then, on the session that
//! verified them:
//!
//! 1. the inviter calls [`SyncService::start_friendship`] and sends what it
//!    returns as the session's `Friendship` frame;
//! 2. the invitee gives that frame to [`SyncService::join_friendship`], and
//!    sends the welcome it returns as the session's `Profile` frame;
//! 3. the inviter reads the welcome ([`read_friendship_welcome`]) and closes
//!    the session.
//!
//! If the session is cut before step 3, verify again and run the steps
//! again for the same Person: the friendship is the same one, so long as the
//! inviter's device is the same and its service has run on since. Otherwise
//! step 1 is refused as [`SyncFriendshipRefused::VerifyAgain`]: remove
//! the Person, and verify them as a new one.
//!
//! **Verifying again.** Someone who reads as
//! [`FleetPersonState::VerifyAgain`](crate::people::FleetPersonState::VerifyAgain)
//! isn't removed first: verify them, and they are the same Person. Their
//! friendship is paused meanwhile, and not among
//! [`SyncService::friendships`]. Then run the steps above: a device that had
//! it goes on with it, and step 1 answers
//! [`SyncFriendshipRefused::AlreadyFriends`] once it hears from them there. A
//! device that never had it is refused as
//! [`SyncFriendshipRefused::OnAnotherDevice`] until one that does has been
//! unlocked.
//!
//! **Keeping it.** Every device of both accounts then opens, reads and
//! serves the document by itself, locked or not
//! ([`SyncService::friendships`]). What an account says there is signed by
//! its keys, so at each unlock, and when a friendship says it is owed
//! ([`SyncFriendship::owed`]) while unlocked, call
//! [`SyncService::tend_friendships`].
//!
//! **Ending it.** [`SyncService::end_friendship`] removes the Person for
//! good. One whose friendship says they ended it
//! ([`SyncFriendship::they_ended`]) stays until the user removes them, and
//! is told nothing more meanwhile.

// uniffi exports take owned arguments.
#![allow(clippy::needless_pass_by_value)]

use std::sync::Arc;

use keys_account::fleet::PersonId;
use keys_account::friendship::{FriendshipBootstrap, FriendshipWelcome};
use keys_sync as ks;

use crate::pairing::PairingAccountKeys;
use crate::people;
use crate::sync_service::{SyncIdKind, SyncService, SyncVerbError};

/// Where a friendship's document is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum SyncFriendshipPhase {
    /// The node is binding, or the document is being opened or joined.
    Opening,
    /// Opening or joining it failed; it is tried again by itself. A device
    /// that never had it needs one that has online.
    Waiting,
    /// The document is open, and read whenever it changes. That alone
    /// doesn't say anything of theirs has arrived: see
    /// [`SyncFriendship::their_devices`].
    Open,
    /// The account's record of the friendship gives a place this device won't
    /// follow it to, as another device of the account could have written it.
    /// What this device has read stands, and it reads on until it next
    /// starts. Removing the Person and verifying them again puts it right.
    Elsewhere,
    /// This device keeps as many friendships as it can.
    NoRoom,
}

impl From<ks::FriendshipPhase> for SyncFriendshipPhase {
    fn from(phase: ks::FriendshipPhase) -> Self {
        match phase {
            ks::FriendshipPhase::Opening => Self::Opening,
            ks::FriendshipPhase::Waiting => Self::Waiting,
            ks::FriendshipPhase::Open => Self::Open,
            ks::FriendshipPhase::Elsewhere => Self::Elsewhere,
            ks::FriendshipPhase::NoRoom => Self::NoRoom,
        }
    }
}

/// Something wrong with a friendship's document.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum SyncFriendshipProblem {
    /// What this device kept doesn't open under the account as it is now.
    Mismatch,
    /// Someone has filled the document. Records may take a while to arrive,
    /// as the reads go through what is there a little at a time; it clears
    /// once they have.
    TooManyEntries,
    /// Some entries couldn't be fetched yet.
    Incomplete,
    /// The account has more devices than a friend can be told of, so what
    /// they have of its devices stays as it was.
    TooManyDevices,
}

impl From<ks::FriendshipProblem> for SyncFriendshipProblem {
    fn from(problem: ks::FriendshipProblem) -> Self {
        match problem {
            ks::FriendshipProblem::Mismatch => Self::Mismatch,
            ks::FriendshipProblem::TooManyEntries => Self::TooManyEntries,
            ks::FriendshipProblem::Incomplete => Self::Incomplete,
            ks::FriendshipProblem::TooManyDevices => Self::TooManyDevices,
        }
    }
}

/// The account's friendship with one Person.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct SyncFriendship {
    pub person_id: Vec<u8>,
    pub phase: SyncFriendshipPhase,
    /// The name they go by: their own word, to be shown as such. The
    /// account's own name for them is in the People index.
    pub their_name: Option<String>,
    /// The ids of their account's devices, ascending, as far as they have
    /// arrived. They are for connecting to, not for showing: a client never
    /// shows a Person's devices, how many they have or their addresses.
    ///
    /// Empty, with the phase `Open`, no [`Self::their_name`] and not
    /// [`Self::they_ended`], means nothing usable has been heard from them on
    /// this device. Usually their devices haven't been online with one of
    /// the account's since. But a device that never had the friendship before
    /// can also have been given a wrong record of where it is, by another
    /// device of the account, and then it never hears from them; the
    /// core can't tell the two apart. So don't show it as an ordinary wait
    /// that will end by itself: say that nothing has been heard from them
    /// here, and that if it stays so while they are online, or while another
    /// device of the account hears from them, removing the Person and
    /// verifying them again puts it right.
    pub their_devices: Vec<Vec<u8>>,
    /// They have ended the friendship.
    pub they_ended: bool,
    /// The friendship's document says the account has ended it, but the
    /// Person isn't removed. Either a removal was cut short, or a device
    /// removed from the account wrote it: ask the user, and never end it
    /// without them.
    pub ending: bool,
    /// What they have of the account's devices is out of date, or no device
    /// in the account has the friendship's place on its own word: call
    /// [`SyncService::tend_friendships`] once unlocked.
    pub owed: bool,
    pub problems: Vec<SyncFriendshipProblem>,
    /// When the document was last read, in milliseconds since the Unix
    /// epoch.
    pub last_read_ms: Option<u64>,
}

impl From<ks::FriendshipStatus> for SyncFriendship {
    fn from(status: ks::FriendshipStatus) -> Self {
        let theirs = status.read.as_ref().map(|read| &read.theirs);
        Self {
            person_id: status.person.to_vec(),
            phase: status.phase.into(),
            their_name: theirs.and_then(|t| t.name.clone()),
            their_devices: theirs.map_or_else(Vec::new, |t| {
                t.devices
                    .iter()
                    .map(|d| d.device_id().as_bytes().to_vec())
                    .collect()
            }),
            they_ended: theirs.is_some_and(|t| t.ended),
            ending: status.read.as_ref().is_some_and(|read| read.ours.ended),
            owed: status.owed,
            problems: status.problems.into_iter().map(Into::into).collect(),
            last_read_ms: status.last_read_ms,
        }
    }
}

/// Why a friendship can't be made, joined or ended as asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum SyncFriendshipRefused {
    /// The account has no such verified Person.
    NoSuchPerson,
    /// The friendship is made already, and this device has heard from them
    /// there: there is nothing to do.
    AlreadyFriends,
    /// Say that the Person has to be removed and verified again, and offer
    /// that. The account's records give them keys this device didn't pin
    /// itself since its service started, or a friendship it didn't make or
    /// join, as after a session cut short and taken up later or on another
    /// device. The core makes or joins nothing.
    VerifyAgain,
    /// Say that another of the user's devices has the friendship, and that it
    /// goes on here once the app is unlocked there. The device that made it
    /// has left the account. If no other device has it, the Person has to be
    /// removed and verified again.
    OnAnotherDevice,
    /// What the inviter sent isn't a new friendship's place.
    BadPlace,
    /// This device keeps as many friendships as it can.
    TooMany,
    /// A friendship is being made or joined: ask again.
    InFlight,
}

impl From<ks::FriendshipRefused> for SyncVerbError {
    fn from(refused: ks::FriendshipRefused) -> Self {
        use SyncFriendshipRefused as R;
        let reason = match refused {
            ks::FriendshipRefused::NoSuchPerson => R::NoSuchPerson,
            ks::FriendshipRefused::AlreadyFriends => R::AlreadyFriends,
            ks::FriendshipRefused::VerifyAgain => R::VerifyAgain,
            ks::FriendshipRefused::OnAnotherDevice => R::OnAnotherDevice,
            ks::FriendshipRefused::BadPlace => R::BadPlace,
            ks::FriendshipRefused::TooMany => R::TooMany,
            ks::FriendshipRefused::InFlight => R::InFlight,
        };
        Self::FriendshipRefused { reason }
    }
}

/// A friendship joined.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct SyncFriendshipJoined {
    /// The answer to send the inviter, as the session's `Profile` frame.
    pub welcome: Vec<u8>,
    /// The name the inviter goes by, if they gave one: their own word.
    pub their_name: Option<String>,
}

/// How tending the friendships went.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct SyncTended {
    /// Records written.
    pub written: u32,
    /// Friendships that couldn't be tended yet: ask again when the
    /// account's status next changes.
    pub waiting: u32,
}

/// The name the invitee gave in a `Profile` frame that answers a new
/// friendship: their own word.
///
/// # Errors
/// [`SyncVerbError::FriendshipRefused`] if it isn't one.
#[uniffi::export]
pub fn read_friendship_welcome(payload: Vec<u8>) -> Result<Option<String>, SyncVerbError> {
    FriendshipWelcome::decode(&payload)
        .map(|welcome| welcome.name)
        .map_err(|_| ks::FriendshipRefused::BadPlace.into())
}

fn person_id(bytes: &[u8]) -> Result<PersonId, SyncVerbError> {
    people::person_id(bytes).map_err(|_| SyncVerbError::InvalidId {
        kind: SyncIdKind::Person,
    })
}

fn count(n: usize) -> u32 {
    u32::try_from(n).unwrap_or(u32::MAX)
}

#[uniffi::export(async_runtime = "tokio")]
impl SyncService {
    /// The account's friendships, ascending by Person, without those the
    /// account has ended. Cheap; never waits on the core. A change is
    /// reported as `status_changed(None)`.
    #[must_use]
    pub fn friendships(&self) -> Vec<SyncFriendship> {
        let friendships = self.inner.account_status().friendships;
        friendships.into_iter().map(Into::into).collect()
    }

    /// Makes the friendship with `person_id`, whom this device has just
    /// verified as the inviter, and returns the `Friendship` frame's payload
    /// for the session that verified them. It holds the friendship's key:
    /// send it nowhere else, and keep no copy. `name` is the name the
    /// account's person goes by, which the other side is shown.
    ///
    /// # Errors
    /// [`SyncVerbError::FriendshipRefused`];
    /// [`SyncVerbError::Unsealable`] if the name isn't a sanitised one;
    /// [`SyncVerbError::FleetUnread`] until this device has read back that
    /// the Person was verified (ask again shortly); or as
    /// [`Self::write_fleet`].
    pub async fn start_friendship(
        &self,
        person_id: Vec<u8>,
        account: Arc<PairingAccountKeys>,
        name: Option<String>,
    ) -> Result<Vec<u8>, SyncVerbError> {
        let person = self::person_id(&person_id)?;
        // Before anything is made: a name it can't send is refused.
        welcome(name.clone())?;
        let place = self
            .inner
            .start_friendship(person, Arc::clone(&account.inner))
            .await?;
        FriendshipBootstrap { place, name }
            .encode()
            .map(|payload| payload.to_vec())
            .map_err(|_| SyncVerbError::Unsealable)
    }

    /// Joins the friendship with `person_id`, whom this device has just
    /// verified as the invitee, from the payload of the `Friendship` frame
    /// the inviter sent on that session, while they are online.
    ///
    /// # Errors
    /// As [`Self::start_friendship`], and the transport's.
    pub async fn join_friendship(
        &self,
        person_id: Vec<u8>,
        account: Arc<PairingAccountKeys>,
        bootstrap: Vec<u8>,
        name: Option<String>,
    ) -> Result<SyncFriendshipJoined, SyncVerbError> {
        let bootstrap = zeroize::Zeroizing::new(bootstrap);
        let person = self::person_id(&person_id)?;
        let welcome = welcome(name)?;
        let FriendshipBootstrap { place, name } =
            FriendshipBootstrap::decode(&bootstrap).map_err(|_| ks::FriendshipRefused::BadPlace)?;
        self.inner
            .join_friendship(person, Arc::clone(&account.inner), place)
            .await?;
        Ok(SyncFriendshipJoined {
            welcome,
            their_name: name,
        })
    }

    /// Tells every friend what they lack of the account: its devices, where
    /// they have changed, and `name`, the name its person goes by (`None`
    /// leaves it as it is).
    ///
    /// Call it at each unlock. While unlocked, look at [`Self::friendships`]
    /// again each time `status_changed` is called with no vault, and call
    /// this if one is owed ([`SyncFriendship::owed`]) or the last call left
    /// some waiting. This device may read of a new device, itself included,
    /// only after it last tended: nothing else tells the friend of it.
    ///
    /// # Errors
    /// [`SyncVerbError::Unsealable`] if `account` isn't the account named or
    /// the name isn't a sanitised one; or as [`Self::write_fleet`].
    pub async fn tend_friendships(
        &self,
        account: Arc<PairingAccountKeys>,
        name: Option<String>,
    ) -> Result<SyncTended, SyncVerbError> {
        let tended = self
            .inner
            .tend_friendships(Arc::clone(&account.inner), name)
            .await?;
        Ok(SyncTended {
            written: count(tended.written),
            waiting: count(tended.waiting),
        })
    }

    /// Removes the Person `person_id`, verified or to be verified again, for
    /// good, and ends the friendship with them. Returns whether the end could be written for
    /// them to read; if not, they aren't told.
    ///
    /// # Errors
    /// [`SyncVerbError::FriendshipRefused`]; [`SyncVerbError::Unsealable`]
    /// if `account` isn't the account named; or as [`Self::write_fleet`]:
    /// ask again.
    pub async fn end_friendship(
        &self,
        person_id: Vec<u8>,
        account: Arc<PairingAccountKeys>,
    ) -> Result<bool, SyncVerbError> {
        let person = self::person_id(&person_id)?;
        let ended = self
            .inner
            .end_friendship(person, Arc::clone(&account.inner))
            .await?;
        Ok(ended.told)
    }
}

fn welcome(name: Option<String>) -> Result<Vec<u8>, SyncVerbError> {
    FriendshipWelcome { name }
        .encode()
        .map_err(|_| SyncVerbError::Unsealable)
}
