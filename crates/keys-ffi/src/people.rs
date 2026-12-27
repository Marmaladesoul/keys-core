//! The People index across the FFI: the account's contacts and the invites
//! before them, in the fleet document ([`crate::read_fleet`]).
//!
//! **A Person's id** comes from [`new_person_id`] when an invite is issued
//! or opened, before anything is verified; trying again after a cancel is a
//! new Person. Once verified they have another, made from their keys, which
//! [`PairingAccountKeys::sign_person_pin`] gives.
//!
//! **Writing.** Seal each record with [`crate::DeviceSyncKeys::seal_fleet_record`]
//! as for any fleet record:
//! - issued an invite (`IrohNode::pairing_issue_invite`): write
//!   [`crate::FleetRecordInput::IssuedInvite`] with its link at once,
//!   before the next read, and again with `opened_by` when the node's invite
//!   listener says it was opened;
//! - opened someone's invite: write
//!   [`crate::FleetRecordInput::ReceivedInvite`] before knocking, and again
//!   with what the knock was told;
//! - verified: [`PairingAccountKeys::sign_person_pin`] from the verified
//!   session, then the name they were invited under (the one the user saw
//!   as they verified, in case another device has cancelled since), as
//!   [`crate::FleetRecordInput::PersonName`] for the id it gives, unless they
//!   have one, then the pin, as [`crate::FleetRecordInput::PersonPin`];
//! - to be verified again ([`FleetPersonState::VerifyAgain`]): a new invite,
//!   and the same;
//! - cancelled, declined, or ended on the dead end:
//!   [`PairingAccountKeys::sign_person_retired`], written as
//!   [`crate::FleetRecordInput::PersonRetired`];
//! - named: [`crate::FleetRecordInput::PersonName`].
//!
//! **At launch**, read the fleet and hand
//! [`FleetPeople::invites_to_restore`] for this device to
//! `IrohNode::pairing_open_invite_book`. **After each read**, retire
//! [`FleetPeople::invites_to_retire`] for this device from the node's
//! book: those People are connected or retired, perhaps from another
//! device.

// uniffi exports take owned arguments.
#![allow(clippy::needless_pass_by_value)]

use std::sync::Arc;

use keys_account::fleet::{DeviceId, FleetPerson, FleetRecord};
use keys_account::fleet::{
    InviteKnock, IssuedInvite, NotThatPerson, PeopleIndex, PersonId, PersonPin, PersonRetired,
    PersonState, ReceivedInvite, Verified,
};
use keys_pairing as kp;
use keys_pairing::invite::{INVITE_ID_BYTES, InviteRecord};

use crate::account::{AccountFfiError, DeviceSyncKeys, id32, key32};
use crate::pairing::{PairingAccountKeys, PairingAccountPublicKeys, PairingSession};

pub(crate) fn person_id(bytes: &[u8]) -> Result<PersonId, AccountFfiError> {
    bytes
        .try_into()
        .map_err(|_| AccountFfiError::InvalidPersonIdLength)
}

fn invite_id(bytes: &[u8]) -> Result<[u8; INVITE_ID_BYTES], AccountFfiError> {
    bytes
        .try_into()
        .map_err(|_| AccountFfiError::InvalidInviteIdLength)
}

/// A fresh Person id: 32 random bytes.
///
/// # Errors
/// [`AccountFfiError::Random`].
#[uniffi::export]
pub fn new_person_id() -> Result<Vec<u8>, AccountFfiError> {
    let id: PersonId = kp::random_id().map_err(|_| AccountFfiError::Random)?;
    Ok(id.to_vec())
}

#[uniffi::export]
impl PairingAccountKeys {
    /// The account's pin of the Person whose keys `session` verified, by this
    /// device (`device`) at `verified_at` (microseconds since the Unix
    /// epoch), from the invite `invited_as`, which it settles. `people` is the
    /// latest read's: someone it has verified before stays the same Person.
    /// Give `again`, their id, where the user is verifying someone they know:
    /// other keys than that Person's are refused, and the user can then
    /// remove them and verify a new Person. Seal it as
    /// [`crate::FleetRecordInput::PersonPin`]. Only a verified Person
    /// pairing's keys can be pinned, and only once both sides have the
    /// pairing: on the displaying side, once the typing side's first frame
    /// has opened ([`PairingSession::peer_confirmed`]), so a pin is never
    /// made for a pairing the other account doesn't have.
    ///
    /// # Errors
    /// [`AccountFfiError::NotAPersonPairing`] if `session` is a device
    /// pairing; [`AccountFfiError::PairingNotConfirmed`] if the other side
    /// hasn't confirmed it; [`AccountFfiError::NotThatPerson`] if the keys
    /// aren't those of `again`; [`AccountFfiError::InvalidPersonIdLength`];
    /// [`AccountFfiError::Random`]; or
    /// [`AccountFfiError::FleetRecordInvalid`] if the session's keys are
    /// this account's own.
    pub fn sign_person_pin(
        &self,
        device: Arc<DeviceSyncKeys>,
        people: Arc<FleetPeople>,
        invited_as: Vec<u8>,
        again: Option<Vec<u8>>,
        session: Arc<PairingSession>,
        verified_at: u64,
    ) -> Result<SignedPersonPin, AccountFfiError> {
        let keys = session
            .verified_peer_account()
            .ok_or(AccountFfiError::NotAPersonPairing)?;
        if !session.peer_confirmed() {
            return Err(AccountFfiError::PairingNotConfirmed);
        }
        let again = again.as_deref().map(self::person_id).transpose()?;
        let known = (people.inner.salt_for(&keys, again.as_ref()))
            .map_err(|NotThatPerson| AccountFfiError::NotThatPerson)?;
        let salt = match known {
            Some(salt) => *salt,
            None => kp::random_id().map_err(|_| AccountFfiError::Random)?,
        };
        let verified = Verified {
            keys,
            salt,
            invited_as: self::person_id(&invited_as)?,
            at: verified_at,
        };
        let pin = PersonPin::sign(&self.inner, &device.inner, verified)?;
        Ok(SignedPersonPin {
            person_id: pin.person_id().to_vec(),
            pin: FleetRecord::PersonPin(pin).encode()?,
        })
    }

    /// The account's retirement of the Person `person_id`, never verified:
    /// an invite cancelled or declined, or a verification that ended on the
    /// dead end. Final. Seal it as
    /// [`crate::FleetRecordInput::PersonRetired`].
    ///
    /// # Errors
    /// [`AccountFfiError::InvalidPersonIdLength`].
    pub fn sign_person_retired(&self, person_id: Vec<u8>) -> Result<Vec<u8>, AccountFfiError> {
        let retired = PersonRetired::sign(&self.inner, &self::person_id(&person_id)?);
        Ok(FleetRecord::PersonRetired(retired).encode()?)
    }
}

/// A pin to write, and whose it is.
#[derive(uniffi::Record, Debug, Clone, PartialEq, Eq)]
pub struct SignedPersonPin {
    /// The Person's id from now on, made from their keys.
    pub person_id: Vec<u8>,
    /// For [`crate::FleetRecordInput::PersonPin`].
    pub pin: Vec<u8>,
}

/// What a received invite's knock was told.
#[derive(uniffi::Enum, Debug, Clone, Copy, PartialEq, Eq)]
pub enum FleetInviteKnock {
    /// Not yet: knock again.
    Unanswered,
    /// Opened: the inviter can now call this device.
    Opened,
    /// Nothing to open. Final.
    NotOutstanding,
}

impl From<FleetInviteKnock> for InviteKnock {
    fn from(knock: FleetInviteKnock) -> Self {
        match knock {
            FleetInviteKnock::Unanswered => Self::Unanswered,
            FleetInviteKnock::Opened => Self::Opened,
            FleetInviteKnock::NotOutstanding => Self::NotOutstanding,
        }
    }
}

impl From<InviteKnock> for FleetInviteKnock {
    fn from(knock: InviteKnock) -> Self {
        match knock {
            InviteKnock::Unanswered => Self::Unanswered,
            InviteKnock::Opened => Self::Opened,
            InviteKnock::NotOutstanding => Self::NotOutstanding,
        }
    }
}

/// The People records [`crate::FleetRecordInput`] carries, as the core
/// reads them: each checked as a reader would check it, for the account
/// whose identity key is `identity`.
pub(crate) enum PersonInput {
    Pin(Vec<u8>),
    Retired(Vec<u8>),
    Name {
        person_id: Vec<u8>,
        name: String,
    },
    Issued {
        person_id: Vec<u8>,
        link: String,
        opened_by: Option<Vec<u8>>,
    },
    Received {
        person_id: Vec<u8>,
        link: String,
        knock: FleetInviteKnock,
    },
}

impl PersonInput {
    pub(crate) fn into_record(
        self,
        identity: &[u8; kp::keys::SIGNING_PUBLIC_KEY_BYTES],
    ) -> Result<FleetRecord, AccountFfiError> {
        use keys_account::statement::FleetKind;
        let record = match self {
            Self::Pin(pin) => {
                return Ok(FleetRecord::decode(FleetKind::PersonPin, &pin, identity)?);
            }
            Self::Retired(retired) => {
                return Ok(FleetRecord::decode(
                    FleetKind::PersonRetired,
                    &retired,
                    identity,
                )?);
            }
            Self::Name { person_id, name } => {
                FleetRecord::PersonName(keys_account::fleet::PersonName {
                    person_id: self::person_id(&person_id)?,
                    name: kp::sanitize_display_name(&name),
                })
            }
            Self::Issued {
                person_id,
                link,
                opened_by,
            } => FleetRecord::IssuedInvite(IssuedInvite {
                person_id: self::person_id(&person_id)?,
                invite: person_invite(&link)?,
                opened_by: opened_by.as_deref().map(key32).transpose()?,
            }),
            Self::Received {
                person_id,
                link,
                knock,
            } => FleetRecord::ReceivedInvite(ReceivedInvite {
                person_id: self::person_id(&person_id)?,
                invite: person_invite(&link)?,
                knock: knock.into(),
            }),
        };
        // Through the reader's own checks, so a record no reader could count
        // isn't written: an issued invite of another account's, a received
        // one of this account's, an unusable key. Whether an issued invite
        // names the signing device's own endpoint takes the enrolment, which
        // only a reader has: one naming another device's is written, and
        // every reader refuses it as `ForeignInvite`.
        let bytes = record.encode()?;
        Ok(FleetRecord::decode(record.kind(), &bytes, identity)?)
    }
}

/// The invite a `keys://pair/person/…` link carries.
fn person_invite(link: &str) -> Result<kp::Invite, AccountFfiError> {
    match kp::PairingLink::parse(link) {
        Ok(kp::PairingLink::Person(invite)) => Ok(invite),
        Ok(kp::PairingLink::Device(_)) | Err(_) => Err(AccountFfiError::FleetRecordInvalid),
    }
}

fn link(invite: &kp::Invite) -> String {
    kp::PairingLink::Person(invite.clone()).to_text()
}

// ─── reading ────────────────────────────────────────────────────────────────

/// A Person's pinned keys.
#[derive(uniffi::Record, Debug, Clone, PartialEq, Eq)]
pub struct FleetPersonPin {
    pub keys: PairingAccountPublicKeys,
    /// The device that verified them.
    pub verified_by: Vec<u8>,
    /// Microseconds since the Unix epoch, that device's clock.
    pub verified_at: u64,
}

/// An invite one of the account's devices issued to a Person.
#[derive(uniffi::Record, Debug, Clone, PartialEq, Eq)]
pub struct FleetIssuedInvite {
    /// The device whose invite book hears its knock.
    pub issued_by: Vec<u8>,
    pub invite_id: Vec<u8>,
    /// Seconds since the Unix epoch.
    pub expires_at_unix: u64,
    /// The `keys://pair/person/…` link, to send again.
    pub link: String,
    /// The endpoint that opened it: where any of the account's devices
    /// calls to verify. Proves nothing about who knocked.
    pub opened_by: Option<Vec<u8>>,
}

/// Someone's invite that one of the account's devices opened. Nothing in
/// it is verified: show the name as their claim.
#[derive(uniffi::Record, Debug, Clone, PartialEq, Eq)]
pub struct FleetReceivedInvite {
    /// The device that opened it, whose endpoint the inviter calls: the
    /// verification runs there.
    pub received_by: Vec<u8>,
    pub invite_id: Vec<u8>,
    /// Seconds since the Unix epoch.
    pub expires_at_unix: u64,
    /// The id of the identity key the inviter claims; the display sheet
    /// expects it.
    pub inviter_identity_id: Vec<u8>,
    /// The inviter's name for themself, sanitised. A claim.
    pub inviter_name: String,
    /// The link it came in, to knock again (`pairing_parse_link`).
    pub link: String,
    pub knock: FleetInviteKnock,
}

/// Where a connection with a Person stands.
#[derive(uniffi::Enum, Debug, Clone, PartialEq, Eq)]
pub enum FleetPersonState {
    /// Verified, by a device in the account.
    Connected { pin: FleetPersonPin },
    /// Verified before, only by devices no longer in the account. Nothing is
    /// shared with them until a device verifies them again, by a new invite
    /// ([`PairingAccountKeys::sign_person_pin`]). `pin` is what they were
    /// verified as.
    VerifyAgain { pin: FleetPersonPin },
    /// Invited, and an invite opened: any device can call and verify.
    AwaitingVerification { invites: Vec<FleetIssuedInvite> },
    /// Invited, nothing opened yet.
    Invited { invites: Vec<FleetIssuedInvite> },
    /// They invited the account. A banner, not a Person in the gallery.
    TheyInvited { invites: Vec<FleetReceivedInvite> },
}

/// One of the account's People.
#[derive(uniffi::Record, Debug, Clone, PartialEq, Eq)]
pub struct FleetPersonRecord {
    pub person_id: Vec<u8>,
    /// The account's own name for them.
    pub name: Option<String>,
    pub state: FleetPersonState,
}

/// An invite as an invite book stores it: hand these to
/// `IrohNode::pairing_open_invite_book` as its `PairingInviteRecord`s.
#[derive(uniffi::Record, Debug, Clone, PartialEq, Eq)]
pub struct FleetInviteBookRecord {
    pub invite_id: Vec<u8>,
    /// Seconds since the Unix epoch.
    pub expires_at_unix: u64,
    pub opened_by: Option<Vec<u8>>,
}

impl From<InviteRecord> for FleetInviteBookRecord {
    fn from(record: InviteRecord) -> Self {
        Self {
            invite_id: record.invite_id.to_vec(),
            expires_at_unix: record.expires_at,
            opened_by: record.opened_by.map(|endpoint| endpoint.to_vec()),
        }
    }
}

fn issued_record(device: &DeviceId, issued: &IssuedInvite) -> FleetIssuedInvite {
    FleetIssuedInvite {
        issued_by: device.as_bytes().to_vec(),
        invite_id: issued.invite.invite_id.to_vec(),
        expires_at_unix: issued.invite.expires_at,
        link: link(&issued.invite),
        opened_by: issued.opened_by.map(|endpoint| endpoint.to_vec()),
    }
}

fn person_record(person: &FleetPerson) -> FleetPersonRecord {
    let issued = |invites: &[(DeviceId, IssuedInvite)]| {
        invites
            .iter()
            .map(|(device, issued)| issued_record(device, issued))
            .collect()
    };
    let pinned = |pin: &PersonPin| FleetPersonPin {
        keys: pin.keys().into(),
        verified_by: pin.verified_by().as_bytes().to_vec(),
        verified_at: pin.verified_at(),
    };
    let state = match &person.state {
        PersonState::Connected(pin) => FleetPersonState::Connected { pin: pinned(pin) },
        PersonState::VerifyAgain(pin) => FleetPersonState::VerifyAgain { pin: pinned(pin) },
        PersonState::AwaitingVerification(invites) => FleetPersonState::AwaitingVerification {
            invites: issued(invites),
        },
        PersonState::Invited(invites) => FleetPersonState::Invited {
            invites: issued(invites),
        },
        PersonState::TheyInvited(invites) => FleetPersonState::TheyInvited {
            invites: invites
                .iter()
                .map(|(device, received)| FleetReceivedInvite {
                    received_by: device.as_bytes().to_vec(),
                    invite_id: received.invite.invite_id.to_vec(),
                    expires_at_unix: received.invite.expires_at,
                    inviter_identity_id: received.invite.inviter_identity.as_bytes().to_vec(),
                    inviter_name: received.invite.inviter_name.clone(),
                    link: link(&received.invite),
                    knock: received.knock.into(),
                })
                .collect(),
        },
    };
    FleetPersonRecord {
        person_id: person.person_id.to_vec(),
        name: person.name.clone(),
        state,
    }
}

/// The account's People, as one read of the fleet document has them.
#[derive(uniffi::Object)]
pub struct FleetPeople {
    inner: PeopleIndex,
}

impl FleetPeople {
    pub(crate) fn from_index(inner: PeopleIndex) -> Arc<Self> {
        Arc::new(Self { inner })
    }
}

#[uniffi::export]
impl FleetPeople {
    /// Everyone, in ascending order of id.
    #[must_use]
    pub fn list(&self) -> Vec<FleetPersonRecord> {
        self.inner.people.iter().map(person_record).collect()
    }

    /// The Person with this id, if they are one of the account's.
    ///
    /// # Errors
    /// [`AccountFfiError::InvalidPersonIdLength`].
    pub fn person(&self, person_id: Vec<u8>) -> Result<Option<FleetPersonRecord>, AccountFfiError> {
        Ok(self
            .inner
            .person(&self::person_id(&person_id)?)
            .map(person_record))
    }

    /// The live invites the device `device_id` issued: hand them to its
    /// invite book at launch.
    ///
    /// # Errors
    /// [`AccountFfiError::InvalidKeyLength`].
    pub fn invites_to_restore(
        &self,
        device_id: Vec<u8>,
    ) -> Result<Vec<FleetInviteBookRecord>, AccountFfiError> {
        Ok(self
            .inner
            .invites_to_restore(&id32(&device_id)?)
            .into_iter()
            .map(Into::into)
            .collect())
    }

    /// The invites the device `device_id` issued whose Person is now
    /// connected or retired: retire each from its invite book.
    ///
    /// # Errors
    /// [`AccountFfiError::InvalidKeyLength`].
    pub fn invites_to_retire(&self, device_id: Vec<u8>) -> Result<Vec<Vec<u8>>, AccountFfiError> {
        Ok(self
            .inner
            .invites_to_retire(&id32(&device_id)?)
            .iter()
            .map(|id| id.to_vec())
            .collect())
    }

    /// The Person the device `device_id`'s live invite `invite_id` is to:
    /// whose invite record to write again when the invite listener says it
    /// was opened.
    ///
    /// # Errors
    /// [`AccountFfiError::InvalidKeyLength`] or
    /// [`AccountFfiError::InvalidInviteIdLength`].
    pub fn person_for_issued_invite(
        &self,
        device_id: Vec<u8>,
        invite_id: Vec<u8>,
    ) -> Result<Option<Vec<u8>>, AccountFfiError> {
        Ok(self
            .inner
            .issued_invite(&id32(&device_id)?, &self::invite_id(&invite_id)?)
            .map(|(person, _)| person.person_id.to_vec()))
    }
}
