//! A friendship's document: what two accounts that have verified each other
//! tell one another.
//!
//! Each pair of accounts has a document of its own, made once their people
//! have verified each other, which every device of both can read and write.
//! Every value in it is sealed under the friendship's pairwise key
//! ([`FriendshipKey`]) for its place, so whoever holds only the document's
//! id, its ticket or a copy of a device's store learns no more than how many
//! values there are and how long.
//!
//! **An account speaks, not a device.** Both accounts hold the key and the
//! ticket, so neither the seal nor the entry's author says who wrote a
//! value. What does is the signature on it, by the identity key each account
//! pinned for the other. Any device of either account may write a copy of a
//! record, and it counts for exactly as much.
//!
//! The signature covers the format's version, the record's kind, the
//! friendship's id, **the document's id, the place's fingerprint**
//! ([`FriendshipPlace::fingerprint`]: the id, the epoch and the document
//! under the pairwise key), the account that signed and the account it
//! speaks to, then the record. So a record says nothing in any other
//! document, one that replaces this one included, nor in this one read
//! under another key or epoch (an enrolment, which isn't signed here, counts
//! only under a list that is). That is what makes replacing it worth
//! anything: a removed device still has its account's identity key, and what
//! it signed for the document it could write must not follow the friendship
//! into one it can't. Each account signs its records anew for the new
//! document. And it is why a link that leads a device astray
//! ([`crate::fleet::FriendshipLink`]) shows it nothing of the other
//! account's: whoever made that link can seal genuine records again under
//! the key it gives, but can't sign them for it.
//!
//! The friendship's id is random, but the inviter makes it, so the invitee
//! can't tell that it is fresh. An inviter who names an ended friendship's
//! id and document again brings back what the invitee said there, its end
//! included.
//!
//! The records:
//!
//! - **The device list** ([`FriendRecord::Devices`]): which devices are the
//!   account's, by id, with a counter. The highest counter counts. It is the
//!   account's whole word on the matter: a device it leaves out isn't one of
//!   the account's to the other, whatever enrolments are about.
//! - **An enrolment** ([`FriendRecord::Enrolment`]): a listed device's own,
//!   as the account's fleet document has it ([`crate::enrolment`]), which
//!   gives the device's keys, endpoint and author. It is signed as it is and
//!   isn't signed again here, so an enrolment without a list says nothing.
//! - **The profile** ([`FriendRecord::Profile`]): the name the account's
//!   person goes by, with a counter. Their own word, to be shown as such:
//!   the name an account keeps for a Person stays in its fleet document.
//! - **The end** ([`FriendRecord::Ended`]): the account has ended the
//!   friendship. Final.
//!
//! **What a holder of the document can still do.** Someone with the store
//! of the device that wrote a record can suppress it, so a reader keeps the
//! records its last read counted and passes them back ([`read_friendship`]):
//! what it has seen in a document it can't be made to forget there. A reader
//! that never saw a newer list, or an end, can be kept from it. And a device
//! removed from an account can write as that account until the document is
//! replaced.
//!
//! Byte form of a sealed record: `version ‖ kind ‖ account ‖ body ‖
//! signature`, the account named by its identity key's id. An enrolment's
//! carries no signature but its own.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};

use keys_pairing::address::MAX_DISPLAY_NAME_BYTES;
use keys_pairing::fleet_key::{ENTRY_KEY_BYTES, SEALED_OVERHEAD_BYTES};
use keys_pairing::hybrid::{KEY_ID_BYTES, KeyId, KeyRole};
use keys_pairing::keys::{SIGNATURE_BYTES, SIGNING_PUBLIC_KEY_BYTES};
use keys_pairing::{AccountKeys, FriendshipKey, PairingError, SignedStatement};
use zeroize::Zeroizing;

use crate::DeviceEnrolment;
use crate::enrolment::ENROLMENT_BYTES;
use crate::fleet::record::{EPOCH_BYTES, LENGTH_BYTES, Reader, display_name, push_field};
use crate::fleet::{DeviceId, MAX_FLEET_TICKET_BYTES, RecordError, SealError, SealedRecord};
use crate::statement::DOC_ID_BYTES;
use crate::ticket::is_document_ticket;
use crate::vault_readers::MAX_DEVICES_PER_OTHER_ACCOUNT;

mod session;
#[cfg(test)]
mod tests;

pub use session::{FriendshipBootstrap, FriendshipWelcome};

/// Length of a friendship's id.
pub const FRIENDSHIP_ID_BYTES: usize = 16;
/// A friendship's id: random, made with its first document by the inviter,
/// and the same for as long as the friendship lasts.
pub type FriendshipId = [u8; FRIENDSHIP_ID_BYTES];
/// The most devices an account names to another: as many as a vault is read
/// from.
pub const MAX_FRIEND_DEVICES: usize = MAX_DEVICES_PER_OTHER_ACCOUNT;
/// The longest friendship document ticket. It names one document as a fleet
/// document's does, so its limit is the same.
pub const MAX_FRIENDSHIP_TICKET_BYTES: usize = MAX_FLEET_TICKET_BYTES;

/// The version of a record's byte form, which its signature covers. The
/// signature of a version 1 record didn't cover the place's fingerprint, and
/// a version 2 record was signed with Ed25519 alone. Neither is read.
const RECORD_VERSION: u8 = 3;
/// Length of a record before its body: the version, the kind and the
/// account.
const HEADER_BYTES: usize = 2 + KEY_ID_BYTES;
const COUNTER_BYTES: usize = 8;
const MAX_DEVICES_BODY_BYTES: usize = COUNTER_BYTES + 1 + MAX_FRIEND_DEVICES * KEY_ID_BYTES;
const MAX_PROFILE_BODY_BYTES: usize = COUNTER_BYTES + LENGTH_BYTES + MAX_DISPLAY_NAME_BYTES;
const _: () = assert!(MAX_FRIEND_DEVICES <= u8::MAX as usize);
/// The longest record.
const MAX_RECORD_BYTES: usize = {
    let devices = MAX_DEVICES_BODY_BYTES + SIGNATURE_BYTES;
    let profile = MAX_PROFILE_BODY_BYTES + SIGNATURE_BYTES;
    let mut longest = ENROLMENT_BYTES;
    if devices > longest {
        longest = devices;
    }
    if profile > longest {
        longest = profile;
    }
    HEADER_BYTES + longest
};
/// The longest value in a friendship's document: a sealed record. A reader
/// fetches nothing longer.
pub const MAX_FRIENDSHIP_VALUE_BYTES: usize = SEALED_OVERHEAD_BYTES + MAX_RECORD_BYTES;

/// The two accounts of a friendship, as one of them sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Friendship {
    ours: [u8; SIGNING_PUBLIC_KEY_BYTES],
    theirs: [u8; SIGNING_PUBLIC_KEY_BYTES],
    /// Each account's id, ours then theirs, worked out once: every record
    /// names both.
    account_ids: [KeyId; 2],
}

/// One of a friendship's two accounts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Side {
    Ours,
    Theirs,
}

impl Side {
    const BOTH: [Self; 2] = [Self::Ours, Self::Theirs];

    fn other(self) -> Self {
        match self {
            Self::Ours => Self::Theirs,
            Self::Theirs => Self::Ours,
        }
    }
}

impl Friendship {
    /// The friendship between this account, of identity public key `ours`,
    /// and the other, of `theirs` as its Person's pin has it.
    #[must_use]
    pub fn new(
        ours: &[u8; SIGNING_PUBLIC_KEY_BYTES],
        theirs: &[u8; SIGNING_PUBLIC_KEY_BYTES],
    ) -> Self {
        let account_ids =
            [ours, theirs].map(|key| KeyId::of_signing_key(KeyRole::AccountIdentity, key));
        Self {
            ours: *ours,
            theirs: *theirs,
            account_ids,
        }
    }

    /// This account's identity public key.
    #[must_use]
    pub fn ours(&self) -> &[u8; SIGNING_PUBLIC_KEY_BYTES] {
        &self.ours
    }

    /// The other account's identity public key.
    #[must_use]
    pub fn theirs(&self) -> &[u8; SIGNING_PUBLIC_KEY_BYTES] {
        &self.theirs
    }

    fn identity(&self, side: Side) -> &[u8; SIGNING_PUBLIC_KEY_BYTES] {
        match side {
            Side::Ours => &self.ours,
            Side::Theirs => &self.theirs,
        }
    }

    fn account_id(&self, side: Side) -> KeyId {
        match side {
            Side::Ours => self.account_ids[0],
            Side::Theirs => self.account_ids[1],
        }
    }

    fn side_of(&self, account: &KeyId) -> Option<Side> {
        Side::BOTH
            .into_iter()
            .find(|side| self.account_id(*side) == *account)
    }

    /// The fields signed for a record of `kind` with this `body` at `place`,
    /// from the account on `side` to the other.
    fn with_signed_fields<R>(
        &self,
        place: &FriendshipPlace,
        side: Side,
        kind: Kind,
        body: &[u8],
        f: impl FnOnce(&[&[u8]]) -> R,
    ) -> R {
        f(&[
            &[RECORD_VERSION, kind.wire()],
            &place.friendship_id,
            &place.doc_id,
            &place.fingerprint().0,
            self.account_id(side).as_bytes(),
            self.account_id(side.other()).as_bytes(),
            body,
        ])
    }
}

/// Where a friendship's document is, and the key to it: what the two
/// accounts share, and all a device needs to read and write it.
#[derive(Clone, PartialEq, Eq)]
pub struct FriendshipPlace {
    pub friendship_id: FriendshipId,
    /// 0 for the document made at the verification; one more each time the
    /// friendship moves to a new one.
    pub epoch: u64,
    pub doc_id: [u8; DOC_ID_BYTES],
    pub key: FriendshipKey,
    /// The document's write ticket: one to [`MAX_FRIENDSHIP_TICKET_BYTES`]
    /// bytes, as the document layer writes it. Whether it is `doc_id`'s only
    /// the document layer can say.
    pub ticket: Zeroizing<Vec<u8>>,
}

impl FriendshipPlace {
    /// Where a new friendship begins: `doc_id`, just made, with a fresh id
    /// and key. Only the inviter makes one.
    ///
    /// # Errors
    /// [`PairingError::Random`] if the system random source fails.
    pub fn first(
        doc_id: [u8; DOC_ID_BYTES],
        ticket: Zeroizing<Vec<u8>>,
    ) -> Result<Self, PairingError> {
        Ok(Self {
            friendship_id: keys_pairing::random_id()?,
            epoch: 0,
            doc_id,
            key: FriendshipKey::generate()?,
            ticket,
        })
    }
}

/// Which place a [`FriendshipPlace`] is, for a device to know it again by:
/// its friendship, epoch, document and key. It gives none of them away (see
/// [`keys_pairing::friendship_key`]). It isn't printed all the same: two
/// that match would tell whoever reads a log that two devices share a
/// friendship.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct PlaceFingerprint(pub [u8; PLACE_FINGERPRINT_BYTES]);

/// Length of a [`PlaceFingerprint`].
pub const PLACE_FINGERPRINT_BYTES: usize = keys_pairing::friendship_key::FINGERPRINT_BYTES;

impl std::fmt::Debug for PlaceFingerprint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PlaceFingerprint(<redacted>)")
    }
}

/// The longest place.
pub(crate) const MAX_PLACE_BYTES: usize = FRIENDSHIP_ID_BYTES
    + EPOCH_BYTES
    + DOC_ID_BYTES
    + keys_pairing::friendship_key::FRIENDSHIP_KEY_BYTES
    + LENGTH_BYTES
    + MAX_FRIENDSHIP_TICKET_BYTES;

impl FriendshipPlace {
    /// What to know this place again by. Not its ticket: that says how to
    /// reach the document, and another for the same one does as well.
    #[must_use]
    pub fn fingerprint(&self) -> PlaceFingerprint {
        PlaceFingerprint(self.key.fingerprint(&[
            &self.friendship_id,
            &self.epoch.to_be_bytes(),
            &self.doc_id,
        ]))
    }

    pub(crate) fn encode(&self, out: &mut Vec<u8>) -> Result<(), RecordError> {
        if !is_document_ticket(&self.ticket, MAX_FRIENDSHIP_TICKET_BYTES) {
            return Err(RecordError::Invalid);
        }
        out.extend_from_slice(&self.friendship_id);
        out.extend_from_slice(&self.epoch.to_be_bytes());
        out.extend_from_slice(&self.doc_id);
        out.extend_from_slice(self.key.as_bytes());
        push_field(out, &self.ticket);
        Ok(())
    }

    pub(crate) fn decode(reader: &mut Reader<'_>) -> Result<Self, RecordError> {
        let place = Self {
            friendship_id: reader.array()?,
            epoch: reader.u64()?,
            doc_id: reader.array()?,
            key: FriendshipKey::copy_of(reader.array_ref()?),
            ticket: Zeroizing::new(reader.field()?.to_vec()),
        };
        if !is_document_ticket(&place.ticket, MAX_FRIENDSHIP_TICKET_BYTES) {
            return Err(RecordError::Malformed);
        }
        Ok(place)
    }
}

/// Names the document, and never its key or ticket, which are secret.
impl std::fmt::Debug for FriendshipPlace {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FriendshipPlace")
            .field("friendship_id", &self.friendship_id)
            .field("epoch", &self.epoch)
            .field("doc_id", &self.doc_id)
            .finish_non_exhaustive()
    }
}

/// What an account tells the other.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FriendRecord {
    /// The account's devices, one to [`MAX_FRIEND_DEVICES`], in ascending
    /// order of id. To change it, write one with a higher counter
    /// ([`FriendSide::next_devices_counter`]).
    Devices {
        counter: u64,
        devices: Vec<DeviceId>,
    },
    /// A listed device's enrolment in the account.
    Enrolment(Box<DeviceEnrolment>),
    /// The name the account's person goes by, as
    /// [`sanitize_display_name`](keys_pairing::sanitize_display_name) leaves
    /// it, and not empty.
    Profile { counter: u64, name: String },
    /// The account has ended the friendship.
    Ended,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Kind {
    Devices,
    Enrolment,
    Profile,
    Ended,
}

impl Kind {
    const ALL: [Self; 4] = [Self::Devices, Self::Enrolment, Self::Profile, Self::Ended];

    const fn wire(self) -> u8 {
        match self {
            Self::Devices => 1,
            Self::Enrolment => 2,
            Self::Profile => 3,
            Self::Ended => 4,
        }
    }

    fn from_wire(byte: u8) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.wire() == byte)
    }
}

impl FriendRecord {
    fn kind(&self) -> Kind {
        match self {
            Self::Devices { .. } => Kind::Devices,
            Self::Enrolment(_) => Kind::Enrolment,
            Self::Profile { .. } => Kind::Profile,
            Self::Ended => Kind::Ended,
        }
    }

    /// Where the record comes among others of its slot: the higher counts.
    fn counter(&self) -> u64 {
        match self {
            Self::Devices { counter, .. } | Self::Profile { counter, .. } => *counter,
            Self::Enrolment(_) | Self::Ended => 0,
        }
    }

    /// The device the record is about, if its slot is one device's.
    fn device(&self) -> Option<DeviceId> {
        match self {
            Self::Enrolment(enrolment) => Some(enrolment.device_id()),
            Self::Devices { .. } | Self::Profile { .. } | Self::Ended => None,
        }
    }

    fn body(&self) -> Result<Vec<u8>, RecordError> {
        let mut out = Vec::new();
        match self {
            Self::Devices { counter, devices } => {
                if !devices_are_canonical(devices) {
                    return Err(RecordError::Invalid);
                }
                out.extend_from_slice(&counter.to_be_bytes());
                out.push(u8::try_from(devices.len()).map_err(|_| RecordError::Invalid)?);
                for device in devices {
                    out.extend_from_slice(device.as_bytes());
                }
            }
            Self::Enrolment(enrolment) => out.extend_from_slice(&enrolment.to_bytes()),
            Self::Profile { counter, name } => {
                out.extend_from_slice(&counter.to_be_bytes());
                push_field(&mut out, display_name(name)?);
            }
            Self::Ended => {}
        }
        Ok(out)
    }

    /// Reads a record's body, checking an enrolment's signatures against
    /// `identity`, the account's that sent it.
    fn read_body(
        kind: Kind,
        body: &[u8],
        identity: &[u8; SIGNING_PUBLIC_KEY_BYTES],
    ) -> Result<Self, RecordError> {
        let mut reader = Reader(body);
        let record = match kind {
            Kind::Devices => {
                let counter = reader.u64()?;
                let [count] = reader.array()?;
                let devices = (0..count)
                    .map(|_| reader.device_id())
                    .collect::<Result<Vec<_>, _>>()?;
                if !devices_are_canonical(&devices) {
                    return Err(RecordError::Malformed);
                }
                Self::Devices { counter, devices }
            }
            Kind::Enrolment => {
                Self::Enrolment(Box::new(DeviceEnrolment::open(reader.rest(), identity)?))
            }
            Kind::Profile => Self::Profile {
                counter: reader.u64()?,
                name: reader.display_name()?,
            },
            Kind::Ended => Self::Ended,
        };
        reader.finish()?;
        Ok(record)
    }
}

/// One to [`MAX_FRIEND_DEVICES`], in strictly ascending order.
fn devices_are_canonical(devices: &[DeviceId]) -> bool {
    (1..=MAX_FRIEND_DEVICES).contains(&devices.len())
        && devices.windows(2).all(|pair| pair[0] < pair[1])
}

/// The entry key for a record of `kind` from the account on `side`, about
/// `device` if it is one device's.
fn entry_key(
    friendship: &Friendship,
    key: &FriendshipKey,
    side: Side,
    kind: Kind,
    device: Option<DeviceId>,
) -> [u8; ENTRY_KEY_BYTES] {
    let mut slot = vec![kind.wire()];
    slot.extend_from_slice(friendship.account_id(side).as_bytes());
    if let Some(device) = device {
        slot.extend_from_slice(device.as_bytes());
    }
    key.entry_key(&slot)
}

/// Signs `record` as this account's word to the other at `place`, and seals
/// it for its slot in the document there. The caller writes the value under
/// the returned key, with its own author.
///
/// # Errors
/// [`SealError::Record`] if `account` isn't the friendship's own side, or
/// the record isn't in its canonical form or names a device the account
/// didn't enrol; [`SealError::Random`] if the system random source fails.
pub fn seal_friend_record(
    friendship: &Friendship,
    place: &FriendshipPlace,
    account: &AccountKeys,
    record: &FriendRecord,
) -> Result<SealedRecord, SealError> {
    if account.identity_public_key() != friendship.ours {
        return Err(RecordError::Invalid.into());
    }
    let kind = record.kind();
    let body = record.body()?;
    let mut out = vec![RECORD_VERSION, kind.wire()];
    out.extend_from_slice(friendship.account_id(Side::Ours).as_bytes());
    out.extend_from_slice(&body);
    match record {
        // Signed by the account already, if it is one of its devices'.
        FriendRecord::Enrolment(_) => {
            DeviceEnrolment::open(&body, &friendship.ours).map_err(RecordError::from)?;
        }
        FriendRecord::Devices { .. } | FriendRecord::Profile { .. } | FriendRecord::Ended => {
            out.extend_from_slice(&friendship.with_signed_fields(
                place,
                Side::Ours,
                kind,
                &body,
                |fields| account.sign_statement(SignedStatement::FriendshipRecord, fields),
            ));
        }
    }
    debug_assert!(out.len() <= MAX_RECORD_BYTES);
    let entry_key = entry_key(friendship, &place.key, Side::Ours, kind, record.device());
    let value = (place.key)
        .seal(&[&place.doc_id, &entry_key], &out)
        .map_err(|_: PairingError| SealError::Random)?;
    Ok(SealedRecord {
        key: entry_key,
        value,
    })
}

/// An entry of a friendship's document, as the document layer gives it. Its
/// author isn't part of it: any device may have copied it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct FriendEntry {
    pub key: Vec<u8>,
    pub value: Vec<u8>,
}

/// Why an entry doesn't count.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum FriendRefused {
    /// Longer than any value in a friendship's document, or its entry key
    /// than any there.
    #[error("too large to be a friendship record")]
    TooLarge,
    /// Not sealed under this friendship's key for this document and entry.
    #[error("not sealed for this friendship's document")]
    NotSealed,
    /// Sealed, but not a record this build reads.
    #[error("not a friendship record")]
    Malformed,
    /// From neither of the friendship's accounts, or not signed by the one
    /// it names, for this friendship and place.
    #[error("not signed by one of the friendship's accounts")]
    NotSigned,
    /// Under another record's entry key.
    #[error("the record is in another's place")]
    Misplaced,
}

/// What a read makes of one side.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FriendSide {
    /// The enrolments of the devices the account lists, in ascending order
    /// of id.
    pub devices: Vec<DeviceEnrolment>,
    /// Listed devices whose enrolment hasn't reached this reader, ascending.
    pub awaited: Vec<DeviceId>,
    /// The name its person goes by: their own word.
    pub name: Option<String>,
    /// The account has ended the friendship.
    pub ended: bool,
    /// The counters of the device list and the profile that count.
    devices_counter: Option<u64>,
    profile_counter: Option<u64>,
}

/// The counter that follows `last`: 0 if there is none, `None` if there is
/// none higher.
fn next_counter(last: Option<u64>) -> Option<u64> {
    last.map_or(Some(0), |last| last.checked_add(1))
}

impl FriendSide {
    /// The counter this account's next device list takes. `None` if its last
    /// used the highest there is, which only a thief of its keys would.
    #[must_use]
    pub fn next_devices_counter(&self) -> Option<u64> {
        next_counter(self.devices_counter)
    }

    /// The counter this account's next profile takes, as
    /// [`Self::next_devices_counter`].
    #[must_use]
    pub fn next_profile_counter(&self) -> Option<u64> {
        next_counter(self.profile_counter)
    }
}

/// The result of a read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FriendshipRead {
    pub ours: FriendSide,
    /// The other account's. None of this account's own devices is among
    /// theirs, whatever they list: an enrolment's request names no account,
    /// so theirs can sign one a device of ours made.
    pub theirs: FriendSide,
    /// The entries to keep and pass back in next time: the one that counts
    /// in each slot, at most one per record and per listed device, ascending.
    pub kept: Vec<FriendEntry>,
    /// The entry keys anything a reader wants next is under: each account's
    /// list, profile and end, and each listed device's enrolment. The
    /// document's other entries are nobody's records, and aren't fetched.
    pub wanted: BTreeSet<[u8; ENTRY_KEY_BYTES]>,
    /// Entries that don't count, and why, by entry key.
    pub refused: Vec<(Vec<u8>, FriendRefused)>,
}

/// Which record of a slot counts: the highest counter, then one byte form
/// over another, so every reader agrees, then the least entry of copies of
/// one record.
type Rank = (u64, Vec<u8>, Reverse<FriendEntry>);

/// Reads the friendship document at `place` from what was kept last time
/// (`kept`, the last read's [`FriendshipRead::kept`]) and what was fetched
/// this time (`fetched`).
///
/// `our_devices` is every device this account's own fleet document has: not
/// this account's list here, which may not have arrived, and which a device
/// removed from the account can still sign until the document is replaced.
///
/// The other account can write any number of entries that open, so the
/// caller fetches only [`FriendshipRead::wanted`] keys, and a bounded number
/// of entries under each.
#[must_use]
pub fn read_friendship(
    friendship: &Friendship,
    place: &FriendshipPlace,
    our_devices: &BTreeSet<DeviceId>,
    kept: impl IntoIterator<Item = FriendEntry>,
    fetched: impl IntoIterator<Item = FriendEntry>,
) -> FriendshipRead {
    let entries: BTreeSet<FriendEntry> = kept.into_iter().chain(fetched).collect();
    let mut refused = Vec::new();
    let mut slots: BTreeMap<(Side, Kind, Option<DeviceId>), (Rank, FriendRecord)> = BTreeMap::new();
    for entry in entries {
        match open_entry(friendship, place, &entry) {
            Err(reason) => refused.push((entry.key, reason)),
            Ok((side, record, body)) => {
                let slot = (side, record.kind(), record.device());
                let rank = (record.counter(), body, Reverse(entry));
                match slots.get(&slot) {
                    Some((best, _)) if *best >= rank => {}
                    _ => {
                        slots.insert(slot, (rank, record));
                    }
                }
            }
        }
    }
    // An enrolment of a device its account doesn't list says nothing, and
    // isn't kept: otherwise an account could make a reader keep any number.
    let listed = |side| match slots.get(&(side, Kind::Devices, None)) {
        Some((_, FriendRecord::Devices { devices, .. })) => devices.clone(),
        _ => Vec::new(),
    };
    let lists = Side::BOTH.map(|side| (side, listed(side)));
    slots.retain(|(side, _, device), _| {
        device.is_none_or(|device| {
            lists
                .iter()
                .any(|(lister, devices)| lister == side && devices.contains(&device))
        })
    });
    let ours = side_view(Side::Ours, &slots);
    let mut theirs = side_view(Side::Theirs, &slots);
    theirs
        .devices
        .retain(|enrolment| !our_devices.contains(&enrolment.device_id()));
    theirs
        .awaited
        .retain(|device| !our_devices.contains(device));
    let wanted = lists
        .iter()
        .flat_map(|(side, devices)| {
            let whole = [Kind::Devices, Kind::Profile, Kind::Ended]
                .map(|kind| entry_key(friendship, &place.key, *side, kind, None));
            whole.into_iter().chain(devices.iter().map(|device| {
                entry_key(
                    friendship,
                    &place.key,
                    *side,
                    Kind::Enrolment,
                    Some(*device),
                )
            }))
        })
        .collect();
    let mut kept: Vec<FriendEntry> = slots
        .into_values()
        .map(|((_, _, Reverse(entry)), _)| entry)
        .collect();
    kept.sort_unstable();
    FriendshipRead {
        ours,
        theirs,
        kept,
        wanted,
        refused,
    }
}

/// Opens an entry: which account it is from, what it says, and the bytes
/// that say it.
fn open_entry(
    friendship: &Friendship,
    place: &FriendshipPlace,
    entry: &FriendEntry,
) -> Result<(Side, FriendRecord, Vec<u8>), FriendRefused> {
    if entry.value.len() > MAX_FRIENDSHIP_VALUE_BYTES || entry.key.len() > ENTRY_KEY_BYTES {
        return Err(FriendRefused::TooLarge);
    }
    let sealed = (place.key)
        .open(&[&place.doc_id, &entry.key], &entry.value)
        .ok_or(FriendRefused::NotSealed)?;
    let (&[version, kind], rest) = sealed
        .split_first_chunk::<2>()
        .ok_or(FriendRefused::Malformed)?;
    if version != RECORD_VERSION {
        return Err(FriendRefused::Malformed);
    }
    let kind = Kind::from_wire(kind).ok_or(FriendRefused::Malformed)?;
    let (&account, rest) = rest
        .split_first_chunk::<KEY_ID_BYTES>()
        .ok_or(FriendRefused::Malformed)?;
    let side = friendship
        .side_of(&KeyId::from_bytes(account))
        .ok_or(FriendRefused::NotSigned)?;
    let identity = friendship.identity(side);
    let body = if kind == Kind::Enrolment {
        rest
    } else {
        let (body, signature) = rest
            .split_last_chunk::<SIGNATURE_BYTES>()
            .ok_or(FriendRefused::Malformed)?;
        let signed = friendship.with_signed_fields(place, side, kind, body, |fields| {
            SignedStatement::FriendshipRecord.verify(identity, fields, signature)
        });
        if !signed {
            return Err(FriendRefused::NotSigned);
        }
        body
    };
    let record = FriendRecord::read_body(kind, body, identity).map_err(|error| match error {
        RecordError::NotAccountSigned | RecordError::NotDeviceSigned => FriendRefused::NotSigned,
        RecordError::Malformed | RecordError::UnusableKey | RecordError::Invalid => {
            FriendRefused::Malformed
        }
    })?;
    if entry_key(friendship, &place.key, side, kind, record.device())[..] != entry.key[..] {
        return Err(FriendRefused::Misplaced);
    }
    Ok((side, record, body.to_vec()))
}

/// What `side` says of itself, from the record that counts in each slot.
fn side_view(
    side: Side,
    slots: &BTreeMap<(Side, Kind, Option<DeviceId>), (Rank, FriendRecord)>,
) -> FriendSide {
    let mut view = FriendSide::default();
    let mut listed = Vec::new();
    let mut enrolled = BTreeMap::new();
    let its_own = slots.iter().filter(|((from, ..), _)| *from == side);
    for (_, (_, record)) in its_own {
        match record {
            FriendRecord::Devices { counter, devices } => {
                view.devices_counter = Some(*counter);
                listed.clone_from(devices);
            }
            FriendRecord::Enrolment(enrolment) => {
                enrolled.insert(enrolment.device_id(), (**enrolment).clone());
            }
            FriendRecord::Profile { counter, name } => {
                view.profile_counter = Some(*counter);
                view.name = Some(name.clone());
            }
            FriendRecord::Ended => view.ended = true,
        }
    }
    for device in listed {
        match enrolled.remove(&device) {
            Some(enrolment) => view.devices.push(enrolment),
            None => view.awaited.push(device),
        }
    }
    view
}
