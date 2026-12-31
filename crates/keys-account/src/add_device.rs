//! Add Device: what travels down a device pairing's verified session.
//!
//! A device pairing proves that two devices share a code, and nothing more:
//! the exchange doesn't say which of them is already in the account. So
//! every frame is typed ([`keys_pairing::FrameKind`]), and each side takes
//! only the kinds of frame its part allows, parsed exactly. The device
//! already in the account (the *trusted* device) enrols only a frame that
//! is a new device's keys; the new device installs only a frame that is a
//! bundle. Two new devices that pair with each other each get a frame of
//! the wrong kind, and the session is spoilt before either payload is read.
//! Two trusted devices check each other instead (below).
//!
//! The flow, in either direction:
//!
//! ```text
//!   trusted device                              new device
//!   (Opening)                              ──▶            only when the trusted device types
//!                                          ◀──  DeviceKeys { signing, relay, vault, author,
//!                                                            device signature }
//!   Bundle { account, fleet key,           ──▶
//!            enrolment, trusted device's
//!            enrolment, fleet ticket }
//! ```
//!
//! When the trusted device displays the code, the new device types and
//! speaks first. When the direction is flipped the new device displays, and
//! its session may not send until it has heard from the typing side, so the
//! trusted device opens with an empty [`FrameKind::Opening`] frame.
//!
//! - **The new device's keys** are its signing, relay and vault public keys,
//!   the author id it writes the account's documents under, and its
//!   [`EnrolmentRequest`] signature over them and its endpoint id: `version
//!   ‖ signing ‖ relay ‖ vault ‖ author ‖ signature`. Its
//!   endpoint id doesn't travel: the trusted device takes the endpoint the
//!   exchange ran with ([`VerifiedSession::peer_endpoint_id`]), which the
//!   transport authenticated and the transcript binds, and the signature
//!   must be over that one.
//! - **The bundle** is what makes the new device one of the account's:
//!   `version ‖ account ‖ fleet key ‖ enrolment ‖ trusted device's
//!   enrolment ‖ backup key ‖ fleet ticket`. The account
//!   keys (identity and encryption private keys, recovery public key) and
//!   the fleet key are in their stored forms, versioned and tagged with
//!   their kinds, so the new device can keep them as they come. The
//!   enrolment is the trusted device's signature, with the account identity
//!   key, over the new device's request: its keys, its endpoint id, its
//!   author id and its own signature over them. The trusted device's own
//!   enrolment tells the new device which device added it (below). The
//!   backup key is the
//!   account's [`BackupKeyRecord`], if it has one: a byte saying whether it
//!   does, then its 4-byte length (with room for larger post-quantum
//!   signatures) and byte form; the new device takes it only if
//!   it vouches for the bundle's account, so it never seals a backup to a
//!   key the recovery code didn't sign. The
//!   ticket is the fleet document's write ticket, as the document layer
//!   writes it, and is the rest of the frame. No vault keyfile travels: a
//!   new device is a member of nothing. Nothing that can act as the recovery
//!   code travels either.
//!
//! The new device installs a bundle only if its enrolment is signed by the
//! bundle's own account and names exactly this device: its keys, the
//! endpoint id it paired from, and its author id. So a trusted device can't
//! hand over an enrolment of some other device, and a new device never
//! writes into the fleet document a roster entry that isn't its own.
//!
//! **Which device this was paired with.** The exchange proves the other
//! side's endpoint, not which of the account's devices it is, and the
//! account's own list can't say: any device of the account, a lost one
//! included, can write into it. So a device learns another's id only from
//! that device, over the session: a new device's keys, or a trusted device's
//! own enrolment, in the bundle or in a [`FrameKind::ThisDevice`] frame. An
//! enrolment is taken only if the account signed it, the device it names
//! signed it, and it names the endpoint the exchange ran with. It says
//! nothing of whether that device is still in the account: that is for the
//! fleet document to say.
//!
//! **Two trusted devices of one account** each learn which device the other
//! is, and nothing else travels:
//!
//! ```text
//!   the side that typed                         the side that displayed
//!   (Opening)                              ──▶
//!                                          ◀──  ThisDevice { enrolment }
//!   ThisDevice { enrolment }               ──▶
//! ```
//!
//! Neither has to know beforehand that the other is in the account: a
//! trusted device that types always opens with the opening, so each side
//! tells from the first frame it gets whether it is adding a device or
//! checking one ([`open_other_device`]). The side that displayed therefore
//! sends its enrolment, public keys and signatures and no secret, before it
//! knows whose device the other is. Of two accounts, neither takes the
//! other's enrolment.
//!
//! The trusted device writes the enrolment into the fleet document as soon
//! as it has sent the bundle, so the account's other devices learn of the
//! new one even before it joins; the new device writes the same enrolment
//! as its first record when it does. The two copies are one record to a
//! reader ([`crate::fleet::read`]).

use keys_pairing::fleet_key::FLEET_KEY_STORED_BYTES;
use keys_pairing::hybrid::{KEM_PUBLIC_BYTES, KemPublic};
use keys_pairing::keys::SIGNATURE_BYTES;
use keys_pairing::keys::{ACCOUNT_STORED_BYTES, PUBLIC_KEY_BYTES, SIGNING_PUBLIC_KEY_BYTES};
use keys_pairing::{
    AccountKeys, DeviceKeys, DevicePublicKeys, EndpointId, FleetKey, FrameKind, SessionError,
    VerifiedSession,
};
use zeroize::Zeroizing;

use crate::backup::BackupKeyRecord;
use crate::enrolment::{DeviceEnrolment, ENROLMENT_BYTES, EnrolmentError, EnrolmentRequest};
use crate::fleet::DeviceId;
use crate::fleet::record::{Reader, push_long_field};

/// The version of every payload format. Version 1 carried no enrolment
/// request, version 2 no backup key, version 3 X25519 relay and vault keys,
/// version 4 an X25519 backup key record under a 2-byte length, version 5
/// an Ed25519 recovery key, version 6 a backup key record whose code links
/// signed no generation, version 7 one whose links named their survivors
/// by signing key, version 8 Ed25519 signing keys and signatures, version 9
/// a bundle that didn't say which device sent it; none is read.
pub const PAYLOAD_VERSION: u8 = 10;
/// A bundle's byte saying whether a backup key record follows.
const BACKUP_KEY_ABSENT: u8 = 0;
const BACKUP_KEY_PRESENT: u8 = 1;
/// Where a device-keys frame's fields start: the version, then the signing
/// key, the relay and vault keys, the author id and the request's
/// signature.
const KEYS_SIGNING_AT: usize = 1;
const KEYS_RELAY_AT: usize = KEYS_SIGNING_AT + SIGNING_PUBLIC_KEY_BYTES;
const KEYS_VAULT_AT: usize = KEYS_RELAY_AT + KEM_PUBLIC_BYTES;
const KEYS_AUTHOR_AT: usize = KEYS_VAULT_AT + KEM_PUBLIC_BYTES;
const KEYS_SIGNATURE_AT: usize = KEYS_AUTHOR_AT + PUBLIC_KEY_BYTES;
/// Length of a device-keys frame's payload.
pub const DEVICE_KEYS_BYTES: usize = KEYS_SIGNATURE_AT + SIGNATURE_BYTES;
/// Length of a bundle's payload before its backup key section.
const BUNDLE_FIXED_BYTES: usize =
    1 + ACCOUNT_STORED_BYTES + FLEET_KEY_STORED_BYTES + 2 * ENROLMENT_BYTES;
/// The longest fleet ticket a bundle carries. A document ticket is the
/// document's secret and the addresses of the device that shared it; this
/// is far more than that needs.
pub const MAX_FLEET_TICKET_BYTES: usize = 4096;

/// Why a frame or a step of the flow was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum AddDeviceError {
    /// The session refused the frame: see [`SessionError`]. A frame of the
    /// wrong kind ([`SessionError::UnexpectedFrame`]) is the other side
    /// playing the same part as this one.
    #[error(transparent)]
    Session(#[from] SessionError),
    /// The frame is of the right kind, but its payload isn't one: the wrong
    /// length or version, a stored form that doesn't read back, or a fleet
    /// ticket that is empty, too long or not printable ASCII.
    #[error("the frame's payload is not well formed")]
    Malformed,
    /// The new device's keys can't be enrolled: one isn't usable, or one key
    /// is in two roles (see [`EnrolmentError::UnusableKey`]).
    #[error("the new device's keys can't be enrolled")]
    UnusableKeys,
    /// An enrolment isn't signed by the account it should be: the bundle's
    /// own, or, between two devices in an account, this device's.
    #[error("the enrolment isn't signed by the account")]
    NotSignedByAccount,
    /// The new device's keys aren't signed by it, over the endpoint the
    /// exchange ran with; or the bundle's enrolment carries no request of
    /// the device it names.
    #[error("the device's keys aren't signed by that device over this pairing")]
    NotSignedByDevice,
    /// The bundle's enrolment is of some other device: other keys, another
    /// endpoint id or another author id than this one's.
    #[error("the bundle's enrolment is not of this device")]
    NotThisDevice,
    /// The enrolment the other device sent as its own names another
    /// endpoint than the one the exchange ran with: it is some other
    /// device's.
    #[error("the enrolment is not of the device at the other end")]
    NotTheOtherDevice,
    /// A fleet ticket handed to [`send_bundle`] is empty, too long or not
    /// printable ASCII. Nothing was sent.
    #[error("the fleet ticket can't go in a bundle")]
    InvalidTicket,
    /// The bundle's backup key record doesn't vouch for its account
    /// ([`BackupKeyRecord::vouches_for`]). Refused on either side: the
    /// trusted device sends nothing.
    #[error("the bundle's backup key isn't vouched for by its account")]
    BackupKeyNotVouched,
}

impl From<EnrolmentError> for AddDeviceError {
    fn from(error: EnrolmentError) -> Self {
        match error {
            EnrolmentError::Malformed => Self::Malformed,
            EnrolmentError::NotSignedByAccount => Self::NotSignedByAccount,
            EnrolmentError::NotSignedByDevice => Self::NotSignedByDevice,
            EnrolmentError::UnusableKey => Self::UnusableKeys,
        }
    }
}

/// A new device's request, as the trusted device opened it from its frame,
/// with the endpoint id the exchange ran with. There is no other way to
/// make one, so a trusted device enrols only what a new device sent it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewDevice {
    request: EnrolmentRequest,
}

impl NewDevice {
    #[must_use]
    pub fn keys(&self) -> &DevicePublicKeys {
        self.request.device_keys()
    }

    #[must_use]
    pub fn author_id(&self) -> [u8; PUBLIC_KEY_BYTES] {
        self.request.author_id()
    }

    /// The endpoint the pairing ran with.
    #[must_use]
    pub fn endpoint_id(&self) -> EndpointId {
        self.request.endpoint_id()
    }
}

/// What a device already in the account finds at the other end of a
/// pairing: see [`open_other_device`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OtherDevice {
    /// A new device, whose keys these are: add it with [`send_bundle`].
    New(Box<NewDevice>),
    /// A device that says it is in an account too. Which one isn't known
    /// yet: answer with [`send_this_device`], then open what it says with
    /// [`open_this_device`].
    AlreadyIn,
    /// Another device of this account, which this is the id of. It waits to
    /// be told the same: answer with [`send_this_device`].
    Checked(DeviceId),
}

/// What the new device needs to know about itself to check a bundle: its
/// public keys, the endpoint id it paired from, and its author id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThisDevice {
    pub keys: DevicePublicKeys,
    pub endpoint_id: EndpointId,
    pub author_id: [u8; PUBLIC_KEY_BYTES],
}

/// A bundle the new device has checked: the account's keys and fleet key
/// to store, this device's enrolment, and the fleet document's ticket to
/// join it with.
pub struct PairingBundle {
    pub account: AccountKeys,
    pub fleet_key: FleetKey,
    pub enrolment: DeviceEnrolment,
    /// The device that sent the bundle, as it said itself over this pairing.
    pub added_by: DeviceId,
    /// The account's backup key, if it has one set up.
    pub backup_key: Option<BackupKeyRecord>,
    /// The fleet document's write ticket. A secret: whoever holds it can
    /// write to the document. Wiped on drop.
    pub fleet_ticket: Zeroizing<Vec<u8>>,
}

impl std::fmt::Debug for PairingBundle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PairingBundle")
            .field("enrolment", &self.enrolment)
            .finish_non_exhaustive()
    }
}

/// The trusted device, typing: seals the empty opening frame that lets the
/// other device, displaying, speak.
///
/// # Errors
/// [`AddDeviceError::Session`] if the session can't send it.
pub fn send_opening(session: &mut VerifiedSession) -> Result<Vec<u8>, AddDeviceError> {
    Ok(session.seal(FrameKind::Opening, &[])?)
}

/// The new device, displaying: opens the trusted device's opening frame.
///
/// # Errors
/// [`AddDeviceError::Session`] if the session refuses the frame (a frame of
/// another kind included), [`AddDeviceError::Malformed`] if it isn't empty.
pub fn open_opening(
    session: &mut VerifiedSession,
    sender: EndpointId,
    frame: &[u8],
) -> Result<(), AddDeviceError> {
    read_opening(&session.open(sender, FrameKind::Opening, frame)?)
}

fn read_opening(payload: &[u8]) -> Result<(), AddDeviceError> {
    if payload.is_empty() {
        Ok(())
    } else {
        Err(AddDeviceError::Malformed)
    }
}

/// The new device: seals its public keys, the author id it writes the
/// account's documents under, and its enrolment request over them and
/// `endpoint_id`, the endpoint it is pairing from.
///
/// # Errors
/// [`AddDeviceError::Session`] if the session can't send it.
pub fn send_device_keys(
    session: &mut VerifiedSession,
    device: &DeviceKeys,
    endpoint_id: &EndpointId,
    author_id: &[u8; PUBLIC_KEY_BYTES],
) -> Result<Vec<u8>, AddDeviceError> {
    let request = EnrolmentRequest::sign(device, *endpoint_id, *author_id);
    let keys = request.device_keys();
    let mut payload = Vec::with_capacity(DEVICE_KEYS_BYTES);
    payload.push(PAYLOAD_VERSION);
    for field in [
        &keys.signing[..],
        keys.relay.as_bytes(),
        keys.vault.as_bytes(),
        author_id,
    ] {
        payload.extend_from_slice(field);
    }
    payload.extend_from_slice(&request.signature());
    debug_assert_eq!(payload.len(), DEVICE_KEYS_BYTES);
    Ok(session.seal(FrameKind::DeviceKeys, &payload)?)
}

/// A device already in the account whose identity key is
/// `account_identity`: opens the first frame the other device sends, and so
/// learns whether it is a new device or one of the account's.
///
/// Having displayed the code, that frame is a new device's keys or a trusted
/// device's opening; having typed it, and sent the opening, it is a new
/// device's keys or a trusted device's own enrolment.
///
/// # Errors
/// [`AddDeviceError::Session`] if the session refuses the frame (a frame of
/// any other kind included), [`AddDeviceError::Malformed`] if its payload
/// isn't one of its kind; for a new device's keys,
/// [`AddDeviceError::UnusableKeys`] if its relay or vault key isn't an X-Wing
/// key and [`AddDeviceError::NotSignedByDevice`] if the request isn't the
/// named device's over these keys, this author and the session's peer; for
/// an enrolment, as [`open_this_device`]. A frame refused for its payload
/// leaves the session open: the peer still proved it holds the session's
/// key, and a client that won't hear it again drops the session.
pub fn open_other_device(
    session: &mut VerifiedSession,
    sender: EndpointId,
    frame: &[u8],
    account_identity: &[u8; SIGNING_PUBLIC_KEY_BYTES],
) -> Result<OtherDevice, AddDeviceError> {
    let typed = session.typed_the_code();
    let in_account = if typed {
        FrameKind::ThisDevice
    } else {
        FrameKind::Opening
    };
    let (kind, payload) =
        session.open_one_of(sender, &[FrameKind::DeviceKeys, in_account], frame)?;
    let peer = session.peer_endpoint_id();
    if kind == FrameKind::DeviceKeys {
        read_device_keys(&payload, peer).map(|new_device| OtherDevice::New(Box::new(new_device)))
    } else if typed {
        read_this_device(&payload, peer, account_identity).map(OtherDevice::Checked)
    } else {
        read_opening(&payload).map(|()| OtherDevice::AlreadyIn)
    }
}

/// A device already in the account, to another that is: seals `own`, this
/// device's enrolment, for it to learn this device's id from.
///
/// # Errors
/// [`AddDeviceError::Session`] if the session can't send it.
pub fn send_this_device(
    session: &mut VerifiedSession,
    own: &DeviceEnrolment,
) -> Result<Vec<u8>, AddDeviceError> {
    let mut payload = Vec::with_capacity(1 + ENROLMENT_BYTES);
    payload.push(PAYLOAD_VERSION);
    payload.extend_from_slice(&own.to_bytes());
    Ok(session.seal(FrameKind::ThisDevice, &payload)?)
}

/// A device already in the account whose identity key is
/// `account_identity`: opens which device the other one says it is, after
/// [`OtherDevice::AlreadyIn`], and returns its id.
///
/// # Errors
/// [`AddDeviceError::Session`] if the session refuses the frame (a frame of
/// another kind included); [`AddDeviceError::Malformed`] if its payload
/// isn't an enrolment; [`AddDeviceError::NotSignedByAccount`] if it is of
/// another account, or if the account's keys have been replaced and only one
/// of the two devices has the new ones; [`AddDeviceError::NotSignedByDevice`] and
/// [`AddDeviceError::UnusableKeys`] as for a bundle's; and
/// [`AddDeviceError::NotTheOtherDevice`] if it names another endpoint than
/// the session's peer.
pub fn open_this_device(
    session: &mut VerifiedSession,
    sender: EndpointId,
    frame: &[u8],
    account_identity: &[u8; SIGNING_PUBLIC_KEY_BYTES],
) -> Result<DeviceId, AddDeviceError> {
    let payload = session.open(sender, FrameKind::ThisDevice, frame)?;
    read_this_device(&payload, session.peer_endpoint_id(), account_identity)
}

/// Parses and checks the payload of a frame that says which device its
/// sender, at `peer`, is.
fn read_this_device(
    payload: &[u8],
    peer: EndpointId,
    account_identity: &[u8; SIGNING_PUBLIC_KEY_BYTES],
) -> Result<DeviceId, AddDeviceError> {
    match payload.split_first() {
        Some((&PAYLOAD_VERSION, enrolment)) => read_sender(enrolment, peer, account_identity),
        _ => Err(AddDeviceError::Malformed),
    }
}

/// The id of the device at `peer`, from the enrolment it sent as its own.
/// The enrolment must name `peer`: the device it is of signed that endpoint,
/// so another's enrolment isn't taken for it, nor one made with the account's
/// keys to put another device's id at this endpoint.
fn read_sender(
    enrolment: &[u8],
    peer: EndpointId,
    account_identity: &[u8; SIGNING_PUBLIC_KEY_BYTES],
) -> Result<DeviceId, AddDeviceError> {
    let enrolment = DeviceEnrolment::open(enrolment, account_identity)?;
    if enrolment.endpoint_id() != peer {
        return Err(AddDeviceError::NotTheOtherDevice);
    }
    Ok(enrolment.device_id())
}

/// Reads a new device's keys and checks its request.
/// The endpoint id is the session's peer, not anything in the frame, and the
/// request must be signed over it.
/// The keys themselves are checked when they are enrolled ([`send_bundle`]).
fn read_device_keys(payload: &[u8], peer: EndpointId) -> Result<NewDevice, AddDeviceError> {
    let payload: &[u8; DEVICE_KEYS_BYTES] =
        payload.try_into().map_err(|_| AddDeviceError::Malformed)?;
    if payload[0] != PAYLOAD_VERSION {
        return Err(AddDeviceError::Malformed);
    }
    let field = |at: usize, len: usize| &payload[at..at + len];
    let relay = KemPublic::from_bytes(&array(field(KEYS_RELAY_AT, KEM_PUBLIC_BYTES)));
    let vault = KemPublic::from_bytes(&array(field(KEYS_VAULT_AT, KEM_PUBLIC_BYTES)));
    let (Ok(relay), Ok(vault)) = (relay, vault) else {
        return Err(AddDeviceError::UnusableKeys);
    };
    let keys = DevicePublicKeys {
        signing: array(field(KEYS_SIGNING_AT, SIGNING_PUBLIC_KEY_BYTES)),
        relay,
        vault,
    };
    let author_id = array(field(KEYS_AUTHOR_AT, PUBLIC_KEY_BYTES));
    let signature = array(field(KEYS_SIGNATURE_AT, SIGNATURE_BYTES));
    let request = EnrolmentRequest::open(keys, peer, author_id, signature)
        .map_err(|_| AddDeviceError::NotSignedByDevice)?;
    Ok(NewDevice { request })
}

/// The trusted device: enrols `new_device` into `account` and seals the
/// bundle for it, carrying the account's keys, the fleet key, the
/// enrolment, the account's backup key record if it has one, and the fleet
/// document's write ticket, and `own`, this device's own enrolment, from
/// which the new device learns which device added it. Returns the new
/// device's enrolment, for the caller to write into the fleet document, and the frame.
///
/// `new_device` must have been opened from this session's peer: the bundle
/// goes only to the endpoint that sent the keys.
///
/// # Errors
/// [`AddDeviceError::UnusableKeys`] if the new device's keys can't be
/// enrolled, [`AddDeviceError::InvalidTicket`] for a ticket a bundle can't
/// carry, [`AddDeviceError::BackupKeyNotVouched`] for a backup key record
/// that doesn't vouch for `account` (nothing is sealed in any of these), and
/// [`AddDeviceError::Session`] if the session can't send it.
pub fn send_bundle(
    session: &mut VerifiedSession,
    account: &AccountKeys,
    fleet_key: &FleetKey,
    fleet_ticket: &[u8],
    backup_key: Option<&BackupKeyRecord>,
    own: &DeviceEnrolment,
    new_device: NewDevice,
) -> Result<(DeviceEnrolment, Vec<u8>), AddDeviceError> {
    let NewDevice { request } = new_device;
    if request.endpoint_id() != session.peer_endpoint_id() {
        return Err(AddDeviceError::Session(SessionError::WrongSender));
    }
    if !is_ticket(fleet_ticket) {
        return Err(AddDeviceError::InvalidTicket);
    }
    if backup_key.is_some_and(|record| !record.vouches_for(account)) {
        return Err(AddDeviceError::BackupKeyNotVouched);
    }
    let enrolment =
        DeviceEnrolment::sign(account, &request).map_err(|_| AddDeviceError::UnusableKeys)?;
    let account_stored = account.to_stored();
    let fleet_stored = fleet_key.to_stored();
    let backup_section = backup_key_section(backup_key);
    // Sized exactly, so the buffer holding the secrets never moves.
    let length = BUNDLE_FIXED_BYTES + backup_section.len() + fleet_ticket.len();
    let mut payload = Zeroizing::new(Vec::with_capacity(length));
    payload.push(PAYLOAD_VERSION);
    payload.extend_from_slice(&account_stored);
    payload.extend_from_slice(&fleet_stored);
    payload.extend_from_slice(&enrolment.to_bytes());
    payload.extend_from_slice(&own.to_bytes());
    payload.extend_from_slice(&backup_section);
    payload.extend_from_slice(fleet_ticket);
    debug_assert_eq!(payload.len(), length);
    let frame = session.seal(FrameKind::Bundle, &payload)?;
    Ok((enrolment, frame))
}

/// The new device: opens the bundle and checks it against `this_device`.
///
/// # Errors
/// [`AddDeviceError::Session`] if the session refuses the frame (a frame of
/// another kind included); [`AddDeviceError::Malformed`] if its payload
/// isn't a bundle; [`AddDeviceError::NotSignedByAccount`] if either enrolment
/// (this device's or its sender's own) isn't the bundle account's;
/// [`AddDeviceError::NotSignedByDevice`] if either carries no request of the
/// device it names; [`AddDeviceError::UnusableKeys`] if either names a key
/// that can't be used; [`AddDeviceError::NotThisDevice`] if this device's is
/// of some other device; [`AddDeviceError::NotTheOtherDevice`] if the enrolment
/// its sender gives as its own is of a device at another endpoint. As with
/// [`open_other_device`], a bundle refused for
/// what it carries leaves the session open, for the client to drop.
pub fn open_bundle(
    session: &mut VerifiedSession,
    sender: EndpointId,
    frame: &[u8],
    this_device: &ThisDevice,
) -> Result<PairingBundle, AddDeviceError> {
    let payload = session.open(sender, FrameKind::Bundle, frame)?;
    read_bundle(&payload, session.peer_endpoint_id(), this_device)
}

/// Parses and checks a bundle's payload from the device at `peer`. Public for the fuzz target, which
/// reaches it without a session; a client opens a bundle with
/// [`open_bundle`], since only the session's AEAD vouches for the parts the
/// enrolment doesn't cover (the account's other keys, the fleet key, the
/// ticket).
///
/// # Errors
/// As [`open_bundle`], for the payload.
#[doc(hidden)]
pub fn read_bundle(
    payload: &[u8],
    peer: EndpointId,
    this_device: &ThisDevice,
) -> Result<PairingBundle, AddDeviceError> {
    let (&version, rest) = payload.split_first().ok_or(AddDeviceError::Malformed)?;
    if version != PAYLOAD_VERSION {
        return Err(AddDeviceError::Malformed);
    }
    let (account, rest) = rest
        .split_at_checked(ACCOUNT_STORED_BYTES)
        .ok_or(AddDeviceError::Malformed)?;
    let (fleet_key, rest) = rest
        .split_at_checked(FLEET_KEY_STORED_BYTES)
        .ok_or(AddDeviceError::Malformed)?;
    let (enrolment, rest) = rest
        .split_at_checked(ENROLMENT_BYTES)
        .ok_or(AddDeviceError::Malformed)?;
    let (sender_enrolment, rest) = rest
        .split_at_checked(ENROLMENT_BYTES)
        .ok_or(AddDeviceError::Malformed)?;
    let (backup_key, fleet_ticket) = read_backup_key(rest)?;
    if !is_ticket(fleet_ticket) {
        return Err(AddDeviceError::Malformed);
    }
    let account = AccountKeys::from_stored(account).map_err(|_| AddDeviceError::Malformed)?;
    let fleet_key = FleetKey::from_stored(fleet_key).map_err(|_| AddDeviceError::Malformed)?;
    let account_identity = account.identity_public_key();
    let enrolment = DeviceEnrolment::open(enrolment, &account_identity)?;
    if *enrolment.device_keys() != this_device.keys
        || enrolment.endpoint_id() != this_device.endpoint_id
        || enrolment.author_id() != this_device.author_id
    {
        return Err(AddDeviceError::NotThisDevice);
    }
    let added_by = read_sender(sender_enrolment, peer, &account_identity)?;
    if backup_key
        .as_ref()
        .is_some_and(|record| !record.vouches_for(&account))
    {
        return Err(AddDeviceError::BackupKeyNotVouched);
    }
    Ok(PairingBundle {
        account,
        fleet_key,
        enrolment,
        added_by,
        backup_key,
        fleet_ticket: Zeroizing::new(fleet_ticket.to_vec()),
    })
}

/// A bundle's backup key section: whether a record follows, then its
/// length and byte form. Public bytes, not secret.
fn backup_key_section(backup_key: Option<&BackupKeyRecord>) -> Vec<u8> {
    match backup_key {
        None => vec![BACKUP_KEY_ABSENT],
        Some(record) => {
            let mut section = vec![BACKUP_KEY_PRESENT];
            push_long_field(&mut section, &record.to_bytes())
                .expect("a record is capped far below 4 GiB");
            section
        }
    }
}

/// Reads a bundle's backup key section, and what follows it. Only its form
/// is checked here.
fn read_backup_key(bytes: &[u8]) -> Result<(Option<BackupKeyRecord>, &[u8]), AddDeviceError> {
    let (&present, rest) = bytes.split_first().ok_or(AddDeviceError::Malformed)?;
    match present {
        BACKUP_KEY_ABSENT => Ok((None, rest)),
        BACKUP_KEY_PRESENT => {
            let mut reader = Reader(rest);
            let record = reader.long_field().map_err(|_| AddDeviceError::Malformed)?;
            let record =
                BackupKeyRecord::from_bytes(record).map_err(|_| AddDeviceError::Malformed)?;
            Ok((Some(record), reader.rest()))
        }
        _ => Err(AddDeviceError::Malformed),
    }
}

/// Whether `ticket` is something a bundle carries: a document ticket of at
/// most [`MAX_FLEET_TICKET_BYTES`].
fn is_ticket(ticket: &[u8]) -> bool {
    crate::ticket::is_document_ticket(ticket, MAX_FLEET_TICKET_BYTES)
}

#[cfg(test)]
mod tests;

/// A fixed-length field of a payload whose length was already checked.
fn array<const N: usize>(field: &[u8]) -> [u8; N] {
    field.try_into().expect("a field of a checked payload")
}
