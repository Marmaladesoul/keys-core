//! Add Device: what travels down a device pairing's verified session.
//!
//! A device pairing proves that two devices share a code, and nothing more:
//! the exchange doesn't say which of them is already in the account. So
//! every frame is typed ([`keys_pairing::FrameKind`]), and each side takes
//! only the one kind of frame its part allows, parsed exactly. The device
//! already in the account (the *trusted* device) enrols only a frame that
//! is a new device's keys; the new device installs only a frame that is a
//! bundle. Two trusted devices that pair with each other, of one account or
//! two, each get a frame of the wrong kind, and the session is spoilt before
//! either payload is read; so do two new devices.
//!
//! The flow, in either direction:
//!
//! ```text
//!   trusted device                              new device
//!   (Opening)                              ──▶            only when the trusted device types
//!                                          ◀──  DeviceKeys { signing, relay, vault, author }
//!   Bundle { account, fleet key,           ──▶
//!            enrolment, fleet ticket }
//! ```
//!
//! When the trusted device displays the code, the new device types and
//! speaks first. When the direction is flipped the new device displays, and
//! its session may not send until it has heard from the typing side, so the
//! trusted device opens with an empty [`FrameKind::Opening`] frame.
//!
//! - **The new device's keys** are its signing, relay and vault public keys
//!   and the author id it writes the account's documents under: `version ‖
//!   signing ‖ relay ‖ vault ‖ author`, 129 bytes. Its endpoint id doesn't
//!   travel: the trusted device enrols the endpoint the exchange ran with
//!   ([`VerifiedSession::peer_endpoint_id`]), which the transport
//!   authenticated and the transcript binds.
//! - **The bundle** is what makes the new device one of the account's:
//!   `version ‖ account ‖ fleet key ‖ enrolment ‖ fleet ticket`. The account
//!   keys (identity and encryption private keys, recovery public key) and
//!   the fleet key are in their stored forms, versioned and tagged with
//!   their kinds, so the new device can keep them as they come. The
//!   enrolment is the trusted device's signature, with the account identity
//!   key, over the new device's keys, its endpoint id and its author id. The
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
//! The trusted device writes the enrolment into the fleet document as soon
//! as it has sent the bundle, so the account's other devices learn of the
//! new one even before it joins; the new device writes the same enrolment
//! as its first record when it does. The two copies are one record to a
//! reader ([`crate::fleet::read`]).

use keys_pairing::fleet_key::FLEET_KEY_STORED_BYTES;
use keys_pairing::keys::{ACCOUNT_STORED_BYTES, PUBLIC_KEY_BYTES};
use keys_pairing::{
    AccountKeys, DevicePublicKeys, EndpointId, FleetKey, FrameKind, SessionError, VerifiedSession,
};
use zeroize::Zeroizing;

use crate::enrolment::{DeviceEnrolment, ENROLMENT_BYTES, EnrolmentError};

/// The version of both payload formats. There is one.
pub const PAYLOAD_VERSION: u8 = 1;
/// The public keys a device-keys frame carries: signing, relay, vault,
/// author.
const DEVICE_KEYS_FIELDS: usize = 4;
/// Length of a device-keys frame's payload.
pub const DEVICE_KEYS_BYTES: usize = 1 + DEVICE_KEYS_FIELDS * PUBLIC_KEY_BYTES;
/// Length of a bundle's payload before the fleet ticket.
const BUNDLE_FIXED_BYTES: usize =
    1 + ACCOUNT_STORED_BYTES + FLEET_KEY_STORED_BYTES + ENROLMENT_BYTES;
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
    /// The bundle's enrolment isn't signed by the bundle's account.
    #[error("the bundle's enrolment isn't signed by its account")]
    NotSignedByAccount,
    /// The bundle's enrolment is of some other device: other keys, another
    /// endpoint id or another author id than this one's.
    #[error("the bundle's enrolment is not of this device")]
    NotThisDevice,
    /// A fleet ticket handed to [`send_bundle`] is empty, too long or not
    /// printable ASCII. Nothing was sent.
    #[error("the fleet ticket can't go in a bundle")]
    InvalidTicket,
}

/// A new device's keys, as the trusted device opened them from its frame,
/// with the endpoint id the exchange ran with. There is no other way to
/// make one, so a trusted device enrols only what a new device sent it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NewDevice {
    keys: DevicePublicKeys,
    author_id: [u8; PUBLIC_KEY_BYTES],
    endpoint_id: EndpointId,
}

impl NewDevice {
    #[must_use]
    pub fn keys(&self) -> DevicePublicKeys {
        self.keys
    }

    #[must_use]
    pub fn author_id(&self) -> [u8; PUBLIC_KEY_BYTES] {
        self.author_id
    }

    /// The endpoint the pairing ran with.
    #[must_use]
    pub fn endpoint_id(&self) -> EndpointId {
        self.endpoint_id
    }
}

/// What the new device needs to know about itself to check a bundle: its
/// public keys, the endpoint id it paired from, and its author id.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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
/// new device, displaying, speak.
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
    let payload = session.open(sender, FrameKind::Opening, frame)?;
    if payload.is_empty() {
        Ok(())
    } else {
        Err(AddDeviceError::Malformed)
    }
}

/// The new device: seals its public keys and the author id it writes the
/// account's documents under.
///
/// # Errors
/// [`AddDeviceError::Session`] if the session can't send it.
pub fn send_device_keys(
    session: &mut VerifiedSession,
    keys: &DevicePublicKeys,
    author_id: &[u8; PUBLIC_KEY_BYTES],
) -> Result<Vec<u8>, AddDeviceError> {
    let mut payload = Vec::with_capacity(DEVICE_KEYS_BYTES);
    payload.push(PAYLOAD_VERSION);
    for field in [&keys.signing, &keys.relay, &keys.vault, author_id] {
        payload.extend_from_slice(field);
    }
    Ok(session.seal(FrameKind::DeviceKeys, &payload)?)
}

/// The trusted device: opens the new device's keys. The endpoint id is the
/// session's peer, not anything in the frame.
///
/// # Errors
/// [`AddDeviceError::Session`] if the session refuses the frame (a frame of
/// another kind included), [`AddDeviceError::Malformed`] if its payload
/// isn't a device's keys. The keys themselves are checked when they are
/// enrolled ([`send_bundle`]). A frame of the right kind with a malformed
/// payload leaves the session open: the peer still proved it holds the
/// session's key, and a client that won't hear it again drops the session.
pub fn open_device_keys(
    session: &mut VerifiedSession,
    sender: EndpointId,
    frame: &[u8],
) -> Result<NewDevice, AddDeviceError> {
    let payload = session.open(sender, FrameKind::DeviceKeys, frame)?;
    let (&version, fields) = payload.split_first().ok_or(AddDeviceError::Malformed)?;
    if version != PAYLOAD_VERSION {
        return Err(AddDeviceError::Malformed);
    }
    let (fields, []) = fields.as_chunks::<PUBLIC_KEY_BYTES>() else {
        return Err(AddDeviceError::Malformed);
    };
    let &[signing, relay, vault, author_id] = fields else {
        return Err(AddDeviceError::Malformed);
    };
    Ok(NewDevice {
        keys: DevicePublicKeys {
            signing,
            relay,
            vault,
        },
        author_id,
        endpoint_id: session.peer_endpoint_id(),
    })
}

/// The trusted device: enrols `new_device` into `account` and seals the
/// bundle for it, carrying the account's keys, the fleet key, the
/// enrolment and the fleet document's write ticket. Returns the enrolment,
/// for the caller to write into the fleet document, and the frame.
///
/// `new_device` must have been opened from this session's peer: the bundle
/// goes only to the endpoint that sent the keys.
///
/// # Errors
/// [`AddDeviceError::UnusableKeys`] if the new device's keys can't be
/// enrolled, [`AddDeviceError::InvalidTicket`] for a ticket a bundle can't
/// carry (nothing is sealed in either case), and [`AddDeviceError::Session`]
/// if the session can't send it.
pub fn send_bundle(
    session: &mut VerifiedSession,
    account: &AccountKeys,
    fleet_key: &FleetKey,
    fleet_ticket: &[u8],
    new_device: NewDevice,
) -> Result<(DeviceEnrolment, Vec<u8>), AddDeviceError> {
    if new_device.endpoint_id != session.peer_endpoint_id() {
        return Err(AddDeviceError::Session(SessionError::WrongSender));
    }
    if !is_ticket(fleet_ticket) {
        return Err(AddDeviceError::InvalidTicket);
    }
    let enrolment = DeviceEnrolment::sign(
        account,
        new_device.keys,
        new_device.endpoint_id,
        new_device.author_id,
    )
    .map_err(|_| AddDeviceError::UnusableKeys)?;
    let account_stored = account.to_stored();
    let fleet_stored = fleet_key.to_stored();
    let mut payload = Zeroizing::new(Vec::with_capacity(BUNDLE_FIXED_BYTES + fleet_ticket.len()));
    payload.push(PAYLOAD_VERSION);
    payload.extend_from_slice(&account_stored);
    payload.extend_from_slice(&fleet_stored);
    payload.extend_from_slice(&enrolment.to_bytes());
    payload.extend_from_slice(fleet_ticket);
    debug_assert_eq!(payload.len(), BUNDLE_FIXED_BYTES + fleet_ticket.len());
    let frame = session.seal(FrameKind::Bundle, &payload)?;
    Ok((enrolment, frame))
}

/// The new device: opens the bundle and checks it against `this_device`.
///
/// # Errors
/// [`AddDeviceError::Session`] if the session refuses the frame (a frame of
/// another kind included); [`AddDeviceError::Malformed`] if its payload
/// isn't a bundle; [`AddDeviceError::NotSignedByAccount`] if the enrolment
/// isn't the bundle account's; [`AddDeviceError::UnusableKeys`] if it names
/// a key that can't be used; [`AddDeviceError::NotThisDevice`] if it is of
/// some other device. As with [`open_device_keys`], a bundle refused for
/// what it carries leaves the session open, for the client to drop.
pub fn open_bundle(
    session: &mut VerifiedSession,
    sender: EndpointId,
    frame: &[u8],
    this_device: &ThisDevice,
) -> Result<PairingBundle, AddDeviceError> {
    let payload = session.open(sender, FrameKind::Bundle, frame)?;
    read_bundle(&payload, this_device)
}

/// Parses and checks a bundle's payload. Public for the fuzz target, which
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
    let (enrolment, fleet_ticket) = rest
        .split_at_checked(ENROLMENT_BYTES)
        .ok_or(AddDeviceError::Malformed)?;
    if !is_ticket(fleet_ticket) {
        return Err(AddDeviceError::Malformed);
    }
    let account = AccountKeys::from_stored(account).map_err(|_| AddDeviceError::Malformed)?;
    let fleet_key = FleetKey::from_stored(fleet_key).map_err(|_| AddDeviceError::Malformed)?;
    let enrolment =
        DeviceEnrolment::open(enrolment, &account.identity_public_key()).map_err(|error| {
            match error {
                EnrolmentError::Malformed => AddDeviceError::Malformed,
                EnrolmentError::NotSignedByAccount => AddDeviceError::NotSignedByAccount,
                EnrolmentError::UnusableKey => AddDeviceError::UnusableKeys,
            }
        })?;
    if enrolment.device_keys() != this_device.keys
        || enrolment.endpoint_id() != this_device.endpoint_id
        || enrolment.author_id() != this_device.author_id
    {
        return Err(AddDeviceError::NotThisDevice);
    }
    Ok(PairingBundle {
        account,
        fleet_key,
        enrolment,
        fleet_ticket: Zeroizing::new(fleet_ticket.to_vec()),
    })
}

/// Whether `ticket` is something a bundle carries: one to
/// [`MAX_FLEET_TICKET_BYTES`] bytes of printable ASCII, as document tickets
/// are written.
fn is_ticket(ticket: &[u8]) -> bool {
    (1..=MAX_FLEET_TICKET_BYTES).contains(&ticket.len()) && ticket.iter().all(u8::is_ascii_graphic)
}

#[cfg(test)]
mod tests;
