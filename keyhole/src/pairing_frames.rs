//! What a verified session carries in keyhole's pairing runs, by kind: a
//! device pairing's Add Device frames (the new device's keys to the device
//! already in the account, the bundle back), or a Person pairing's
//! friendship and profile frames. Each side opens only the kind its part
//! expects.
//!
//! The device frames here run with a throwaway account and fleet key and
//! the payload text standing in for the fleet ticket; `account-pair-*`
//! drives the same frames with a real account and fleet document.

use std::cell::RefCell;
use std::sync::Arc;

use anyhow::Result;
use keys_ffi::{
    DeviceSyncKeys, FleetKey, PairingAccountKeys, PairingDeviceKeys, PairingFfiError,
    PairingKindFfi, PairingNewDevice, PairingOtherDevice, PairingPayloadKind, PairingSession,
    generate_pairing_account,
};

/// What [`sends`] seals into a Person session's probe frame: any profile
/// will do, since the frame is never opened.
const PROBE_PROFILE: &[u8] = b"probe";

/// Whether `session` will send a frame of its kind now. It sends one if it
/// will, so ask only where it shouldn't.
pub(crate) fn sends(session: &PairingSession) -> bool {
    match session.kind() {
        PairingKindFfi::Device => session.send_opening().is_ok(),
        PairingKindFfi::Person => session
            .seal(PairingPayloadKind::Profile, PROBE_PROFILE.to_vec())
            .is_ok(),
    }
}

/// The parts of a device pairing's frames that aren't the session's.
struct DeviceParts {
    new_device: Arc<PairingDeviceKeys>,
    author: Vec<u8>,
    account: Arc<PairingAccountKeys>,
    /// The device already in the account: its keys and its enrolment.
    trusted: Arc<DeviceSyncKeys>,
    enrolment: Vec<u8>,
    fleet_key: Arc<FleetKey>,
    /// The new device's keys, once the trusted device has opened them.
    opened: RefCell<Option<Arc<PairingNewDevice>>>,
}

/// One pairing's frames, from the typing side to the displaying side and
/// back. For a device pairing the displaying side is the device already in
/// the account and the typing side the new device.
pub(crate) struct Frames(Option<DeviceParts>);

/// An author id for a device made here. It is an Ed25519 key: a fresh signing
/// key's Ed25519 half is one that is no device's.
fn fresh_author() -> Result<Vec<u8>> {
    let signing = PairingDeviceKeys::generate()?.public_keys().signing;
    let signing = signing.try_into().expect("a signing key's length");
    Ok(keys_pairing::keys::ed25519_half(&signing).to_vec())
}

impl Frames {
    /// `display_endpoint` is the endpoint the displaying side pairs from.
    pub(crate) fn of(kind: PairingKindFfi, display_endpoint: Vec<u8>) -> Result<Self> {
        Ok(Self(match kind {
            PairingKindFfi::Person => None,
            PairingKindFfi::Device => {
                let account = generate_pairing_account()?.keys;
                let trusted = PairingDeviceKeys::generate()?;
                Some(DeviceParts {
                    new_device: PairingDeviceKeys::generate()?,
                    author: fresh_author()?,
                    trusted: DeviceSyncKeys::from_stored(trusted.sync_stored_form())?,
                    enrolment: account.enrol_device(trusted, display_endpoint, fresh_author()?)?,
                    account,
                    fleet_key: FleetKey::generate()?,
                    opened: RefCell::new(None),
                })
            }
        }))
    }

    /// The typing side's frame; `own_endpoint` is the endpoint it paired
    /// from.
    pub(crate) fn to_display(
        &self,
        typing: &PairingSession,
        own_endpoint: Vec<u8>,
        payload: &str,
    ) -> Result<Vec<u8>, PairingFfiError> {
        match &self.0 {
            Some(parts) => typing.send_device_keys(
                parts.new_device.clone(),
                own_endpoint,
                parts.author.clone(),
            ),
            None => typing.seal(PairingPayloadKind::Friendship, payload.as_bytes().to_vec()),
        }
    }

    /// The displaying side opens the typing side's frame: whether it holds
    /// what was sent.
    pub(crate) fn open_at_display(
        &self,
        display: &PairingSession,
        sender: Vec<u8>,
        frame: Vec<u8>,
        payload: &str,
    ) -> Result<bool, PairingFfiError> {
        match &self.0 {
            Some(parts) => {
                let identity = parts.account.public_keys().identity;
                let PairingOtherDevice::New { device: opened } =
                    display.open_other_device(sender, frame, identity)?
                else {
                    return Ok(false);
                };
                let matches = opened.public_keys() == parts.new_device.public_keys()
                    && opened.author_id() == parts.author;
                parts.opened.replace(Some(opened));
                Ok(matches)
            }
            None => {
                Ok(display.open(sender, PairingPayloadKind::Friendship, frame)?
                    == payload.as_bytes())
            }
        }
    }

    /// The displaying side's answer: for a device pairing, the bundle, with
    /// `payload` as its fleet ticket.
    pub(crate) fn to_type(
        &self,
        display: &PairingSession,
        payload: &str,
    ) -> Result<Vec<u8>, PairingFfiError> {
        match &self.0 {
            Some(parts) => {
                let opened = parts
                    .opened
                    .borrow()
                    .clone()
                    .ok_or(PairingFfiError::WrongState)?;
                Ok(display
                    .send_bundle(
                        parts.account.clone(),
                        parts.fleet_key.clone(),
                        payload.to_owned(),
                        None,
                        parts.trusted.clone(),
                        parts.enrolment.clone(),
                        opened,
                    )?
                    .frame)
            }
            None => display.seal(PairingPayloadKind::Profile, payload.as_bytes().to_vec()),
        }
    }

    /// The typing side opens the answer; `own_endpoint` is the endpoint it
    /// paired from. Whether it holds what was sent.
    pub(crate) fn open_at_type(
        &self,
        typing: &PairingSession,
        sender: Vec<u8>,
        frame: Vec<u8>,
        own_endpoint: Vec<u8>,
        payload: &str,
    ) -> Result<bool, PairingFfiError> {
        match &self.0 {
            Some(parts) => {
                let bundle = typing.open_bundle(
                    sender,
                    frame,
                    parts.new_device.public_keys(),
                    own_endpoint,
                    parts.author.clone(),
                )?;
                Ok(bundle.fleet_ticket == payload
                    && bundle.account.public_keys() == parts.account.public_keys())
            }
            None => {
                Ok(typing.open(sender, PairingPayloadKind::Profile, frame)? == payload.as_bytes())
            }
        }
    }
}
