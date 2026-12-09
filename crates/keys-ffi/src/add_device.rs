//! Add Device across the FFI: the typed frames of a device pairing's
//! verified session ([`keys_account::add_device`]), as methods on
//! [`PairingSession`].
//!
//! A device pairing's session carries only these frames: there is no way to
//! seal or open a device pairing's frame here except through them, so the
//! device already in the account (the trusted device) enrols only a frame
//! that parsed as a new device's keys, and a new device installs only one
//! that parsed as a bundle. The exchange doesn't say which side is which;
//! the client does, by which of these it calls.
//!
//! The order, on the client's side:
//! - Trusted device, displaying: [`PairingSession::open_device_keys`], then
//!   [`PairingSession::send_bundle`]. Typing (the direction flipped):
//!   [`PairingSession::send_opening`] first.
//! - New device, typing: [`PairingSession::send_device_keys`], then
//!   [`PairingSession::open_bundle`]. Displaying:
//!   [`PairingSession::open_opening`] first.
//!
//! Then the trusted device writes the enrolment `send_bundle` returns into
//! the fleet document, and the new device stores the bundle's account keys
//! (behind Keys' unlock) and fleet key (readable after first unlock), joins
//! the fleet document with its ticket, and writes the same enrolment as its
//! first record.
//!
//! **Secrets that cross the seam:** the fleet ticket, both ways (it is the
//! fleet document's write secret). The account and fleet keys stay objects.

// uniffi exports take owned arguments.
#![allow(clippy::needless_pass_by_value)]

use std::sync::Arc;

use keys_account::add_device as ad;
use keys_pairing as kp;
use zeroize::Zeroizing;

use crate::backup::BackupKey;
use crate::fleet::FleetKey;
use crate::pairing::{
    PairingAccountKeys, PairingDeviceKeys, PairingDevicePublicKeys, PairingFfiError,
    PairingSession, key32,
};

impl From<ad::AddDeviceError> for PairingFfiError {
    fn from(error: ad::AddDeviceError) -> Self {
        match error {
            ad::AddDeviceError::Session(error) => error.into(),
            ad::AddDeviceError::Malformed => Self::AddDeviceMalformed,
            ad::AddDeviceError::UnusableKeys => Self::AddDeviceUnusableKeys,
            ad::AddDeviceError::NotSignedByAccount => Self::AddDeviceNotSignedByAccount,
            ad::AddDeviceError::NotSignedByDevice => Self::AddDeviceNotSignedByDevice,
            ad::AddDeviceError::NotThisDevice => Self::AddDeviceNotThisDevice,
            ad::AddDeviceError::InvalidTicket => Self::AddDeviceInvalidTicket,
            ad::AddDeviceError::BackupKeyNotVouched => Self::AddDeviceBackupKeyNotVouched,
        }
    }
}

fn device_keys(keys: &PairingDevicePublicKeys) -> Result<kp::DevicePublicKeys, PairingFfiError> {
    keys.to_core(
        || PairingFfiError::InvalidKeyLength,
        || PairingFfiError::AddDeviceUnusableKeys,
    )
}

/// A new device's keys as the trusted device opened them, with the endpoint
/// id the pairing ran with. Only [`PairingSession::open_device_keys`] makes
/// one, and only [`PairingSession::send_bundle`] enrols it.
#[derive(uniffi::Object)]
pub struct PairingNewDevice {
    inner: ad::NewDevice,
}

#[uniffi::export]
impl PairingNewDevice {
    #[must_use]
    pub fn public_keys(&self) -> PairingDevicePublicKeys {
        self.inner.keys().into()
    }

    #[must_use]
    pub fn author_id(&self) -> Vec<u8> {
        self.inner.author_id().to_vec()
    }

    #[must_use]
    pub fn endpoint_id(&self) -> Vec<u8> {
        self.inner.endpoint_id().to_vec()
    }
}

/// What the trusted device sends: the bundle's frame, and the new device's
/// enrolment to write into the fleet document.
#[derive(uniffi::Record)]
pub struct PairingBundleSent {
    pub frame: Vec<u8>,
    pub enrolment: Vec<u8>,
}

/// A bundle the new device has checked.
#[derive(uniffi::Record)]
pub struct PairingBundleReceived {
    /// The account's keys: store behind Keys' unlock.
    pub account: Arc<PairingAccountKeys>,
    /// The fleet key: store readable after first unlock.
    pub fleet_key: Arc<FleetKey>,
    /// This device's enrolment, checked against the account and this
    /// device: its first record in the fleet document.
    pub enrolment: Vec<u8>,
    /// The fleet document's write ticket, to join it with. A secret: don't
    /// log it.
    pub fleet_ticket: String,
    /// The account's backup key, checked against the account: store it
    /// beside the account's keys. `None` for an account that hasn't set one
    /// up.
    pub backup_key: Option<Arc<BackupKey>>,
}

#[uniffi::export]
impl PairingSession {
    /// Trusted device, typing: the empty opening frame that lets the new
    /// device, displaying, speak.
    ///
    /// # Errors
    /// The session's refusal to send.
    pub fn send_opening(&self) -> Result<Vec<u8>, PairingFfiError> {
        Ok(ad::send_opening(&mut self.lock())?)
    }

    /// New device, displaying: opens the trusted device's opening frame.
    ///
    /// # Errors
    /// [`PairingFfiError::InvalidKeyLength`] for a malformed `sender`; the
    /// session's refusal of the frame ([`PairingFfiError::SessionUnexpectedFrame`]
    /// if the other side sent something else: it is not the device already in
    /// the account); [`PairingFfiError::AddDeviceMalformed`] if it isn't empty.
    pub fn open_opening(&self, sender: Vec<u8>, frame: Vec<u8>) -> Result<(), PairingFfiError> {
        Ok(ad::open_opening(&mut self.lock(), key32(&sender)?, &frame)?)
    }

    /// New device: its public keys, the author id it writes the account's
    /// documents under, and its own signature over them and `endpoint_id`,
    /// the endpoint it is pairing from (the same one it later checks the
    /// bundle against). It must be the endpoint this session runs on: the
    /// trusted device checks the signature against the endpoint it sees, and
    /// refuses any other with [`PairingFfiError::AddDeviceNotSignedByDevice`].
    ///
    /// # Errors
    /// [`PairingFfiError::InvalidKeyLength`] for an id that isn't 32 bytes;
    /// the session's refusal to send.
    pub fn send_device_keys(
        &self,
        device: Arc<PairingDeviceKeys>,
        endpoint_id: Vec<u8>,
        author_id: Vec<u8>,
    ) -> Result<Vec<u8>, PairingFfiError> {
        let endpoint_id = key32(&endpoint_id)?;
        let author_id = key32(&author_id)?;
        Ok(ad::send_device_keys(
            &mut self.lock(),
            &device.inner,
            &endpoint_id,
            &author_id,
        )?)
    }

    /// Trusted device: opens the new device's keys and checks they are
    /// signed by it, over the endpoint this pairing ran with.
    ///
    /// # Errors
    /// [`PairingFfiError::InvalidKeyLength`] for a malformed `sender`; the
    /// session's refusal of the frame ([`PairingFfiError::SessionUnexpectedFrame`]
    /// if the other side sent something else: it is not a new device);
    /// [`PairingFfiError::AddDeviceMalformed`] if it isn't a device's keys;
    /// [`PairingFfiError::AddDeviceNotSignedByDevice`] if they aren't signed
    /// by the device they name, over this pairing's endpoint.
    pub fn open_device_keys(
        &self,
        sender: Vec<u8>,
        frame: Vec<u8>,
    ) -> Result<Arc<PairingNewDevice>, PairingFfiError> {
        let inner = ad::open_device_keys(&mut self.lock(), key32(&sender)?, &frame)?;
        Ok(Arc::new(PairingNewDevice { inner }))
    }

    /// Trusted device: enrols `new_device` into `account` and seals the
    /// bundle, with the fleet key, the fleet document's write ticket and
    /// the account's backup key, if it has one set up.
    ///
    /// # Errors
    /// [`PairingFfiError::AddDeviceUnusableKeys`] if the new device's keys
    /// can't be enrolled; [`PairingFfiError::AddDeviceInvalidTicket`] for a
    /// ticket a bundle can't carry;
    /// [`PairingFfiError::AddDeviceBackupKeyNotVouched`] for a backup key
    /// that isn't this account's; [`PairingFfiError::SessionWrongSender`]
    /// if `new_device` was opened from an endpoint other than this session's
    /// peer; the session's refusal to send.
    pub fn send_bundle(
        &self,
        account: Arc<PairingAccountKeys>,
        fleet_key: Arc<FleetKey>,
        fleet_ticket: String,
        backup_key: Option<Arc<BackupKey>>,
        new_device: Arc<PairingNewDevice>,
    ) -> Result<PairingBundleSent, PairingFfiError> {
        let fleet_ticket = Zeroizing::new(fleet_ticket);
        let (enrolment, frame) = ad::send_bundle(
            &mut self.lock(),
            &account.inner,
            fleet_key.inner(),
            fleet_ticket.as_bytes(),
            backup_key.as_deref().map(BackupKey::inner),
            new_device.inner.clone(),
        )?;
        Ok(PairingBundleSent {
            frame,
            enrolment: enrolment.to_bytes().to_vec(),
        })
    }

    /// New device: opens the bundle and checks it is for this device: its
    /// keys, the endpoint id it paired from and its author id.
    ///
    /// # Errors
    /// [`PairingFfiError::InvalidKeyLength`] for a key or id that isn't 32
    /// bytes; the session's refusal of the frame
    /// ([`PairingFfiError::SessionUnexpectedFrame`] if the other side sent
    /// something else: it is not the device already in the account);
    /// [`PairingFfiError::AddDeviceMalformed`],
    /// [`PairingFfiError::AddDeviceNotSignedByAccount`],
    /// [`PairingFfiError::AddDeviceNotSignedByDevice`],
    /// [`PairingFfiError::AddDeviceUnusableKeys`],
    /// [`PairingFfiError::AddDeviceNotThisDevice`] or
    /// [`PairingFfiError::AddDeviceBackupKeyNotVouched`] for a bundle that
    /// doesn't check out.
    ///
    /// # Panics
    /// Never: a bundle opens only with a ticket of printable ASCII.
    pub fn open_bundle(
        &self,
        sender: Vec<u8>,
        frame: Vec<u8>,
        own_keys: PairingDevicePublicKeys,
        own_endpoint_id: Vec<u8>,
        own_author_id: Vec<u8>,
    ) -> Result<PairingBundleReceived, PairingFfiError> {
        let this_device = ad::ThisDevice {
            keys: device_keys(&own_keys)?,
            endpoint_id: key32(&own_endpoint_id)?,
            author_id: key32(&own_author_id)?,
        };
        let bundle = ad::open_bundle(&mut self.lock(), key32(&sender)?, &frame, &this_device)?;
        let fleet_ticket = String::from_utf8(bundle.fleet_ticket.to_vec())
            .expect("a bundle's ticket is printable ASCII");
        Ok(PairingBundleReceived {
            account: Arc::new(PairingAccountKeys {
                inner: Arc::new(bundle.account),
            }),
            fleet_key: FleetKey::wrap(bundle.fleet_key),
            enrolment: bundle.enrolment.to_bytes().to_vec(),
            fleet_ticket,
            backup_key: bundle.backup_key.map(BackupKey::wrap),
        })
    }
}
