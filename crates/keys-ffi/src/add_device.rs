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
//! - Trusted device, displaying: [`PairingSession::open_other_device`],
//!   which says what is at the other end. Typing (the direction flipped):
//!   [`PairingSession::send_opening`] first. Then, for a new device,
//!   [`PairingSession::send_bundle`]; for one already in the account,
//!   [`PairingSession::send_this_device`] and, where it hasn't said which
//!   device it is yet, [`PairingSession::open_this_device`]. A client whose
//!   user asked only to check a device must refuse a new one and drop the
//!   session.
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
//! Every way through, each side ends with the other's device id, from that
//! device itself: the new device's enrolment, the bundle's `added_by`, or
//! what a check gives. A client that seals to a device by its id
//! (KNOWN-SECURITY-LIMITATIONS section 5, "Whom to seal to") takes it from
//! here, never from the fleet's list.
//!
//! **Secrets that cross the seam:** the fleet ticket, both ways (it is the
//! fleet document's write secret). The account and fleet keys stay objects.

// uniffi exports take owned arguments.
#![allow(clippy::needless_pass_by_value)]

use std::sync::Arc;

use keys_account::add_device as ad;
use keys_pairing as kp;
use keys_pairing::keys::SIGNING_PUBLIC_KEY_BYTES;
use zeroize::Zeroizing;

use crate::account::DeviceSyncKeys;
use crate::backup::BackupKey;
use crate::fleet::FleetKey;
use crate::pairing::{
    PairingAccountKeys, PairingDeviceKeys, PairingDevicePublicKeys, PairingFfiError,
    PairingSession, key32,
};
use crate::removal::own_enrolment;

impl From<ad::AddDeviceError> for PairingFfiError {
    fn from(error: ad::AddDeviceError) -> Self {
        match error {
            ad::AddDeviceError::Session(error) => error.into(),
            ad::AddDeviceError::Malformed => Self::AddDeviceMalformed,
            ad::AddDeviceError::UnusableKeys => Self::AddDeviceUnusableKeys,
            ad::AddDeviceError::NotSignedByAccount => Self::AddDeviceNotSignedByAccount,
            ad::AddDeviceError::NotSignedByDevice => Self::AddDeviceNotSignedByDevice,
            ad::AddDeviceError::NotThisDevice => Self::AddDeviceNotThisDevice,
            ad::AddDeviceError::NotTheOtherDevice => Self::AddDeviceNotTheOtherDevice,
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

fn identity_key(key: &[u8]) -> Result<[u8; SIGNING_PUBLIC_KEY_BYTES], PairingFfiError> {
    key.try_into()
        .map_err(|_| PairingFfiError::InvalidKeyLength)
}

/// A new device's keys as the trusted device opened them, with the endpoint
/// id the pairing ran with. Only [`PairingSession::open_other_device`] makes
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

/// What a device already in the account finds at the other end.
#[derive(uniffi::Enum)]
pub enum PairingOtherDevice {
    /// A new device: add it with [`PairingSession::send_bundle`].
    New { device: Arc<PairingNewDevice> },
    /// A device that says it is in an account too, not yet which: answer
    /// with [`PairingSession::send_this_device`], then
    /// [`PairingSession::open_this_device`].
    AlreadyIn,
    /// Another device of this account, by its id. It waits to be told the
    /// same: answer with [`PairingSession::send_this_device`].
    Checked { device_id: Vec<u8> },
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
    /// The id of the device that sent the bundle, which it showed over this
    /// pairing is its own.
    pub added_by: Vec<u8>,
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

    /// A device already in the account whose identity key is
    /// `account_identity`, as it keeps it (never as a fleet read gives it):
    /// opens the first frame the other device sends, and says what it is. A new device's keys are signed by it, over the
    /// endpoint this pairing ran with.
    ///
    /// # Errors
    /// [`PairingFfiError::InvalidKeyLength`] for a malformed `sender` or
    /// `account_identity`; the session's refusal of the frame
    /// ([`PairingFfiError::SessionUnexpectedFrame`] if the other side sent
    /// something else); [`PairingFfiError::AddDeviceMalformed`] if it isn't
    /// what its kind says; [`PairingFfiError::AddDeviceUnusableKeys`] or
    /// [`PairingFfiError::AddDeviceNotSignedByDevice`] for a device's keys
    /// that can't be used, or aren't signed by the device they name, over
    /// this pairing's endpoint; and what [`Self::open_this_device`] says of
    /// a device of an account.
    pub fn open_other_device(
        &self,
        sender: Vec<u8>,
        frame: Vec<u8>,
        account_identity: Vec<u8>,
    ) -> Result<PairingOtherDevice, PairingFfiError> {
        let identity = identity_key(&account_identity)?;
        let other = ad::open_other_device(&mut self.lock(), key32(&sender)?, &frame, &identity)?;
        Ok(match other {
            ad::OtherDevice::New(inner) => PairingOtherDevice::New {
                device: Arc::new(PairingNewDevice { inner: *inner }),
            },
            ad::OtherDevice::AlreadyIn => PairingOtherDevice::AlreadyIn,
            ad::OtherDevice::Checked(id) => PairingOtherDevice::Checked {
                device_id: id.as_bytes().to_vec(),
            },
        })
    }

    /// A device already in the account, to another that is: which device
    /// this is, as `enrolment`, the enrolment it keeps of itself, says.
    /// `me` is this device's keys.
    ///
    /// # Errors
    /// [`PairingFfiError::InvalidKeyLength`] for a malformed
    /// `account_identity`; [`PairingFfiError::AddDeviceNotThisDevice`] if
    /// `enrolment` isn't this device's under that account; the session's
    /// refusal to send.
    pub fn send_this_device(
        &self,
        me: Arc<DeviceSyncKeys>,
        enrolment: Vec<u8>,
        account_identity: Vec<u8>,
    ) -> Result<Vec<u8>, PairingFfiError> {
        let identity = identity_key(&account_identity)?;
        let own = own_enrolment(&enrolment, &identity, &me.inner.device_id())
            .map_err(|_| PairingFfiError::AddDeviceNotThisDevice)?;
        Ok(ad::send_this_device(&mut self.lock(), &own)?)
    }

    /// A device already in the account, once it has answered
    /// [`PairingOtherDevice::AlreadyIn`]: the id of the other device.
    /// `account_identity` is as for [`Self::open_other_device`].
    ///
    /// # Errors
    /// [`PairingFfiError::InvalidKeyLength`] for a malformed `sender` or
    /// `account_identity`; the session's refusal of the frame;
    /// [`PairingFfiError::AddDeviceNotSignedByAccount`] if the other device
    /// is of another account, or if the account's keys have been replaced and
    /// only one of the two devices has the new ones (so don't tell the user
    /// it is someone else's);
    /// [`PairingFfiError::AddDeviceNotTheOtherDevice`] if it sent the
    /// enrolment of a device at another endpoint;
    /// [`PairingFfiError::AddDeviceMalformed`],
    /// [`PairingFfiError::AddDeviceNotSignedByDevice`] or
    /// [`PairingFfiError::AddDeviceUnusableKeys`] for one that doesn't check
    /// out.
    pub fn open_this_device(
        &self,
        sender: Vec<u8>,
        frame: Vec<u8>,
        account_identity: Vec<u8>,
    ) -> Result<Vec<u8>, PairingFfiError> {
        let identity = identity_key(&account_identity)?;
        let id = ad::open_this_device(&mut self.lock(), key32(&sender)?, &frame, &identity)?;
        Ok(id.as_bytes().to_vec())
    }

    /// Trusted device: enrols `new_device` into `account` and seals the
    /// bundle, with the fleet key, the fleet document's write ticket, the
    /// account's backup key, if it has one set up, and `my_enrolment`, the
    /// enrolment this device keeps of itself, which tells the new device
    /// which one added it. `me` is this device's keys.
    ///
    /// # Errors
    /// [`PairingFfiError::AddDeviceUnusableKeys`] if the new device's keys
    /// can't be enrolled; [`PairingFfiError::AddDeviceInvalidTicket`] for a
    /// ticket a bundle can't carry;
    /// [`PairingFfiError::AddDeviceBackupKeyNotVouched`] for a backup key
    /// that isn't this account's;
    /// [`PairingFfiError::AddDeviceNotThisDevice`] if `my_enrolment` isn't
    /// this device's under this account;
    /// [`PairingFfiError::SessionWrongSender`] if `new_device` was opened
    /// from an endpoint other than this session's peer; the session's
    /// refusal to send.
    #[allow(clippy::too_many_arguments)]
    pub fn send_bundle(
        &self,
        account: Arc<PairingAccountKeys>,
        fleet_key: Arc<FleetKey>,
        fleet_ticket: String,
        backup_key: Option<Arc<BackupKey>>,
        me: Arc<DeviceSyncKeys>,
        my_enrolment: Vec<u8>,
        new_device: Arc<PairingNewDevice>,
    ) -> Result<PairingBundleSent, PairingFfiError> {
        let own = own_enrolment(
            &my_enrolment,
            &account.inner.identity_public_key(),
            &me.inner.device_id(),
        )
        .map_err(|_| PairingFfiError::AddDeviceNotThisDevice)?;
        let fleet_ticket = Zeroizing::new(fleet_ticket);
        let (enrolment, frame) = ad::send_bundle(
            &mut self.lock(),
            &account.inner,
            fleet_key.inner(),
            fleet_ticket.as_bytes(),
            backup_key.as_deref().map(BackupKey::inner),
            &own,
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
    /// [`PairingFfiError::InvalidKeyLength`] for a key or id of the wrong
    /// length; the session's refusal of the frame
    /// ([`PairingFfiError::SessionUnexpectedFrame`] if the other side sent
    /// something else: it is not the device already in the account);
    /// [`PairingFfiError::AddDeviceMalformed`],
    /// [`PairingFfiError::AddDeviceNotSignedByAccount`],
    /// [`PairingFfiError::AddDeviceNotSignedByDevice`],
    /// [`PairingFfiError::AddDeviceUnusableKeys`],
    /// [`PairingFfiError::AddDeviceNotThisDevice`],
    /// [`PairingFfiError::AddDeviceNotTheOtherDevice`] or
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
            added_by: bundle.added_by.as_bytes().to_vec(),
            fleet_ticket,
            backup_key: bundle.backup_key.map(BackupKey::wrap),
        })
    }
}
