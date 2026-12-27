//! The account's link to a friendship: the document it shares with one of
//! its People, and the pairwise key to it.
//!
//! Written once a verification has pinned the Person and the friendship's
//! document exists ([`crate::friendship`]). It is what lets every device of
//! the account, not only the one that ran the verification, read the
//! friendship and serve it, a locked one included: it is sealed under the
//! fleet key like every fleet record, so whoever reads the fleet document
//! can read each friendship's.
//!
//! The account identity key signs it, and so does the device that took the
//! friendship up. **A link counts while the device that made it is in the
//! account** ([`super::read`]). A device writes one of its own only while no
//! link of a current device counts, so a friendship usually has one.
//!
//! Of several links that count for one Person, the highest epoch does: a
//! friendship moves to a new document, at the next epoch, when an account
//! removes a device. A link for a Person the account has removed counts for
//! nothing and isn't kept.
//!
//! **What a link leads to is a device's word.** A device in the account can
//! link a document of its own, at an epoch no honest one passes. What it
//! gains is a place where nothing of the other account's counts, which signs
//! its records for the document, the key and the epoch together: a friendship
//! cut off, and never one that shows what the other account didn't say there.
//! So a device keeps to the place it knows by more than this (it ran the
//! verification, or holds the friendship already), and follows a link only
//! for a friendship it doesn't have yet. Removing the Person ends a link that
//! was led astray.
//!
//! The byte form is `person ‖ friendship ‖ epoch ‖ document ‖ key ‖ ticket ‖
//! device ‖ device's signature ‖ account's signature`, the ticket with its
//! length. The account's signature covers all the rest.

use crate::DeviceEnrolment;
use crate::signature::Signature;
use keys_pairing::hybrid::KEY_ID_BYTES;
use keys_pairing::keys::{RECOVERY_PUBLIC_KEY_BYTES, SIGNATURE_BYTES, SIGNING_PUBLIC_KEY_BYTES};
use keys_pairing::{AccountKeys, DeviceStatement, DeviceSyncKeys, SignedStatement};

use super::people::{PERSON_ID_BYTES, PersonId};
use super::record::{DeviceId, Reader, RecordError};
#[cfg(doc)]
use crate::friendship::MAX_FRIENDSHIP_TICKET_BYTES;
use crate::friendship::{FriendshipPlace, MAX_PLACE_BYTES};
use zeroize::Zeroizing;

/// The version of the fields the account identity key signs in a link.
/// Earlier versions aren't read.
const LINK_FIELDS_VERSION: u8 = 2;
/// The version of the fields the device signs in a link.
const LINKER_FIELDS_VERSION: u8 = 1;
/// The longest link.
pub(super) const MAX_LINK_BYTES: usize =
    PERSON_ID_BYTES + MAX_PLACE_BYTES + KEY_ID_BYTES + 2 * SIGNATURE_BYTES;

/// A device's link from a Person to their friendship's document, which the
/// account signed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FriendshipLink {
    person_id: PersonId,
    place: FriendshipPlace,
    linked_by: DeviceId,
    /// That device's signature, over the account's recovery key, the Person
    /// and the place.
    linker_signature: Signature,
    signature: Signature,
}

impl FriendshipLink {
    /// The link from the Person `person_id` to `place`, by the device with
    /// keys `device`, for the account.
    ///
    /// # Errors
    /// [`RecordError::Invalid`] if the ticket isn't a document ticket of one
    /// to [`MAX_FRIENDSHIP_TICKET_BYTES`] bytes.
    pub fn sign(
        account: &AccountKeys,
        device: &DeviceSyncKeys,
        person_id: &PersonId,
        place: FriendshipPlace,
    ) -> Result<Self, RecordError> {
        let linker_signature = device.sign_statement(
            DeviceStatement::FriendshipLinked,
            &[
                &[LINKER_FIELDS_VERSION],
                &account.public_keys().recovery,
                person_id,
                &place_bytes(&place)?,
            ],
        );
        Self {
            person_id: *person_id,
            place,
            linked_by: device.device_id(),
            linker_signature: linker_signature.into(),
            signature: [0; SIGNATURE_BYTES].into(),
        }
        .signed_again(account)
    }

    /// The same link, signed by the account with its keys `account`: see
    /// [`super::PersonPin`]'s.
    ///
    /// # Errors
    /// As [`Self::sign`].
    pub(super) fn signed_again(mut self, account: &AccountKeys) -> Result<Self, RecordError> {
        self.signature = account
            .sign_statement(
                SignedStatement::FriendshipLink,
                &[&[LINK_FIELDS_VERSION], &self.body()?],
            )
            .into();
        Ok(self)
    }

    #[must_use]
    pub fn person_id(&self) -> PersonId {
        self.person_id
    }

    #[must_use]
    pub fn place(&self) -> &FriendshipPlace {
        &self.place
    }

    /// The device that made it.
    #[must_use]
    pub fn linked_by(&self) -> DeviceId {
        self.linked_by
    }

    /// Whether `linker`, the enrolment of the device it names, signed it for
    /// the account with recovery key `recovery`.
    pub(super) fn is_word_of(
        &self,
        linker: &DeviceEnrolment,
        recovery: &[u8; RECOVERY_PUBLIC_KEY_BYTES],
    ) -> bool {
        linker.device_id() == self.linked_by
            && place_bytes(&self.place).is_ok_and(|place| {
                DeviceStatement::FriendshipLinked.verify(
                    &linker.signing_key(),
                    &[&[LINKER_FIELDS_VERSION], recovery, &self.person_id, &place],
                    &self.linker_signature,
                )
            })
    }

    /// The byte form but for the account's signature, which is over it.
    fn body(&self) -> Result<Zeroizing<Vec<u8>>, RecordError> {
        // All at once, so no part of the key is left in a block outgrown.
        let mut out = Zeroizing::new(Vec::with_capacity(MAX_LINK_BYTES));
        out.extend_from_slice(&self.person_id);
        self.place.encode(&mut out)?;
        out.extend_from_slice(self.linked_by.as_bytes());
        out.extend_from_slice(self.linker_signature.as_slice());
        Ok(out)
    }

    pub(super) fn encode(&self, out: &mut Vec<u8>) -> Result<(), RecordError> {
        out.reserve_exact(MAX_LINK_BYTES);
        out.extend_from_slice(&self.body()?);
        out.extend_from_slice(self.signature.as_slice());
        Ok(())
    }

    pub(super) fn decode(
        reader: &mut Reader<'_>,
        identity: &[u8; SIGNING_PUBLIC_KEY_BYTES],
    ) -> Result<Self, RecordError> {
        let link = Self {
            person_id: reader.array()?,
            place: FriendshipPlace::decode(reader)?,
            linked_by: reader.device_id()?,
            linker_signature: reader.array()?.into(),
            signature: reader.array()?.into(),
        };
        reader.finish()?;
        let signed = SignedStatement::FriendshipLink.verify(
            identity,
            &[&[LINK_FIELDS_VERSION], &link.body()?],
            &link.signature,
        );
        if !signed {
            return Err(RecordError::NotAccountSigned);
        }
        Ok(link)
    }
}

/// A place's byte form, which the device signs whole. It has one, so
/// nothing in it is left out or read two ways.
fn place_bytes(place: &FriendshipPlace) -> Result<Zeroizing<Vec<u8>>, RecordError> {
    let mut out = Zeroizing::new(Vec::with_capacity(MAX_PLACE_BYTES));
    place.encode(&mut out)?;
    Ok(out)
}
