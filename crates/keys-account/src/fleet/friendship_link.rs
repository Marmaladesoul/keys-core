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
//! The account identity key signs it. Of several links for one Person, the
//! highest epoch counts: a friendship moves to a new document, at the next
//! epoch, when an account removes a device. A link for a Person the account
//! has removed counts for nothing and isn't kept.
//!
//! **The signature doesn't say which device wrote it.** A device removed
//! from the account still has the identity key, and can write to the fleet
//! document until that is replaced too: until then it can sign a link to a
//! document of its own, at an epoch no honest one passes, and later fleet
//! documents carry it. What it gains is a place where nothing of the other
//! account's counts, which signs its records for the document, the key and
//! the epoch together: a friendship cut off, and never one that shows what
//! the other account didn't say there. So a device keeps to the place it
//! knows by more than this signature (it ran the verification, or holds the
//! friendship already), and follows a link only for a friendship it doesn't
//! have yet. Removing the Person ends a link that was led astray.
//!
//! The byte form is `person ‖ friendship ‖ epoch ‖ document ‖ key ‖ ticket ‖
//! signature`, the ticket with its length, and the signature covers all of
//! it.

use crate::signature::Signature;
use keys_pairing::keys::{SIGNATURE_BYTES, SIGNING_PUBLIC_KEY_BYTES};
use keys_pairing::{AccountKeys, SignedStatement};

use super::people::{PERSON_ID_BYTES, PersonId};
use super::record::{Reader, RecordError};
#[cfg(doc)]
use crate::friendship::MAX_FRIENDSHIP_TICKET_BYTES;
use crate::friendship::{FriendshipPlace, MAX_PLACE_BYTES};
use zeroize::Zeroizing;

/// The version of the fields the account identity key signs in a link.
const LINK_FIELDS_VERSION: u8 = 1;
/// The longest link.
pub(super) const MAX_LINK_BYTES: usize = PERSON_ID_BYTES + MAX_PLACE_BYTES + SIGNATURE_BYTES;

/// The account's link from a Person to their friendship's document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FriendshipLink {
    person_id: PersonId,
    place: FriendshipPlace,
    signature: Signature,
}

impl FriendshipLink {
    /// The account's link from the Person `person_id` to `place`.
    ///
    /// # Errors
    /// [`RecordError::Invalid`] if the ticket isn't a document ticket of one
    /// to [`MAX_FRIENDSHIP_TICKET_BYTES`] bytes.
    pub fn sign(
        account: &AccountKeys,
        person_id: &PersonId,
        place: FriendshipPlace,
    ) -> Result<Self, RecordError> {
        let signature = account.sign_statement(
            SignedStatement::FriendshipLink,
            &[&[LINK_FIELDS_VERSION], person_id, &place_bytes(&place)?],
        );
        Ok(Self {
            person_id: *person_id,
            place,
            signature: signature.into(),
        })
    }

    #[must_use]
    pub fn person_id(&self) -> PersonId {
        self.person_id
    }

    #[must_use]
    pub fn place(&self) -> &FriendshipPlace {
        &self.place
    }

    pub(super) fn encode(&self, out: &mut Vec<u8>) -> Result<(), RecordError> {
        // All at once, so no part of the key is left in a block outgrown.
        out.reserve_exact(MAX_LINK_BYTES);
        out.extend_from_slice(&self.person_id);
        self.place.encode(out)?;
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
            signature: reader.array()?.into(),
        };
        reader.finish()?;
        let signed = SignedStatement::FriendshipLink.verify(
            identity,
            &[
                &[LINK_FIELDS_VERSION],
                &link.person_id,
                &place_bytes(&link.place)?,
            ],
            &link.signature,
        );
        if !signed {
            return Err(RecordError::NotAccountSigned);
        }
        Ok(link)
    }
}

/// A place's byte form, which the account signs whole. It has one, so
/// nothing in it is left out or read two ways.
fn place_bytes(place: &FriendshipPlace) -> Result<Zeroizing<Vec<u8>>, RecordError> {
    let mut out = Zeroizing::new(Vec::with_capacity(MAX_PLACE_BYTES));
    place.encode(&mut out)?;
    Ok(out)
}
