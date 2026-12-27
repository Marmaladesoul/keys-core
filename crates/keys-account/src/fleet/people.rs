//! The People index's records: the account's contacts and the invites that
//! come before them.
//!
//! A Person is one of the account's contacts, named by a [`PersonId`]: a
//! random one while there is only an invite, minted when it is issued or
//! opened, and one made from their keys ([`person_id_of`]) once they are
//! verified. Six records here are about a Person, each in a slot of its own
//! named by that id, split by who may write it:
//!
//! - **The pin** ([`PersonPin`]), made by the account identity key and the
//!   device that ran the verification: the Person's account identity,
//!   recovery and encryption public keys as the verification gave them, when,
//!   and the invite it came of. Verification is a user-present act, so the
//!   account key is to hand. Each device that verified the Person has a pin
//!   of its own, and **a pin counts while the device that made it is in the
//!   account** ([`super::read`]). Any device can copy one into a replacement
//!   document.
//!   **A Person's id is made from their keys**, so every pin of one Person
//!   has the same keys, and other keys are another Person.
//! - **The retirement** ([`PersonRetired`]), made by the account identity
//!   key: the end of a Person who was never verified (an invite cancelled or
//!   declined, or a verification that ended on the dead end). Final: a
//!   Person retired stays retired, so trying again is a new Person.
//! - **The removal** ([`PersonRemoved`]), made by the account identity key:
//!   the end of a verified Person, and of the friendship with them. It
//!   outranks every pin and link of theirs, and is final too: connecting with
//!   them again is a new Person. What a device signed about somebody stays its
//!   word for as long as it is in the account, so **the removal names the
//!   devices whose word it ends**, and goes along to each new document while
//!   any of them remains.
//! - **The name** ([`PersonName`]): the account's own name for them, which
//!   any current device may set; the latest wins. It is never shown to them.
//! - **An issued invite** ([`IssuedInvite`]): an invite this device issued,
//!   and the endpoint that opened it once one has. The issuing device's own
//!   word, since only its invite book hears the knock.
//! - **A received invite** ([`ReceivedInvite`]): someone's invite that this
//!   device opened, and what its knock was told. The opening device's own
//!   word, since the inviter dials the endpoint that knocked.
//!
//! **A Person's connection state is not a field.** It follows from which of
//! these records exist ([`super::read`]): removed is gone; otherwise pinned
//! is connected, or to be verified again if no pin of theirs counts, whatever
//! else is there; retired is gone; an issued invite
//! some endpoint opened is awaiting verification, one nobody has is invited; a received invite is
//! "they invited". So no state can be written that the records don't
//! support.
//!
//! **Nothing in an invite is verified**, before or after the pairing
//! ([`keys_pairing::invite`]). A received invite's name and account id
//! were chosen by whoever made it: show them as a claim.

use std::collections::BTreeSet;

use crate::DeviceEnrolment;
use crate::signature::Signature;
use keys_pairing::address::{MAX_DISPLAY_NAME_BYTES, MAX_RELAY_URL_BYTES};
use keys_pairing::hybrid::{KEM_PUBLIC_BYTES, KEY_ID_BYTES, KemPublic, KeyId, KeyRole};
use keys_pairing::invite::{INVITE_ID_BYTES, InviteRecord};
use keys_pairing::keys::{
    PUBLIC_KEY_BYTES, RECOVERY_PUBLIC_KEY_BYTES, SIGNATURE_BYTES, SIGNING_PUBLIC_KEY_BYTES,
    ed25519_public_key_is_usable,
};
use keys_pairing::{
    AccountKeys, AccountPublicKeys, DeviceStatement, DeviceSyncKeys, EndpointId, Invite,
    PairingAddress, SignedStatement, sanitize_display_name,
};
use sha2::{Digest, Sha256};

use super::carried::device_ids_are_canonical;
use super::record::{DeviceId, LENGTH_BYTES, Reader, RecordError, display_name, push_field};

/// Length of a Person's id.
pub const PERSON_ID_BYTES: usize = 32;
/// A Person's id in the account. Until they are verified, random bytes drawn
/// when an invite to or from them is issued or opened; from then on,
/// [`person_id_of`] their keys.
pub type PersonId = [u8; PERSON_ID_BYTES];

/// Length of a [`PersonSalt`].
pub const PERSON_SALT_BYTES: usize = 16;
/// What a verified Person's id is made from beside their keys: random, and
/// drawn at the first verification of them, so that someone the account
/// removed can be verified again as a new Person.
pub type PersonSalt = [u8; PERSON_SALT_BYTES];

/// What the hash behind a verified Person's id is of, before the salt and
/// the keys.
const PERSON_ID_LABEL: &[u8] = b"keys account person id v1";

/// The version of the fields the account identity key signs in a People
/// record. Earlier versions aren't read.
const ACCOUNT_FIELDS_VERSION: u8 = 5;
/// The version of the fields the verifying device signs in a pin.
const VERIFIER_FIELDS_VERSION: u8 = 1;
const TIME_BYTES: usize = 8;
/// An issued invite's flag: some endpoint has opened it.
const OPENED: u8 = 1;
/// A pin's byte form: the salt, the pinned keys, when, the invite it came of,
/// the verifier, and the verifier's and the account's signatures.
pub(super) const PIN_BYTES: usize = PERSON_SALT_BYTES
    + SIGNING_PUBLIC_KEY_BYTES
    + RECOVERY_PUBLIC_KEY_BYTES
    + KEM_PUBLIC_BYTES
    + TIME_BYTES
    + PERSON_ID_BYTES
    + KEY_ID_BYTES
    + 2 * SIGNATURE_BYTES;
/// A retirement's byte form: the Person and the account's signature.
pub(super) const RETIRED_BYTES: usize = PERSON_ID_BYTES + SIGNATURE_BYTES;
/// The most devices one removal names; more take another.
pub(super) const MAX_ENDED_DEVICES: usize = 28;
/// The longest removal: the Person, the count of devices it names, the most
/// of them, and the account's signature.
pub(super) const MAX_REMOVED_BYTES: usize =
    PERSON_ID_BYTES + 1 + MAX_ENDED_DEVICES * KEY_ID_BYTES + SIGNATURE_BYTES;
const _: () = assert!(MAX_ENDED_DEVICES <= u8::MAX as usize);
/// The longest name record: the Person and the longest name.
pub(super) const MAX_PERSON_NAME_BYTES: usize =
    PERSON_ID_BYTES + LENGTH_BYTES + MAX_DISPLAY_NAME_BYTES;
/// The longest invite in a record: the inviter, the endpoint, the invite's
/// id and expiry, and the longest relay URL and name.
const MAX_INVITE_BYTES: usize = KEY_ID_BYTES
    + PUBLIC_KEY_BYTES
    + INVITE_ID_BYTES
    + TIME_BYTES
    + 2 * LENGTH_BYTES
    + MAX_RELAY_URL_BYTES
    + MAX_DISPLAY_NAME_BYTES;
/// The longest issued invite: the Person, the flags, its opener and the
/// invite.
pub(super) const MAX_ISSUED_INVITE_BYTES: usize =
    PERSON_ID_BYTES + 1 + PUBLIC_KEY_BYTES + MAX_INVITE_BYTES;
/// The longest received invite: the Person, the knock and the invite.
pub(super) const MAX_RECEIVED_INVITE_BYTES: usize = PERSON_ID_BYTES + 1 + MAX_INVITE_BYTES;

/// The id of the verified Person with the account public keys `keys`, under
/// `salt`: the whole hash, so no two sets of keys with one id can be found,
/// even by a device in the account that chooses the salt. A pin's keys can't
/// be changed, then: that would be another Person.
#[must_use]
pub fn person_id_of(salt: &PersonSalt, keys: &AccountPublicKeys) -> PersonId {
    // Each part has a fixed length, so there is one way to read them.
    Sha256::new()
        .chain_update(PERSON_ID_LABEL)
        .chain_update(salt)
        .chain_update(keys.identity)
        .chain_update(keys.recovery)
        .chain_update(keys.encryption.as_bytes())
        .finalize()
        .into()
}

/// What a verification of a Person gave.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified {
    /// The Person's account public keys.
    pub keys: AccountPublicKeys,
    /// The salt their id is made with: that of their pin, for someone the
    /// account has verified before ([`super::PeopleIndex::salt_for`]), and
    /// a new random one otherwise.
    pub salt: PersonSalt,
    /// The id of the invite the verification came of, which it settles.
    pub invited_as: PersonId,
    /// When, in microseconds since the Unix epoch, by the verifying device's
    /// clock.
    pub at: u64,
}

impl Verified {
    /// The Person's id.
    #[must_use]
    pub fn person_id(&self) -> PersonId {
        person_id_of(&self.salt, &self.keys)
    }
}

/// A device's verification of a Person, which the account signed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersonPin {
    verified: Verified,
    /// Made from `verified`, not a field of the byte form.
    person_id: PersonId,
    verified_by: DeviceId,
    /// The verifying device's signature, over the account's recovery key and
    /// what it verified.
    verifier_signature: Signature,
    signature: Signature,
}

impl PersonPin {
    /// The pin of what `verified` says the device with keys `device`
    /// verified, for the account. Pin only keys a verified pairing gave:
    /// both sign whatever they are handed.
    ///
    /// # Errors
    /// [`RecordError::Invalid`] if a key in it isn't usable
    /// ([`AccountPublicKeys::are_well_formed`]) or the keys are this
    /// account's own.
    pub fn sign(
        account: &AccountKeys,
        device: &DeviceSyncKeys,
        verified: Verified,
    ) -> Result<Self, RecordError> {
        let recovery = account.public_keys().recovery;
        let verifier_signature = with_verifier_fields(&recovery, &verified, |fields| {
            device.sign_statement(DeviceStatement::PersonVerified, fields)
        });
        Self {
            person_id: verified.person_id(),
            verified,
            verified_by: device.device_id(),
            verifier_signature: verifier_signature.into(),
            signature: [0; SIGNATURE_BYTES].into(),
        }
        .signed_again(account)
    }

    /// The same verification, signed by the account with its keys `account`:
    /// what Lost or Stolen, which replaces the account's identity key, takes
    /// into the new document. The verifying device's own signature is under
    /// the recovery key, which it doesn't replace.
    ///
    /// # Errors
    /// As [`Self::sign`].
    pub(super) fn signed_again(mut self, account: &AccountKeys) -> Result<Self, RecordError> {
        if !pin_keys_are_usable(&self.verified.keys, &account.identity_public_key()) {
            return Err(RecordError::Invalid);
        }
        self.signature = account
            .sign_statement(
                SignedStatement::PersonPin,
                &[&[ACCOUNT_FIELDS_VERSION], &self.body()],
            )
            .into();
        Ok(self)
    }

    /// The Person's id, made from their keys.
    #[must_use]
    pub fn person_id(&self) -> PersonId {
        self.person_id
    }

    /// The Person's account public keys, as the verification pinned them.
    #[must_use]
    pub fn keys(&self) -> &AccountPublicKeys {
        &self.verified.keys
    }

    /// The salt their id is made with, for another device's verification of
    /// the same Person.
    #[must_use]
    pub fn salt(&self) -> &PersonSalt {
        &self.verified.salt
    }

    /// The id of the invite the verification came of.
    #[must_use]
    pub fn invited_as(&self) -> PersonId {
        self.verified.invited_as
    }

    /// The device that ran the verification.
    #[must_use]
    pub fn verified_by(&self) -> DeviceId {
        self.verified_by
    }

    /// When, in microseconds since the Unix epoch, by the verifying
    /// device's clock.
    #[must_use]
    pub fn verified_at(&self) -> u64 {
        self.verified.at
    }

    /// Whether `verifier`, the enrolment of the device it names, signed it
    /// for the account with recovery key `recovery`.
    pub(super) fn is_word_of(
        &self,
        verifier: &DeviceEnrolment,
        recovery: &[u8; RECOVERY_PUBLIC_KEY_BYTES],
    ) -> bool {
        verifier.device_id() == self.verified_by
            && with_verifier_fields(recovery, &self.verified, |fields| {
                DeviceStatement::PersonVerified.verify(
                    &verifier.signing_key(),
                    fields,
                    &self.verifier_signature,
                )
            })
    }

    /// The byte form but for the account's signature, which is over it.
    fn body(&self) -> Vec<u8> {
        let Verified {
            keys,
            salt,
            invited_as,
            at,
        } = &self.verified;
        [
            salt.as_slice(),
            &keys.identity,
            &keys.recovery,
            keys.encryption.as_bytes(),
            &at.to_be_bytes(),
            invited_as,
            self.verified_by.as_bytes(),
            self.verifier_signature.as_slice(),
        ]
        .concat()
    }

    pub(super) fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.body());
        out.extend_from_slice(self.signature.as_slice());
    }

    pub(super) fn decode(
        reader: &mut Reader<'_>,
        identity: &[u8; SIGNING_PUBLIC_KEY_BYTES],
    ) -> Result<Self, RecordError> {
        let salt = reader.array()?;
        let keys = AccountPublicKeys {
            identity: reader.array()?,
            recovery: reader.array()?,
            encryption: KemPublic::from_bytes(&reader.array::<KEM_PUBLIC_BYTES>()?)
                .map_err(|_| RecordError::Malformed)?,
        };
        let verified = Verified {
            keys,
            salt,
            at: reader.u64()?,
            invited_as: reader.array()?,
        };
        let pin = Self {
            person_id: verified.person_id(),
            verified,
            verified_by: reader.device_id()?,
            verifier_signature: reader.array()?.into(),
            signature: reader.array()?.into(),
        };
        reader.finish()?;
        if !pin_keys_are_usable(pin.keys(), identity) {
            return Err(RecordError::Malformed);
        }
        let signed = SignedStatement::PersonPin.verify(
            identity,
            &[&[ACCOUNT_FIELDS_VERSION], &pin.body()],
            &pin.signature,
        );
        if !signed {
            return Err(RecordError::NotAccountSigned);
        }
        Ok(pin)
    }
}

/// Whether a pin's keys are another account's usable keys.
fn pin_keys_are_usable(
    keys: &AccountPublicKeys,
    own_identity: &[u8; SIGNING_PUBLIC_KEY_BYTES],
) -> bool {
    keys.identity != *own_identity && keys.are_well_formed()
}

/// What the verifying device signs: the account by its recovery key, the one
/// key of its own that is never replaced, and what it verified. The invite is
/// the account's to say.
fn with_verifier_fields<R>(
    recovery: &[u8; RECOVERY_PUBLIC_KEY_BYTES],
    verified: &Verified,
    f: impl FnOnce(&[&[u8]]) -> R,
) -> R {
    f(&[
        &[VERIFIER_FIELDS_VERSION],
        recovery,
        &verified.salt,
        &verified.keys.identity,
        &verified.keys.recovery,
        verified.keys.encryption.as_bytes(),
        &verified.at.to_be_bytes(),
    ])
}

/// The end of a Person who was never verified. A pin outranks it: a
/// verification that completed is a fact on both sides, and ending a
/// verified Person is its own act ([`PersonRemoved`]), with the friendship
/// it ends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersonRetired {
    person_id: PersonId,
    signature: Signature,
}

impl PersonRetired {
    /// The account's retirement of the Person `person_id`.
    #[must_use]
    pub fn sign(account: &AccountKeys, person_id: &PersonId) -> Self {
        Self {
            person_id: *person_id,
            signature: account
                .sign_statement(
                    SignedStatement::PersonRetired,
                    &[&[ACCOUNT_FIELDS_VERSION], person_id],
                )
                .into(),
        }
    }

    #[must_use]
    pub fn person_id(&self) -> PersonId {
        self.person_id
    }

    pub(super) fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.person_id);
        out.extend_from_slice(self.signature.as_slice());
    }

    pub(super) fn decode(
        reader: &mut Reader<'_>,
        identity: &[u8; SIGNING_PUBLIC_KEY_BYTES],
    ) -> Result<Self, RecordError> {
        let retired = Self {
            person_id: reader.array()?,
            signature: reader.array()?.into(),
        };
        reader.finish()?;
        if !SignedStatement::PersonRetired.verify(
            identity,
            &[&[ACCOUNT_FIELDS_VERSION], &retired.person_id],
            &retired.signature,
        ) {
            return Err(RecordError::NotAccountSigned);
        }
        Ok(retired)
    }
}

/// The end of a verified Person, and of the account's friendship with them.
/// It outranks every pin and link of theirs, whenever made and whoever wrote
/// it, so one written by a device that hadn't seen the removal doesn't bring
/// them back.
///
/// It names the devices whose word it ends: those that verified the Person or
/// linked the friendship. What such a device signed is good for as long as it
/// is in the account, so a move to a new document takes the removal along
/// until none of them is left.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersonRemoved {
    person_id: PersonId,
    word_of: Vec<DeviceId>,
    signature: Signature,
}

impl PersonRemoved {
    /// The account's removal of the Person `person_id`, ending the word of the
    /// devices `word_of` on them ([`super::FleetView::word_on`]): one record,
    /// and another for every `MAX_ENDED_DEVICES` more. A reader counts them
    /// together.
    #[must_use]
    pub fn sign(
        account: &AccountKeys,
        person_id: &PersonId,
        word_of: &BTreeSet<DeviceId>,
    ) -> Vec<Self> {
        let word_of: Vec<DeviceId> = word_of.iter().copied().collect();
        // Somebody no device had verified is removed all the same.
        let (first, rest) = word_of.split_at(word_of.len().min(MAX_ENDED_DEVICES));
        std::iter::once(first)
            .chain(rest.chunks(MAX_ENDED_DEVICES))
            .map(|named| Self::sign_one(account, person_id, named))
            .collect()
    }

    fn sign_one(account: &AccountKeys, person_id: &PersonId, word_of: &[DeviceId]) -> Self {
        let mut removal = Self {
            person_id: *person_id,
            word_of: word_of.to_vec(),
            signature: [0; SIGNATURE_BYTES].into(),
        };
        removal.signature = account
            .sign_statement(
                SignedStatement::PersonRemoved,
                &[&[ACCOUNT_FIELDS_VERSION], &removal.fields()],
            )
            .into();
        removal
    }

    #[must_use]
    pub fn person_id(&self) -> PersonId {
        self.person_id
    }

    /// The devices whose word on the Person it ends, ascending.
    #[must_use]
    pub fn word_of(&self) -> &[DeviceId] {
        &self.word_of
    }

    /// The record's subject within its kind: all of it but the signature, so
    /// none hides another that names other devices.
    pub(super) fn subject(&self) -> Vec<u8> {
        self.fields()
    }

    /// The fields after the version, as written.
    fn fields(&self) -> Vec<u8> {
        let count = u8::try_from(self.word_of.len()).expect("at most MAX_ENDED_DEVICES");
        let mut fields = self.person_id.to_vec();
        fields.push(count);
        for device in &self.word_of {
            fields.extend_from_slice(device.as_bytes());
        }
        fields
    }

    pub(super) fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.fields());
        out.extend_from_slice(self.signature.as_slice());
    }

    pub(super) fn decode(
        reader: &mut Reader<'_>,
        identity: &[u8; SIGNING_PUBLIC_KEY_BYTES],
    ) -> Result<Self, RecordError> {
        let person_id = reader.array()?;
        let [count] = reader.array()?;
        let removal = Self {
            person_id,
            word_of: (0..count)
                .map(|_| reader.device_id())
                .collect::<Result<_, _>>()?,
            signature: reader.array()?.into(),
        };
        reader.finish()?;
        let named = &removal.word_of;
        if !named.is_empty() && !device_ids_are_canonical(named, MAX_ENDED_DEVICES) {
            return Err(RecordError::Malformed);
        }
        if !SignedStatement::PersonRemoved.verify(
            identity,
            &[&[ACCOUNT_FIELDS_VERSION], &removal.fields()],
            &removal.signature,
        ) {
            return Err(RecordError::NotAccountSigned);
        }
        Ok(removal)
    }
}

/// The account's own name for a Person ("Mum"). Any device may set it; the
/// latest wins. It lives only here, so the Person never sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersonName {
    pub person_id: PersonId,
    pub name: String,
}

impl PersonName {
    pub(super) fn encode(&self, out: &mut Vec<u8>) -> Result<(), RecordError> {
        out.extend_from_slice(&self.person_id);
        push_field(out, display_name(&self.name)?);
        Ok(())
    }

    pub(super) fn decode(reader: &mut Reader<'_>) -> Result<Self, RecordError> {
        let person_id = reader.array()?;
        let name = reader.display_name()?;
        reader.finish()?;
        Ok(Self { person_id, name })
    }
}

/// An invite a device issued to a Person, as that device's invite book
/// holds it, with the invite itself so any of the account's devices can
/// show it again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssuedInvite {
    pub person_id: PersonId,
    /// The invite as issued. Its account id is this account's, and its
    /// address names the issuing device's endpoint.
    pub invite: Invite,
    /// The endpoint that opened it, once one has: where to dial for the
    /// verification, and nothing more. It proves nothing about who knocked.
    pub opened_by: Option<EndpointId>,
}

impl IssuedInvite {
    /// The record the issuing device's invite book restores.
    #[must_use]
    pub fn book_record(&self) -> InviteRecord {
        InviteRecord {
            invite_id: self.invite.invite_id,
            expires_at: self.invite.expires_at,
            opened_by: self.opened_by,
        }
    }

    pub(super) fn encode(&self, out: &mut Vec<u8>) -> Result<(), RecordError> {
        out.extend_from_slice(&self.person_id);
        let mut flags = 0;
        if self.opened_by.is_some() {
            flags |= OPENED;
        }
        out.push(flags);
        if let Some(opener) = &self.opened_by {
            if !ed25519_public_key_is_usable(opener) {
                return Err(RecordError::Invalid);
            }
            out.extend_from_slice(opener);
        }
        encode_invite(out, &self.invite)
    }

    /// Reads an issued invite of the account whose identity key is
    /// `identity`: an invite naming another account isn't one it issued.
    pub(super) fn decode(
        reader: &mut Reader<'_>,
        identity: &[u8; SIGNING_PUBLIC_KEY_BYTES],
    ) -> Result<Self, RecordError> {
        let person_id = reader.array()?;
        let [flags] = reader.array()?;
        if flags & !OPENED != 0 {
            return Err(RecordError::Malformed);
        }
        let opened_by = if flags & OPENED == 0 {
            None
        } else {
            Some(reader.array()?)
        };
        let invite = decode_invite(reader)?;
        reader.finish()?;
        // An opener is an endpoint to dial: a key nobody can hold names none.
        if opened_by
            .as_ref()
            .is_some_and(|opener| !ed25519_public_key_is_usable(opener))
            || invite.inviter_identity != KeyId::of_signing_key(KeyRole::AccountIdentity, identity)
        {
            return Err(RecordError::Malformed);
        }
        Ok(Self {
            person_id,
            invite,
            opened_by,
        })
    }
}

/// What a received invite's knock was told.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InviteKnock {
    /// Not yet: the issuing device couldn't be reached, or wasn't ready to
    /// answer. Knock again.
    Unanswered,
    /// The invite is outstanding and this device's endpoint opened it: the
    /// inviter can now call it for the verification.
    Opened,
    /// Nothing to open (never issued, cancelled, used, expired, or opened by
    /// another endpoint). Final: don't knock again.
    NotOutstanding,
}

impl InviteKnock {
    const fn wire(self) -> u8 {
        match self {
            Self::Unanswered => 0,
            Self::Opened => 1,
            Self::NotOutstanding => 2,
        }
    }

    fn from_wire(byte: u8) -> Result<Self, RecordError> {
        [Self::Unanswered, Self::Opened, Self::NotOutstanding]
            .into_iter()
            .find(|knock| knock.wire() == byte)
            .ok_or(RecordError::Malformed)
    }
}

/// Someone's invite that a device opened, and what its knock was told.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceivedInvite {
    pub person_id: PersonId,
    /// The invite as its link carried it. Unverified: its name and account
    /// id were chosen by whoever made it. Its account id isn't this
    /// account's.
    pub invite: Invite,
    pub knock: InviteKnock,
}

impl ReceivedInvite {
    pub(super) fn encode(&self, out: &mut Vec<u8>) -> Result<(), RecordError> {
        out.extend_from_slice(&self.person_id);
        out.push(self.knock.wire());
        encode_invite(out, &self.invite)
    }

    /// Reads a received invite of the account whose identity key is
    /// `identity`: its own invite isn't one it receives.
    pub(super) fn decode(
        reader: &mut Reader<'_>,
        identity: &[u8; SIGNING_PUBLIC_KEY_BYTES],
    ) -> Result<Self, RecordError> {
        let person_id = reader.array()?;
        let [knock] = reader.array()?;
        let knock = InviteKnock::from_wire(knock)?;
        let invite = decode_invite(reader)?;
        reader.finish()?;
        if invite.inviter_identity == KeyId::of_signing_key(KeyRole::AccountIdentity, identity) {
            return Err(RecordError::Malformed);
        }
        Ok(Self {
            person_id,
            invite,
            knock,
        })
    }
}

/// An invite's fields: account id, endpoint id, invite id, expiry, then
/// the relay URL (empty for none) and the inviter's name, each with a
/// length.
fn encode_invite(out: &mut Vec<u8>, invite: &Invite) -> Result<(), RecordError> {
    if !is_canonical_invite_name(&invite.inviter_name)
        || !ed25519_public_key_is_usable(invite.address.endpoint())
    {
        return Err(RecordError::Invalid);
    }
    out.extend_from_slice(invite.inviter_identity.as_bytes());
    out.extend_from_slice(invite.address.endpoint());
    out.extend_from_slice(&invite.invite_id);
    out.extend_from_slice(&invite.expires_at.to_be_bytes());
    push_field(
        out,
        invite.address.relay_url().unwrap_or_default().as_bytes(),
    );
    push_field(out, invite.inviter_name.as_bytes());
    Ok(())
}

fn decode_invite(reader: &mut Reader<'_>) -> Result<Invite, RecordError> {
    let inviter_identity = KeyId::from_bytes(reader.array()?);
    let endpoint = reader.array()?;
    if !ed25519_public_key_is_usable(&endpoint) {
        return Err(RecordError::Malformed);
    }
    let invite_id: [u8; INVITE_ID_BYTES] = reader.array()?;
    let expires_at = u64::from_be_bytes(reader.array::<TIME_BYTES>()?);
    let relay = reader.text()?;
    // An empty relay field is no relay: no relay URL is empty.
    let relay_url = (!relay.is_empty()).then(|| relay.to_owned());
    let address = PairingAddress::new(endpoint, relay_url).map_err(|_| RecordError::Malformed)?;
    let inviter_name = reader.text()?;
    if !is_canonical_invite_name(inviter_name) {
        return Err(RecordError::Malformed);
    }
    Ok(Invite {
        inviter_identity,
        address,
        invite_id,
        expires_at,
        inviter_name: inviter_name.to_owned(),
    })
}

/// An inviter's name as [`sanitize_display_name`] leaves it. Unlike the
/// account's own names, it may be empty: an invite need carry no name.
fn is_canonical_invite_name(name: &str) -> bool {
    name.len() <= MAX_DISPLAY_NAME_BYTES && sanitize_display_name(name) == name
}
