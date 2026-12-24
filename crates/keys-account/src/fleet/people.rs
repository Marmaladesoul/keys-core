//! The People index's records: the account's contacts and the invites that
//! come before them.
//!
//! A Person is one of the account's contacts, named by a random
//! [`PersonId`] minted when an invite is issued or opened, long before
//! anyone is verified. Six records here are about a Person, each in a slot of
//! its own named by that id, split by who may write it:
//!
//! - **The pin** ([`PersonPin`]), made by the account identity key: the
//!   Person's account identity, recovery and encryption public keys as a
//!   verification pinned them, with which device verified them and when.
//!   Verification is a user-present act, so the key is to hand. A writer of
//!   the fleet document without the account key can't swap a pinned key,
//!   and any device can copy the pin into a replacement document.
//! - **The retirement** ([`PersonRetired`]), made by the account identity
//!   key: the end of a Person who was never verified (an invite cancelled or
//!   declined, or a verification that ended on the dead end). Final: a
//!   Person retired stays retired, so trying again is a new Person.
//! - **The removal** ([`PersonRemoved`]), made by the account identity key:
//!   the end of a verified Person, and of the friendship with them. It
//!   outranks every pin of theirs, and is final too: connecting with them
//!   again is a new Person.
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
//! is connected, whatever else is there; retired is gone; an issued invite
//! some endpoint opened is awaiting verification, one nobody has is invited; a received invite is
//! "they invited". So no state can be written that the records don't
//! support.
//!
//! **Nothing in an invite is verified**, before or after the pairing
//! ([`keys_pairing::invite`]). A received invite's name and account id
//! were chosen by whoever made it: show them as a claim.

use crate::signature::Signature;
use keys_pairing::address::{MAX_DISPLAY_NAME_BYTES, MAX_RELAY_URL_BYTES};
use keys_pairing::hybrid::{KEM_PUBLIC_BYTES, KEY_ID_BYTES, KemPublic, KeyId, KeyRole};
use keys_pairing::invite::{INVITE_ID_BYTES, InviteRecord};
use keys_pairing::keys::{
    PUBLIC_KEY_BYTES, RECOVERY_PUBLIC_KEY_BYTES, SIGNATURE_BYTES, SIGNING_PUBLIC_KEY_BYTES,
    ed25519_public_key_is_usable,
};
use keys_pairing::{
    AccountKeys, AccountPublicKeys, EndpointId, Invite, PairingAddress, SignedStatement,
    sanitize_display_name,
};

use super::record::{DeviceId, LENGTH_BYTES, Reader, RecordError, display_name, push_field};

/// Length of a Person's id.
pub const PERSON_ID_BYTES: usize = 16;
/// A Person's id in the account: a random (version 4) UUID's 16 bytes, so
/// 122 random bits, minted when the first invite to or from them is issued
/// or opened.
pub type PersonId = [u8; PERSON_ID_BYTES];

/// The version of the fields the account identity key signs in a People
/// record. Version 1 pinned an X25519 encryption key, version 2 an Ed25519
/// recovery key (the same 32 bytes as the SLH-DSA one), version 3 a
/// verifying device's signing key where its id now stands; none is read.
const ACCOUNT_FIELDS_VERSION: u8 = 4;
const TIME_BYTES: usize = 8;
/// An issued invite's flag: some endpoint has opened it.
const OPENED: u8 = 1;
/// A pin's byte form: the Person, the pinned keys, the verifier, when, and
/// the account's signature.
pub(super) const PIN_BYTES: usize = PERSON_ID_BYTES
    + SIGNING_PUBLIC_KEY_BYTES
    + RECOVERY_PUBLIC_KEY_BYTES
    + KEM_PUBLIC_BYTES
    + KEY_ID_BYTES
    + TIME_BYTES
    + SIGNATURE_BYTES;
/// A retirement's byte form: the Person and the account's signature.
pub(super) const RETIRED_BYTES: usize = PERSON_ID_BYTES + SIGNATURE_BYTES;
/// A removal's byte form: the Person and the account's signature.
pub(super) const REMOVED_BYTES: usize = PERSON_ID_BYTES + SIGNATURE_BYTES;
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

/// The account public keys a verification pinned for a Person.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersonPin {
    person_id: PersonId,
    keys: AccountPublicKeys,
    verified_by: DeviceId,
    verified_at: u64,
    signature: Signature,
}

impl PersonPin {
    /// The account's pin of `keys` for the Person `person_id`, verified by
    /// the device `verified_by` at `verified_at` (microseconds since the
    /// Unix epoch, that device's clock). Pin only keys a verified pairing
    /// gave: the account signs whatever it is handed.
    ///
    /// # Errors
    /// [`RecordError::Invalid`] if a key in `keys` isn't usable
    /// ([`AccountPublicKeys::are_well_formed`]) or `keys` is this account's
    /// own.
    pub fn sign(
        account: &AccountKeys,
        person_id: &PersonId,
        keys: &AccountPublicKeys,
        verified_by: &DeviceId,
        verified_at: u64,
    ) -> Result<Self, RecordError> {
        if !pin_keys_are_usable(keys, &account.identity_public_key()) {
            return Err(RecordError::Invalid);
        }
        let signature = with_pin_fields(person_id, keys, verified_by, verified_at, |fields| {
            account.sign_statement(SignedStatement::PersonPin, fields)
        });
        Ok(Self {
            person_id: *person_id,
            keys: keys.clone(),
            verified_by: *verified_by,
            verified_at,
            signature: signature.into(),
        })
    }

    #[must_use]
    pub fn person_id(&self) -> PersonId {
        self.person_id
    }

    /// The Person's account public keys, as the verification pinned them.
    #[must_use]
    pub fn keys(&self) -> &AccountPublicKeys {
        &self.keys
    }

    /// The device that ran the verification. Informational.
    #[must_use]
    pub fn verified_by(&self) -> DeviceId {
        self.verified_by
    }

    /// When, in microseconds since the Unix epoch, by the verifying
    /// device's clock. Of two pins of one Person, the later counts.
    #[must_use]
    pub fn verified_at(&self) -> u64 {
        self.verified_at
    }

    fn verify(&self, identity: &[u8; SIGNING_PUBLIC_KEY_BYTES]) -> bool {
        with_pin_fields(
            &self.person_id,
            &self.keys,
            &self.verified_by,
            self.verified_at,
            |fields| SignedStatement::PersonPin.verify(identity, fields, &self.signature),
        )
    }

    pub(super) fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.person_id);
        out.extend_from_slice(&self.keys.identity);
        out.extend_from_slice(&self.keys.recovery);
        out.extend_from_slice(self.keys.encryption.as_bytes());
        out.extend_from_slice(self.verified_by.as_bytes());
        out.extend_from_slice(&self.verified_at.to_be_bytes());
        out.extend_from_slice(self.signature.as_slice());
    }

    pub(super) fn decode(
        reader: &mut Reader<'_>,
        identity: &[u8; SIGNING_PUBLIC_KEY_BYTES],
    ) -> Result<Self, RecordError> {
        let person_id = reader.array()?;
        let identity_key = reader.array()?;
        let recovery = reader.array()?;
        let encryption = KemPublic::from_bytes(&reader.array::<KEM_PUBLIC_BYTES>()?)
            .map_err(|_| RecordError::Malformed)?;
        let pin = Self {
            person_id,
            keys: AccountPublicKeys {
                identity: identity_key,
                recovery,
                encryption,
            },
            verified_by: reader.device_id()?,
            verified_at: reader.u64()?,
            signature: reader.array()?.into(),
        };
        reader.finish()?;
        if !pin_keys_are_usable(&pin.keys, identity) {
            return Err(RecordError::Malformed);
        }
        if !pin.verify(identity) {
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

fn with_pin_fields<R>(
    person_id: &PersonId,
    keys: &AccountPublicKeys,
    verified_by: &DeviceId,
    verified_at: u64,
    f: impl FnOnce(&[&[u8]]) -> R,
) -> R {
    f(&[
        &[ACCOUNT_FIELDS_VERSION],
        person_id,
        &keys.identity,
        &keys.recovery,
        keys.encryption.as_bytes(),
        verified_by.as_bytes(),
        &verified_at.to_be_bytes(),
    ])
}

/// The end of a Person who was never verified. A pin outranks it: a
/// verification that completed is a fact on both sides, and ending a
/// verified Person is its own act ([`PersonRemoved`]), with the friendship
/// it ends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersonRetired(PersonEnd);

impl PersonRetired {
    /// The account's retirement of the Person `person_id`.
    #[must_use]
    pub fn sign(account: &AccountKeys, person_id: &PersonId) -> Self {
        Self(PersonEnd::sign(
            SignedStatement::PersonRetired,
            account,
            person_id,
        ))
    }

    #[must_use]
    pub fn person_id(&self) -> PersonId {
        self.0.person_id
    }

    pub(super) fn encode(&self, out: &mut Vec<u8>) {
        self.0.encode(out);
    }

    pub(super) fn decode(
        reader: &mut Reader<'_>,
        identity: &[u8; SIGNING_PUBLIC_KEY_BYTES],
    ) -> Result<Self, RecordError> {
        PersonEnd::decode(SignedStatement::PersonRetired, reader, identity).map(Self)
    }
}

/// The end of a verified Person, and of the account's friendship with them.
/// It outranks every pin of theirs, whenever made, so a pin written by a
/// device that hadn't seen the removal doesn't bring them back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersonRemoved(PersonEnd);

impl PersonRemoved {
    /// The account's removal of the Person `person_id`.
    #[must_use]
    pub fn sign(account: &AccountKeys, person_id: &PersonId) -> Self {
        Self(PersonEnd::sign(
            SignedStatement::PersonRemoved,
            account,
            person_id,
        ))
    }

    #[must_use]
    pub fn person_id(&self) -> PersonId {
        self.0.person_id
    }

    pub(super) fn encode(&self, out: &mut Vec<u8>) {
        self.0.encode(out);
    }

    pub(super) fn decode(
        reader: &mut Reader<'_>,
        identity: &[u8; SIGNING_PUBLIC_KEY_BYTES],
    ) -> Result<Self, RecordError> {
        PersonEnd::decode(SignedStatement::PersonRemoved, reader, identity).map(Self)
    }
}

/// What a retirement and a removal both are: a Person's id, signed by the
/// account under that record's own label.
#[derive(Debug, Clone, PartialEq, Eq)]
struct PersonEnd {
    person_id: PersonId,
    signature: Signature,
}

impl PersonEnd {
    fn sign(statement: SignedStatement, account: &AccountKeys, person_id: &PersonId) -> Self {
        Self {
            person_id: *person_id,
            signature: account
                .sign_statement(statement, &end_fields(person_id))
                .into(),
        }
    }

    fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.person_id);
        out.extend_from_slice(self.signature.as_slice());
    }

    fn decode(
        statement: SignedStatement,
        reader: &mut Reader<'_>,
        identity: &[u8; SIGNING_PUBLIC_KEY_BYTES],
    ) -> Result<Self, RecordError> {
        let end = Self {
            person_id: reader.array()?,
            signature: reader.array()?.into(),
        };
        reader.finish()?;
        if !statement.verify(identity, &end_fields(&end.person_id), &end.signature) {
            return Err(RecordError::NotAccountSigned);
        }
        Ok(end)
    }
}

fn end_fields(person_id: &PersonId) -> [&[u8]; 2] {
    [&[ACCOUNT_FIELDS_VERSION], person_id]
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
