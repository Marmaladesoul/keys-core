//! The fleet document's records and their byte forms.
//!
//! Each record is a statement's payload ([`crate::statement`]). Six are
//! made by the account identity key and count on that signature, whoever
//! writes them: an enrolment, a tombstone, a vault epoch, a Person's pin,
//! a Person's retirement and a fleet successor. An enrolment also needs
//! its device's own signature over its keys ([`crate::EnrolmentRequest`]).
//! The rest are a device's word and
//! count only from a current device under its own author ([`super::read`]).
//! The People index's records are in [`super::people`], a vault's secrets
//! for a member in [`super::secrets`], its password in [`super::password`],
//! the fleet document's successor and its secrets in [`super::successor`].
//!
//! Every record has a **slot**, what it is about: its kind and its subject
//! (a device id, a vault id, a setting's name, or nothing for what a device
//! says about itself). The slot names the entry the record is written
//! under, so one writer has one record per slot, and the reader checks that
//! a record sits in its own slot.
//!
//! Byte forms are fixed fields in order, then variable fields each with a
//! two-byte big-endian length. A form is read in one canonical way only:
//! names exactly as [`sanitize_display_name`] leaves them, identifiers in
//! lower-case ASCII, peers in ascending order, no unknown flags, nothing
//! left over. So two readers given the same bytes read the same record, and
//! a writer can't make one record that readers read two ways.

use crate::signature::Signature;
use keys_pairing::address::MAX_DISPLAY_NAME_BYTES;
use keys_pairing::hybrid::{KEY_ID_BYTES, KeyId};
use keys_pairing::keys::{SIGNATURE_BYTES, SIGNING_PUBLIC_KEY_BYTES};
use keys_pairing::vault_seal::{
    HOLDER_PROOF_BYTES, KEYFILE_COMMITMENT_BYTES, KEYFILE_KEY_BYTES, MOVE_PROOF_BYTES, MoveKey,
    VaultFactors, VaultMove,
};
use keys_pairing::{AccountKeys, SignedStatement, sanitize_display_name};

use crate::enrolment::{DeviceEnrolment, ENROLMENT_BYTES, EnrolmentError};
use crate::statement::{DOC_ID_BYTES, FleetKind, StatementKind};
use crate::ticket::WriteAccess;
use crate::vault_head::CONTENT_HASH_BYTES;

use super::carried::{self, CarriedMembers};
use super::friendship_link::{self, FriendshipLink};
use super::intent::{self, SwitchIntent};
use super::password::{self, VaultPassword};
use super::people::{
    self, IssuedInvite, PersonName, PersonPin, PersonRemoved, PersonRetired, ReceivedInvite,
};
use super::replacement::{self, AccountReplacement, REPLACEMENT_EPOCH, SealedAccountKeys};
use super::secrets::{self, EpochBinding, EpochChecks, VaultSecrets};
use super::successor::{self, FleetSuccessor, SuccessorSecrets};

/// A device's id in the account: its signing key's [`KeyId`]. Any 32 bytes
/// are an id; a reader knows a device's key only from its enrolment.
pub type DeviceId = KeyId;
/// Device ids' bytes, one after another.
pub(crate) fn concat_ids(ids: &[DeviceId]) -> Vec<u8> {
    ids.iter().flat_map(KeyId::as_bytes).copied().collect()
}
/// Length of a vault id (a UUID).
pub const VAULT_ID_BYTES: usize = 16;
/// A vault's id.
pub type VaultId = [u8; VAULT_ID_BYTES];
/// A head's hash ([`crate::vault_head`]).
pub type HeadHash = [u8; CONTENT_HASH_BYTES];

/// The most peers a holding lists.
pub const MAX_PEER_HEADS: usize = 14;
/// The longest platform identifier.
pub const MAX_PLATFORM_BYTES: usize = 16;
/// The longest icon identifier.
pub const MAX_ICON_BYTES: usize = 64;
/// The longest setting name.
pub const MAX_SETTING_NAME_BYTES: usize = 64;
/// The longest setting value.
pub const MAX_SETTING_VALUE_BYTES: usize = 256;
/// The version of the fields the account identity key signs in a record.
/// Version 1 named a device by its signing key, in the same 32 bytes.
const ACCOUNT_FIELDS_VERSION: u8 = 2;
/// Holding flags.
const HOLDS_SECRETS: u8 = 1;
const HAS_OWN_HEAD: u8 = 2;
const RELEASED: u8 = 4;
/// A variable field's length prefix.
pub(crate) const LENGTH_BYTES: usize = 2;
pub(crate) const EPOCH_BYTES: usize = 8;
/// Length of a time on the wire: Unix microseconds, a `u64`.
const TIME_BYTES: usize = 8;
const COLOUR_BYTES: usize = 3;

/// The longest byte form of a record of `kind`, from its layout. What a
/// statement of that kind may carry
/// ([`StatementKind::max_payload_bytes`]).
pub(crate) const fn max_record_bytes(kind: FleetKind) -> usize {
    match kind {
        FleetKind::Enrolment => ENROLMENT_BYTES,
        FleetKind::Tombstone => KEY_ID_BYTES + SIGNATURE_BYTES,
        // One that proves its move from as many documents as one may.
        FleetKind::VaultEpoch => {
            VAULT_ID_BYTES
                + DOC_ID_BYTES
                + EPOCH_BYTES
                + KEYFILE_COMMITMENT_BYTES
                + HOLDER_PROOF_BYTES
                + 1
                + MAX_MOVE_PROOFS * (DOC_ID_BYTES + MOVE_PROOF_BYTES)
                + SIGNATURE_BYTES
        }
        FleetKind::DeviceInfo => 2 * TIME_BYTES + LENGTH_BYTES + MAX_PLATFORM_BYTES,
        FleetKind::DeviceName => KEY_ID_BYTES + LENGTH_BYTES + MAX_DISPLAY_NAME_BYTES,
        FleetKind::VaultLook => {
            VAULT_ID_BYTES
                + COLOUR_BYTES
                + 2 * LENGTH_BYTES
                + MAX_ICON_BYTES
                + MAX_DISPLAY_NAME_BYTES
        }
        // One holding its own copy and knowing the most peers' heads.
        FleetKind::Holding => {
            VAULT_ID_BYTES
                + EPOCH_BYTES
                + DOC_ID_BYTES
                + 1
                + CONTENT_HASH_BYTES
                + 1
                + MAX_PEER_HEADS * (KEY_ID_BYTES + CONTENT_HASH_BYTES)
        }
        FleetKind::Setting => 2 * LENGTH_BYTES + MAX_SETTING_NAME_BYTES + MAX_SETTING_VALUE_BYTES,
        FleetKind::PersonPin => people::PIN_BYTES,
        FleetKind::PersonRetired => people::RETIRED_BYTES,
        FleetKind::PersonName => people::MAX_PERSON_NAME_BYTES,
        FleetKind::IssuedInvite => people::MAX_ISSUED_INVITE_BYTES,
        FleetKind::ReceivedInvite => people::MAX_RECEIVED_INVITE_BYTES,
        FleetKind::VaultSecrets => secrets::MAX_SECRETS_BYTES,
        FleetKind::FleetSuccessor => successor::SUCCESSOR_BYTES,
        FleetKind::SuccessorSecrets => successor::MAX_SUCCESSOR_SECRETS_BYTES,
        FleetKind::CarriedMembers => carried::MAX_CARRIED_BYTES,
        FleetKind::SealedAccountKeys => replacement::SEALED_KEYS_RECORD_BYTES,
        FleetKind::AccountReplacement => replacement::MAX_REPLACEMENT_BYTES,
        FleetKind::SwitchIntent => intent::SWITCH_INTENT_BYTES,
        FleetKind::PersonRemoved => people::REMOVED_BYTES,
        FleetKind::FriendshipLink => friendship_link::MAX_LINK_BYTES,
        FleetKind::VaultPassword => password::PASSWORD_RECORD_BYTES,
    }
}

const _: () = assert!(MAX_PEER_HEADS <= u8::MAX as usize);

/// Why a record was refused, or couldn't be made.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RecordError {
    /// Not the record's byte form, or not its one canonical form.
    #[error("not a fleet record")]
    Malformed,
    /// A record the account identity key makes, not signed by it.
    #[error("not signed by the account")]
    NotAccountSigned,
    /// An enrolment signed by the account that carries no request of the
    /// device it names ([`EnrolmentError::NotSignedByDevice`]): the account
    /// identity key alone naming a device's id.
    #[error("the enrolment isn't signed by the device it enrols")]
    NotDeviceSigned,
    /// An enrolment signed by the account that names a key it can't use
    /// ([`EnrolmentError::UnusableKey`]).
    #[error("the enrolment names a key that can't be used")]
    UnusableKey,
    /// A name with nothing visible in it, an identifier that isn't
    /// lower-case ASCII, or a field over its limit: nothing is written.
    #[error("the record can't be written as given")]
    Invalid,
}

impl From<EnrolmentError> for RecordError {
    fn from(error: EnrolmentError) -> Self {
        match error {
            EnrolmentError::Malformed => Self::Malformed,
            EnrolmentError::NotSignedByAccount => Self::NotAccountSigned,
            EnrolmentError::NotSignedByDevice => Self::NotDeviceSigned,
            EnrolmentError::UnusableKey => Self::UnusableKey,
        }
    }
}

/// A device's removal from the account. Made by the account identity key; it
/// outranks every enrolment of the device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tombstone {
    device_id: DeviceId,
    signature: Signature,
}

impl Tombstone {
    /// The account's tombstone for `device_id`.
    #[must_use]
    pub fn sign(account: &AccountKeys, device_id: &DeviceId) -> Self {
        Self {
            device_id: *device_id,
            signature: account
                .sign_statement(
                    SignedStatement::DeviceTombstone,
                    &tombstone_fields(device_id),
                )
                .into(),
        }
    }

    #[must_use]
    pub fn device_id(&self) -> DeviceId {
        self.device_id
    }

    fn verify(&self, identity: &[u8; SIGNING_PUBLIC_KEY_BYTES]) -> bool {
        SignedStatement::DeviceTombstone.verify(
            identity,
            &tombstone_fields(&self.device_id),
            &self.signature,
        )
    }
}

fn tombstone_fields(device_id: &DeviceId) -> [&[u8]; 2] {
    [&[ACCOUNT_FIELDS_VERSION], device_id.as_bytes()]
}

/// A vault's epoch: which document it syncs through from that epoch on,
/// and what the epoch's keyfile key and password key must match
/// ([`EpochChecks`]). Made by the account identity key, so only a re-key (a
/// user-present act) moves a vault to a new document, and only forward.
///
/// **The checks** are what make the keys the account's, and the vault's. A
/// sealed envelope names no sender (HPKE base mode), so a device takes, and
/// seals, only keys the epoch's checks match. A thief holding a device's
/// sync keys can write a record sealing keys of its own, but can't sign an
/// epoch that commits to them. And whoever holds the account identity key
/// but never had the vault can sign an epoch, but can't make its holder
/// proof ([`keys_pairing::vault_seal::holder_proof`]), even with a keyfile
/// the vault shares with something else.
///
/// **The move proofs** ([`RekeyProof`]) are of the vault's move to this
/// epoch from each of the last documents it synced through
/// ([`MAX_MOVE_PROOFS`]), the latest first, so a device that missed a
/// re-key or a few finds the one from the document it is still on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultEpoch {
    binding: EpochBinding,
    checks: EpochChecks,
    moved_from: Vec<RekeyProof>,
    signature: Signature,
}

impl VaultEpoch {
    /// The account's statement that `vault_id`'s epoch `epoch` syncs through
    /// the document `access` writes to, under `factors`, moved there from the
    /// documents `moved_from` names, the latest first, with a proof made
    /// under each one's move key (none for a vault's first epoch; the first
    /// [`MAX_MOVE_PROOFS`] of more).
    /// A proof vouches for this epoch's checks as well as its document, so
    /// it is made here, beside the checks it covers.
    #[must_use]
    pub fn sign(
        account: &AccountKeys,
        vault_id: &VaultId,
        access: &WriteAccess,
        epoch: u64,
        factors: &VaultFactors,
        moved_from: &[LeftDocument],
    ) -> Self {
        let binding = EpochBinding {
            vault_id: *vault_id,
            doc_id: access.doc_id,
            epoch,
        };
        let checks = binding.checks(factors, &access.secret);
        let proofs = moved_from
            .iter()
            .take(MAX_MOVE_PROOFS)
            .map(|from| RekeyProof::make(from, &binding, &checks))
            .collect();
        Self::sign_checked(account, &binding, &checks, proofs)
    }

    /// This epoch as `account` signs it: the same document, number, checks
    /// and proofs, copied verbatim. For carrying an epoch the signer doesn't
    /// hold into another document.
    #[must_use]
    pub fn signed_again(&self, account: &AccountKeys) -> Self {
        Self::sign_checked(
            account,
            &self.binding,
            &self.checks,
            self.moved_from.clone(),
        )
    }

    /// The epoch with these fields as `account` signs them, verbatim: what
    /// [`Self::sign`] and [`Self::signed_again`] share.
    pub(super) fn sign_checked(
        account: &AccountKeys,
        binding: &EpochBinding,
        checks: &EpochChecks,
        moved_from: Vec<RekeyProof>,
    ) -> Self {
        let signature = epoch_fields(binding, checks, &moved_from, |fields| {
            account.sign_statement(SignedStatement::VaultEpoch, fields)
        });
        Self {
            binding: *binding,
            checks: *checks,
            moved_from,
            signature: signature.into(),
        }
    }

    /// The proofs of the move to this epoch's document, from the latest
    /// document it left back; none if the vault began here.
    #[must_use]
    pub fn moved_from(&self) -> &[RekeyProof] {
        &self.moved_from
    }

    /// The vault, the document and the epoch's number.
    #[must_use]
    pub fn binding(&self) -> EpochBinding {
        self.binding
    }

    #[must_use]
    pub fn vault_id(&self) -> VaultId {
        self.binding.vault_id
    }

    #[must_use]
    pub fn doc_id(&self) -> [u8; DOC_ID_BYTES] {
        self.binding.doc_id
    }

    #[must_use]
    pub fn epoch(&self) -> u64 {
        self.binding.epoch
    }

    /// What the epoch's keys must match.
    #[must_use]
    pub fn checks(&self) -> EpochChecks {
        self.checks
    }

    /// Whether `keyfile_key` is the one this epoch commits to.
    #[must_use]
    pub fn commits_to(&self, keyfile_key: &[u8; KEYFILE_KEY_BYTES]) -> bool {
        self.binding.commits_to(keyfile_key, &self.checks)
    }

    /// Reads an epoch's byte form, as [`FleetRecord::encode`] writes it, and
    /// checks it is signed by the account whose identity key is `identity`.
    ///
    /// # Errors
    /// [`RecordError::Malformed`] if it isn't a vault epoch's byte form,
    /// [`RecordError::NotAccountSigned`] if the account didn't sign it.
    pub fn open(
        bytes: &[u8],
        identity: &[u8; SIGNING_PUBLIC_KEY_BYTES],
    ) -> Result<Self, RecordError> {
        Self::read(&mut Reader(bytes), identity)
    }

    fn read(
        reader: &mut Reader<'_>,
        identity: &[u8; SIGNING_PUBLIC_KEY_BYTES],
    ) -> Result<Self, RecordError> {
        let epoch = Self {
            binding: EpochBinding::decode(reader)?,
            checks: EpochChecks {
                keyfile_commitment: reader.array()?,
                holder_proof: reader.array()?,
            },
            moved_from: {
                let [count] = reader.array()?;
                if usize::from(count) > MAX_MOVE_PROOFS {
                    return Err(RecordError::Malformed);
                }
                (0..count)
                    .map(|_| {
                        Ok(RekeyProof {
                            from_doc: reader.array()?,
                            mac: reader.array()?,
                        })
                    })
                    .collect::<Result<_, RecordError>>()?
            },
            signature: reader.array()?.into(),
        };
        reader.finish()?;
        if !epoch.verify(identity) {
            return Err(RecordError::NotAccountSigned);
        }
        Ok(epoch)
    }

    fn verify(&self, identity: &[u8; SIGNING_PUBLIC_KEY_BYTES]) -> bool {
        epoch_fields(&self.binding, &self.checks, &self.moved_from, |fields| {
            SignedStatement::VaultEpoch.verify(identity, fields, &self.signature)
        })
    }

    /// Its byte form: the vault, the document and the number, the checks,
    /// then how many documents it proves its move from, the proofs and the
    /// signature.
    fn encode(&self, out: &mut Vec<u8>) {
        self.binding.encode(out);
        out.extend_from_slice(&self.checks.keyfile_commitment);
        out.extend_from_slice(&self.checks.holder_proof);
        out.push(proof_count(&self.moved_from));
        for proof in &self.moved_from {
            out.extend_from_slice(&proof.from_doc);
            out.extend_from_slice(&proof.mac);
        }
        out.extend_from_slice(self.signature.as_slice());
    }
}

/// How many proofs an epoch carries, as its byte form and its signed fields
/// say it.
fn proof_count(moved_from: &[RekeyProof]) -> u8 {
    u8::try_from(moved_from.len()).expect("an epoch carries at most MAX_MOVE_PROOFS")
}

/// The fields the account signs in a vault epoch.
fn epoch_fields<R>(
    binding: &EpochBinding,
    checks: &EpochChecks,
    moved_from: &[RekeyProof],
    f: impl FnOnce(&[&[u8]]) -> R,
) -> R {
    let epoch = binding.epoch.to_be_bytes();
    let count = [proof_count(moved_from)];
    let mut fields: Vec<&[u8]> = vec![
        &[EPOCH_FIELDS_VERSION],
        &binding.vault_id,
        &binding.doc_id,
        &epoch,
        &checks.keyfile_commitment,
        &checks.holder_proof,
        &count,
    ];
    for proof in moved_from {
        fields.push(&proof.from_doc);
        fields.push(&proof.mac);
    }
    f(&fields)
}

/// How many documents an epoch proves its move from, at most: so a device
/// may miss seven re-keys in a row and still take the eighth up. Each is
/// checked only by a device still on its document, so a long list gives
/// nobody anything; it costs 64 bytes a document in the epoch and 32 in
/// each member's secrets.
pub const MAX_MOVE_PROOFS: usize = 8;

/// A document a vault left, and the move key that proves its moves to a
/// device still there.
#[derive(Debug, Clone)]
pub struct LeftDocument {
    pub doc_id: [u8; DOC_ID_BYTES],
    pub move_key: MoveKey,
}

/// The move keys of `left`, in its order, as a member's secrets hold them.
pub(super) fn move_keys(left: &[LeftDocument]) -> Vec<MoveKey> {
    left.iter().map(|left| left.move_key.clone()).collect()
}

impl From<&MovedFrom<'_>> for LeftDocument {
    fn from(from: &MovedFrom<'_>) -> Self {
        Self {
            doc_id: from.access.doc_id,
            move_key: MoveKey::of(from.keyfile_key, &from.access.secret),
        }
    }
}

/// Where a vault moved to a new epoch from: the document a holder held it
/// at, with its secret, and that epoch's keyfile key, which together prove
/// the move to whoever else holds the vault there.
pub struct MovedFrom<'a> {
    pub access: &'a WriteAccess,
    pub keyfile_key: &'a [u8; KEYFILE_KEY_BYTES],
}

/// The version of the fields the account identity key signs in a vault
/// epoch. Version 1 carried no keyfile commitment and a proof signed by the
/// old document's write secret, and version 2 no holder proof; neither is
/// read.
const EPOCH_FIELDS_VERSION: u8 = 3;

/// A holder's word that a vault moved on: the document it moved from, and a
/// MAC over the move under that document's move key
/// ([`keys_pairing::vault_seal::VaultMove`], which says why it names no
/// epoch for that document). The fleet gives that key
/// only to the vault's holders, then and since, so whoever holds the account
/// identity key, which signs the epoch, can't make one without having held
/// the vault too.
///
/// Two checks read it. **Claiming** a move off a document
/// ([`Self::claims_from`]) needs no key, and is enough to stop publishing
/// or sharing the old document: it fails safe. **Proving** it
/// ([`Self::proves`]) needs the old document's move key, which the old
/// keyfile key and the old document's secret give together, and is what a
/// device must see before it acts on a move.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RekeyProof {
    pub from_doc: [u8; DOC_ID_BYTES],
    pub mac: [u8; MOVE_PROOF_BYTES],
}

impl RekeyProof {
    /// The proof, by a holder of the vault at the document `from` names, that
    /// the vault moved to `to` under the keys `checks` match.
    fn make(from: &LeftDocument, to: &EpochBinding, checks: &EpochChecks) -> Self {
        Self {
            from_doc: from.doc_id,
            mac: from.move_key.proof(&vault_move(&from.doc_id, to, checks)),
        }
    }

    /// Whether this claims a move off `doc`. Says nothing of who made it.
    #[must_use]
    pub fn claims_from(&self, doc: &[u8; DOC_ID_BYTES]) -> bool {
        self.from_doc == *doc
    }

    /// Whether this proves the vault's move to `to` under the keys `checks`
    /// match, made under `from_key`, the move key of the document it moved
    /// from.
    #[must_use]
    pub fn proves(&self, from_key: &MoveKey, to: &EpochBinding, checks: &EpochChecks) -> bool {
        from_key.proves(&vault_move(&self.from_doc, to, checks), &self.mac)
    }
}

/// A vault's move from `from_doc` to `to`, as its proof covers it.
fn vault_move<'a>(
    from_doc: &'a [u8; DOC_ID_BYTES],
    to: &'a EpochBinding,
    checks: &'a EpochChecks,
) -> VaultMove<'a> {
    VaultMove {
        vault_id: &to.vault_id,
        from_doc,
        new_doc: &to.doc_id,
        new_epoch: to.epoch,
        new_commitment: &checks.keyfile_commitment,
        new_holder_proof: &checks.holder_proof,
    }
}

/// What a device says about itself. Times are microseconds since the Unix
/// epoch, by the device's own clock, for display only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceInfo {
    /// A lower-case identifier such as `macos`.
    pub platform: String,
    pub paired_at: u64,
    /// Rewritten at most hourly ([`super::LAST_SEEN_INTERVAL_MICROS`]).
    pub last_seen: u64,
}

/// A device's name: one name for it on every device of the account. Any
/// device may set it; the latest wins.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceName {
    pub device_id: DeviceId,
    pub name: String,
}

/// How a vault looks on every device of the account, including devices that
/// don't hold it. Any device may set it; the latest wins.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultLook {
    pub vault_id: VaultId,
    pub name: String,
    /// A lower-case identifier for the icon.
    pub icon: String,
    /// Red, green, blue.
    pub colour: [u8; COLOUR_BYTES],
}

/// Which epoch of a vault a device holds, and the copies it has. Written by
/// the device itself.
///
/// A device that lets the vault go (its sync switched off there) says so
/// with a released holding, which names no secrets and no copies; the form
/// refuses one that names either. It writes it, and publishes it to the
/// fleet document, before it takes its copy out of sync, so other devices'
/// last-copy guards stop counting it as a copy. A device switched on again writes a
/// fresh holding, not released. A release names its epoch like any
/// holding, so after a re-key that still lists the device as a member, it
/// writes its release again at the new epoch (or reads as waiting to sync
/// there, though never as a copy).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Holding {
    pub vault_id: VaultId,
    pub epoch: u64,
    /// The document the vault syncs through at that epoch, so a holding is
    /// of exactly one epoch even where two documents were signed for one
    /// epoch number.
    pub doc_id: [u8; DOC_ID_BYTES],
    /// Whether it holds that epoch's secrets, or so far only relays its
    /// encrypted copies.
    pub has_secrets: bool,
    /// The hash of the head of its own copy, once it has published one.
    pub own_head: Option<HeadHash>,
    /// The latest head it has from each peer, in ascending order of device
    /// id, at most [`MAX_PEER_HEADS`], never itself.
    pub peer_heads: Vec<(DeviceId, HeadHash)>,
    /// It has let the vault go and holds no copy of it.
    pub released: bool,
}

/// One of the account's settings: a value that follows the user to every
/// device. Any device may set it; the latest wins.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Setting {
    /// A lower-case identifier.
    pub name: String,
    pub value: Vec<u8>,
}

/// A fleet document record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FleetRecord {
    Enrolment(DeviceEnrolment),
    Tombstone(Tombstone),
    VaultEpoch(VaultEpoch),
    DeviceInfo(DeviceInfo),
    DeviceName(DeviceName),
    VaultLook(VaultLook),
    Holding(Holding),
    Setting(Setting),
    PersonPin(PersonPin),
    PersonRetired(PersonRetired),
    PersonName(PersonName),
    IssuedInvite(IssuedInvite),
    ReceivedInvite(ReceivedInvite),
    VaultSecrets(VaultSecrets),
    FleetSuccessor(FleetSuccessor),
    SuccessorSecrets(SuccessorSecrets),
    CarriedMembers(CarriedMembers),
    SealedAccountKeys(Box<SealedAccountKeys>),
    AccountReplacement(Box<AccountReplacement>),
    SwitchIntent(SwitchIntent),
    PersonRemoved(PersonRemoved),
    FriendshipLink(FriendshipLink),
    VaultPassword(Box<VaultPassword>),
}

impl FleetRecord {
    #[must_use]
    pub fn kind(&self) -> FleetKind {
        match self {
            Self::Enrolment(_) => FleetKind::Enrolment,
            Self::Tombstone(_) => FleetKind::Tombstone,
            Self::VaultEpoch(_) => FleetKind::VaultEpoch,
            Self::DeviceInfo(_) => FleetKind::DeviceInfo,
            Self::DeviceName(_) => FleetKind::DeviceName,
            Self::VaultLook(_) => FleetKind::VaultLook,
            Self::Holding(_) => FleetKind::Holding,
            Self::Setting(_) => FleetKind::Setting,
            Self::PersonPin(_) => FleetKind::PersonPin,
            Self::PersonRetired(_) => FleetKind::PersonRetired,
            Self::PersonName(_) => FleetKind::PersonName,
            Self::IssuedInvite(_) => FleetKind::IssuedInvite,
            Self::ReceivedInvite(_) => FleetKind::ReceivedInvite,
            Self::VaultSecrets(_) => FleetKind::VaultSecrets,
            Self::FleetSuccessor(_) => FleetKind::FleetSuccessor,
            Self::SuccessorSecrets(_) => FleetKind::SuccessorSecrets,
            Self::CarriedMembers(_) => FleetKind::CarriedMembers,
            Self::SealedAccountKeys(_) => FleetKind::SealedAccountKeys,
            Self::AccountReplacement(_) => FleetKind::AccountReplacement,
            Self::SwitchIntent(_) => FleetKind::SwitchIntent,
            Self::PersonRemoved(_) => FleetKind::PersonRemoved,
            Self::FriendshipLink(_) => FleetKind::FriendshipLink,
            Self::VaultPassword(_) => FleetKind::VaultPassword,
        }
    }

    /// Whether the account makes this record, so it counts on its
    /// signature whoever writes it: the identity key's, or for a
    /// replacement the recovery key's (which a reader checks, knowing the
    /// account). An enrolment also carries its device's signature, which
    /// [`DeviceEnrolment::open`] checks.
    #[must_use]
    pub fn is_the_accounts(&self) -> bool {
        matches!(
            self,
            Self::Enrolment(_)
                | Self::Tombstone(_)
                | Self::VaultEpoch(_)
                | Self::PersonPin(_)
                | Self::PersonRetired(_)
                | Self::FleetSuccessor(_)
                | Self::CarriedMembers(_)
                | Self::AccountReplacement(_)
                | Self::PersonRemoved(_)
                | Self::FriendshipLink(_)
        )
    }

    /// The same statement signed by `account` instead: what replacing the
    /// account's keys re-issues. `None` for a record a device makes (its
    /// own word, which the account key never signed) and for a fleet
    /// successor or replacement (which names the document it leaves, so the
    /// replacement writes its own).
    ///
    /// # Errors
    /// [`RecordError::Invalid`] if `account` can't sign it: an enrolment or
    /// pin whose keys are `account`'s own.
    pub fn signed_again(&self, account: &AccountKeys) -> Result<Option<Self>, RecordError> {
        Ok(Some(match self {
            Self::Enrolment(enrolment) => Self::Enrolment(
                DeviceEnrolment::sign(account, &enrolment.request())
                    .map_err(|_| RecordError::Invalid)?,
            ),
            Self::Tombstone(tombstone) => {
                Self::Tombstone(Tombstone::sign(account, &tombstone.device_id()))
            }
            Self::VaultEpoch(epoch) => Self::VaultEpoch(epoch.signed_again(account)),
            Self::PersonPin(pin) => Self::PersonPin(PersonPin::sign(
                account,
                &pin.person_id(),
                pin.keys(),
                &pin.verified_by(),
                pin.verified_at(),
            )?),
            Self::PersonRetired(retired) => {
                Self::PersonRetired(PersonRetired::sign(account, &retired.person_id()))
            }
            Self::CarriedMembers(carried) => Self::CarriedMembers(CarriedMembers::sign(
                account,
                &carried.binding(),
                carried.members().iter().copied(),
            )?),
            Self::PersonRemoved(removed) => {
                Self::PersonRemoved(PersonRemoved::sign(account, &removed.person_id()))
            }
            Self::FriendshipLink(link) => Self::FriendshipLink(FriendshipLink::sign(
                account,
                &link.person_id(),
                link.place().clone(),
            )?),
            Self::FleetSuccessor(_)
            | Self::AccountReplacement(_)
            | Self::DeviceInfo(_)
            | Self::DeviceName(_)
            | Self::VaultLook(_)
            | Self::Holding(_)
            | Self::Setting(_)
            | Self::PersonName(_)
            | Self::IssuedInvite(_)
            | Self::ReceivedInvite(_)
            | Self::VaultSecrets(_)
            | Self::SuccessorSecrets(_)
            | Self::SealedAccountKeys(_)
            | Self::SwitchIntent(_)
            | Self::VaultPassword(_) => return Ok(None),
        }))
    }

    /// What the record is about: its kind's wire byte and its subject. A
    /// writer's records in one slot share one entry, the newest standing.
    #[must_use]
    pub fn slot(&self) -> Vec<u8> {
        let mut slot = vec![StatementKind::Fleet(self.kind()).wire()];
        match self {
            Self::Enrolment(enrolment) => slot.extend_from_slice(enrolment.device_id().as_bytes()),
            Self::Tombstone(tombstone) => slot.extend_from_slice(tombstone.device_id.as_bytes()),
            Self::VaultEpoch(epoch) => slot.extend_from_slice(&epoch.vault_id()),
            Self::DeviceInfo(_) => {}
            Self::DeviceName(name) => slot.extend_from_slice(name.device_id.as_bytes()),
            Self::VaultLook(look) => slot.extend_from_slice(&look.vault_id),
            Self::Holding(holding) => slot.extend_from_slice(&holding.vault_id),
            Self::Setting(setting) => slot.extend_from_slice(setting.name.as_bytes()),
            Self::PersonPin(pin) => slot.extend_from_slice(&pin.person_id()),
            Self::PersonRetired(retired) => slot.extend_from_slice(&retired.person_id()),
            Self::PersonName(name) => slot.extend_from_slice(&name.person_id),
            // One slot per invite, so a device can hold several for one
            // Person and a newer one doesn't hide an older that is still
            // outstanding.
            Self::IssuedInvite(issued) => {
                slot.extend_from_slice(&issued.person_id);
                slot.extend_from_slice(&issued.invite.invite_id);
            }
            Self::ReceivedInvite(received) => {
                slot.extend_from_slice(&received.person_id);
                slot.extend_from_slice(&received.invite.invite_id);
            }
            // One slot per (vault, member) for each writer, so a member's
            // secrets at a new epoch replace that writer's at the old.
            Self::VaultSecrets(secrets) => {
                for part in secrets.subject() {
                    slot.extend_from_slice(part);
                }
            }
            Self::FleetSuccessor(successor) => {
                for part in successor.subject() {
                    slot.extend_from_slice(part);
                }
            }
            // One slot per (successor, member) for each writer.
            Self::SuccessorSecrets(secrets) => {
                for part in secrets.subject() {
                    slot.extend_from_slice(part);
                }
            }
            Self::CarriedMembers(carried) => slot.extend_from_slice(&carried.subject()),
            Self::AccountReplacement(replacement) => {
                slot.extend_from_slice(&replacement.subject());
            }
            // One slot per member for each writer.
            Self::SealedAccountKeys(sealed) => {
                for part in sealed.subject() {
                    slot.extend_from_slice(part);
                }
            }
            // One slot per (vault, device) for each writer.
            Self::SwitchIntent(intent) => {
                for part in intent.subject() {
                    slot.extend_from_slice(part);
                }
            }
            Self::PersonRemoved(removed) => slot.extend_from_slice(&removed.person_id()),
            Self::FriendshipLink(link) => slot.extend_from_slice(&link.person_id()),
            // Two slots per vault for each writer.
            Self::VaultPassword(password) => slot.extend_from_slice(&password.subject()),
        }
        slot
    }

    /// The byte form.
    ///
    /// # Errors
    /// [`RecordError::Invalid`] if a field isn't in its canonical form or is
    /// over its limit. Names are written as [`sanitize_display_name`] leaves
    /// them, so pass a name through it first.
    pub fn encode(&self) -> Result<Vec<u8>, RecordError> {
        let mut out = Vec::new();
        match self {
            Self::Enrolment(enrolment) => out.extend_from_slice(&enrolment.to_bytes()),
            Self::Tombstone(tombstone) => {
                out.extend_from_slice(tombstone.device_id.as_bytes());
                out.extend_from_slice(tombstone.signature.as_slice());
            }
            Self::VaultEpoch(epoch) => epoch.encode(&mut out),
            Self::DeviceInfo(info) => {
                out.extend_from_slice(&info.paired_at.to_be_bytes());
                out.extend_from_slice(&info.last_seen.to_be_bytes());
                push_field(&mut out, identifier(&info.platform, MAX_PLATFORM_BYTES)?);
            }
            Self::DeviceName(name) => {
                out.extend_from_slice(name.device_id.as_bytes());
                push_field(&mut out, display_name(&name.name)?);
            }
            Self::VaultLook(look) => {
                out.extend_from_slice(&look.vault_id);
                out.extend_from_slice(&look.colour);
                push_field(&mut out, identifier(&look.icon, MAX_ICON_BYTES)?);
                push_field(&mut out, display_name(&look.name)?);
            }
            Self::Holding(holding) => encode_holding(&mut out, holding)?,
            Self::Setting(setting) => {
                push_field(&mut out, identifier(&setting.name, MAX_SETTING_NAME_BYTES)?);
                if setting.value.len() > MAX_SETTING_VALUE_BYTES {
                    return Err(RecordError::Invalid);
                }
                push_field(&mut out, &setting.value);
            }
            Self::PersonPin(pin) => pin.encode(&mut out),
            Self::PersonRetired(retired) => retired.encode(&mut out),
            Self::PersonName(name) => name.encode(&mut out)?,
            Self::IssuedInvite(issued) => issued.encode(&mut out)?,
            Self::ReceivedInvite(received) => received.encode(&mut out)?,
            Self::VaultSecrets(secrets) => secrets.encode(&mut out)?,
            Self::FleetSuccessor(successor) => successor.encode(&mut out),
            Self::SuccessorSecrets(secrets) => secrets.encode(&mut out)?,
            Self::CarriedMembers(carried) => carried.encode(&mut out)?,
            Self::SealedAccountKeys(sealed) => sealed.encode(&mut out),
            Self::AccountReplacement(replacement) => replacement.encode(&mut out)?,
            Self::SwitchIntent(intent) => intent.encode(&mut out),
            Self::PersonRemoved(removed) => removed.encode(&mut out),
            Self::FriendshipLink(link) => link.encode(&mut out)?,
            Self::VaultPassword(password) => password.encode(&mut out),
        }
        debug_assert!(out.len() <= max_record_bytes(self.kind()));
        Ok(out)
    }

    /// Reads a record of `kind` from `payload`, checking the account
    /// identity key's signature on the records it makes.
    ///
    /// # Errors
    /// [`RecordError`] if it isn't the record's canonical byte form, or an
    /// account record isn't signed by `identity`.
    pub fn decode(
        kind: FleetKind,
        payload: &[u8],
        identity: &[u8; SIGNING_PUBLIC_KEY_BYTES],
    ) -> Result<Self, RecordError> {
        let mut reader = Reader(payload);
        let record = match kind {
            FleetKind::Enrolment => {
                Self::Enrolment(DeviceEnrolment::open(reader.rest(), identity)?)
            }
            FleetKind::Tombstone => {
                let tombstone = Tombstone {
                    device_id: reader.device_id()?,
                    signature: reader.array()?.into(),
                };
                reader.finish()?;
                if !tombstone.verify(identity) {
                    return Err(RecordError::NotAccountSigned);
                }
                Self::Tombstone(tombstone)
            }
            FleetKind::VaultEpoch => Self::VaultEpoch(VaultEpoch::read(&mut reader, identity)?),
            FleetKind::DeviceInfo => {
                let paired_at = reader.u64()?;
                let last_seen = reader.u64()?;
                let platform = reader.identifier(MAX_PLATFORM_BYTES)?;
                reader.finish()?;
                Self::DeviceInfo(DeviceInfo {
                    platform,
                    paired_at,
                    last_seen,
                })
            }
            FleetKind::DeviceName => {
                let device_id = reader.device_id()?;
                let name = reader.display_name()?;
                reader.finish()?;
                Self::DeviceName(DeviceName { device_id, name })
            }
            FleetKind::VaultLook => {
                let vault_id = reader.array()?;
                let colour = reader.array()?;
                let icon = reader.identifier(MAX_ICON_BYTES)?;
                let name = reader.display_name()?;
                reader.finish()?;
                Self::VaultLook(VaultLook {
                    vault_id,
                    name,
                    icon,
                    colour,
                })
            }
            FleetKind::Holding => {
                let holding = decode_holding(&mut reader)?;
                reader.finish()?;
                Self::Holding(holding)
            }
            FleetKind::Setting => {
                let setting = decode_setting(&mut reader)?;
                reader.finish()?;
                Self::Setting(setting)
            }
            FleetKind::PersonPin => Self::PersonPin(PersonPin::decode(&mut reader, identity)?),
            FleetKind::PersonRetired => {
                Self::PersonRetired(PersonRetired::decode(&mut reader, identity)?)
            }
            FleetKind::PersonName => Self::PersonName(PersonName::decode(&mut reader)?),
            FleetKind::IssuedInvite => {
                Self::IssuedInvite(IssuedInvite::decode(&mut reader, identity)?)
            }
            FleetKind::ReceivedInvite => {
                Self::ReceivedInvite(ReceivedInvite::decode(&mut reader, identity)?)
            }
            FleetKind::VaultSecrets => Self::VaultSecrets(VaultSecrets::decode(&mut reader)?),
            FleetKind::FleetSuccessor => {
                Self::FleetSuccessor(FleetSuccessor::decode(&mut reader, identity)?)
            }
            FleetKind::SuccessorSecrets => {
                Self::SuccessorSecrets(SuccessorSecrets::decode(&mut reader)?)
            }
            FleetKind::CarriedMembers => {
                Self::CarriedMembers(CarriedMembers::decode(&mut reader, identity)?)
            }
            FleetKind::SealedAccountKeys => {
                Self::SealedAccountKeys(Box::new(SealedAccountKeys::decode(&mut reader)?))
            }
            FleetKind::AccountReplacement => {
                let replacement = AccountReplacement::decode(&mut reader, identity)?;
                if replacement.successor().epoch() != REPLACEMENT_EPOCH {
                    return Err(RecordError::Malformed);
                }
                Self::AccountReplacement(Box::new(replacement))
            }
            FleetKind::SwitchIntent => Self::SwitchIntent(SwitchIntent::decode(&mut reader)?),
            FleetKind::PersonRemoved => {
                Self::PersonRemoved(PersonRemoved::decode(&mut reader, identity)?)
            }
            FleetKind::FriendshipLink => {
                Self::FriendshipLink(FriendshipLink::decode(&mut reader, identity)?)
            }
            FleetKind::VaultPassword => {
                Self::VaultPassword(Box::new(VaultPassword::decode(&mut reader)?))
            }
        };
        Ok(record)
    }
}

fn encode_holding(out: &mut Vec<u8>, holding: &Holding) -> Result<(), RecordError> {
    if !peers_are_canonical(&holding.peer_heads) || !release_holds_nothing(holding) {
        return Err(RecordError::Invalid);
    }
    out.extend_from_slice(&holding.vault_id);
    out.extend_from_slice(&holding.epoch.to_be_bytes());
    out.extend_from_slice(&holding.doc_id);
    let mut flags = 0;
    if holding.has_secrets {
        flags |= HOLDS_SECRETS;
    }
    if holding.own_head.is_some() {
        flags |= HAS_OWN_HEAD;
    }
    if holding.released {
        flags |= RELEASED;
    }
    out.push(flags);
    if let Some(head) = &holding.own_head {
        out.extend_from_slice(head);
    }
    out.push(u8::try_from(holding.peer_heads.len()).map_err(|_| RecordError::Invalid)?);
    for (device, head) in &holding.peer_heads {
        out.extend_from_slice(device.as_bytes());
        out.extend_from_slice(head);
    }
    Ok(())
}

fn decode_setting(reader: &mut Reader<'_>) -> Result<Setting, RecordError> {
    let name = reader.identifier(MAX_SETTING_NAME_BYTES)?;
    let value = reader.field()?;
    if value.len() > MAX_SETTING_VALUE_BYTES {
        return Err(RecordError::Malformed);
    }
    Ok(Setting {
        name,
        value: value.to_vec(),
    })
}

fn decode_holding(reader: &mut Reader<'_>) -> Result<Holding, RecordError> {
    let vault_id = reader.array()?;
    let epoch = reader.u64()?;
    let doc_id = reader.array()?;
    let [flags] = reader.array()?;
    if flags & !(HOLDS_SECRETS | HAS_OWN_HEAD | RELEASED) != 0 {
        return Err(RecordError::Malformed);
    }
    let own_head = if flags & HAS_OWN_HEAD == 0 {
        None
    } else {
        Some(reader.array()?)
    };
    let [count] = reader.array()?;
    let mut peer_heads = Vec::with_capacity(usize::from(count).min(MAX_PEER_HEADS));
    for _ in 0..count {
        peer_heads.push((reader.device_id()?, reader.array()?));
    }
    let holding = Holding {
        vault_id,
        epoch,
        doc_id,
        has_secrets: flags & HOLDS_SECRETS != 0,
        own_head,
        peer_heads,
        released: flags & RELEASED != 0,
    };
    if !peers_are_canonical(&holding.peer_heads) || !release_holds_nothing(&holding) {
        return Err(RecordError::Malformed);
    }
    Ok(holding)
}

/// A released holding names no secrets and no copies: it holds nothing.
fn release_holds_nothing(holding: &Holding) -> bool {
    !holding.released
        || (!holding.has_secrets && holding.own_head.is_none() && holding.peer_heads.is_empty())
}

/// At most [`MAX_PEER_HEADS`], in strictly ascending order of device id.
/// (That the signer isn't among them is the reader's to check: the record
/// doesn't know who signs it.)
fn peers_are_canonical(peers: &[(DeviceId, HeadHash)]) -> bool {
    peers.len() <= MAX_PEER_HEADS && peers.windows(2).all(|pair| pair[0].0 < pair[1].0)
}

/// `name` if it is a name as [`sanitize_display_name`] leaves it, and not
/// empty.
pub(crate) fn display_name(name: &str) -> Result<&[u8], RecordError> {
    if name.is_empty() || sanitize_display_name(name) != name {
        return Err(RecordError::Invalid);
    }
    debug_assert!(name.len() <= MAX_DISPLAY_NAME_BYTES);
    Ok(name.as_bytes())
}

/// `text` if it is a non-empty identifier of lower-case ASCII letters,
/// digits, `.`, `_` and `-`, at most `max` bytes.
fn identifier(text: &str, max: usize) -> Result<&[u8], RecordError> {
    let fits = !text.is_empty()
        && text.len() <= max
        && text
            .bytes()
            .all(|byte| matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-'));
    if fits {
        Ok(text.as_bytes())
    } else {
        Err(RecordError::Invalid)
    }
}

pub(crate) fn push_field(out: &mut Vec<u8>, field: &[u8]) {
    let length = u16::try_from(field.len()).expect("fields are capped far below 64 KiB");
    out.extend_from_slice(&length.to_be_bytes());
    out.extend_from_slice(field);
}

/// A long length prefix: a 4-byte big-endian length, for a field that can
/// pass 64 KiB (a backup's vault file or keyfile, a backup key record).
pub(crate) const LONG_LENGTH_BYTES: usize = 4;

/// A field under a [`LONG_LENGTH_BYTES`] length.
///
/// # Errors
/// [`RecordError::Invalid`] if it is longer than a 4-byte length counts.
pub(crate) fn push_long_field(out: &mut Vec<u8>, field: &[u8]) -> Result<(), RecordError> {
    let length = u32::try_from(field.len()).map_err(|_| RecordError::Invalid)?;
    out.extend_from_slice(&length.to_be_bytes());
    out.extend_from_slice(field);
    Ok(())
}

/// Reads a byte form front to back.
pub(crate) struct Reader<'a>(pub(crate) &'a [u8]);

impl<'a> Reader<'a> {
    /// A device id.
    pub(crate) fn device_id(&mut self) -> Result<DeviceId, RecordError> {
        self.array().map(KeyId::from_bytes)
    }

    pub(crate) fn array<const N: usize>(&mut self) -> Result<[u8; N], RecordError> {
        self.array_ref().copied()
    }

    /// The next `N` bytes, borrowed: for a secret, which the caller copies
    /// once, into its own wiped home.
    pub(crate) fn array_ref<const N: usize>(&mut self) -> Result<&'a [u8; N], RecordError> {
        let (array, rest) = self
            .0
            .split_first_chunk::<N>()
            .ok_or(RecordError::Malformed)?;
        self.0 = rest;
        Ok(array)
    }

    pub(crate) fn u64(&mut self) -> Result<u64, RecordError> {
        Ok(u64::from_be_bytes(self.array()?))
    }

    pub(crate) fn field(&mut self) -> Result<&'a [u8], RecordError> {
        let length = usize::from(u16::from_be_bytes(self.array()?));
        self.take(length)
    }

    /// A field under a [`LONG_LENGTH_BYTES`] length.
    pub(crate) fn long_field(&mut self) -> Result<&'a [u8], RecordError> {
        let length = u32::from_be_bytes(self.array()?);
        self.take(usize::try_from(length).map_err(|_| RecordError::Malformed)?)
    }

    /// The next `length` bytes.
    pub(crate) fn take(&mut self, length: usize) -> Result<&'a [u8], RecordError> {
        let (field, rest) = self
            .0
            .split_at_checked(length)
            .ok_or(RecordError::Malformed)?;
        self.0 = rest;
        Ok(field)
    }

    pub(crate) fn text(&mut self) -> Result<&'a str, RecordError> {
        std::str::from_utf8(self.field()?).map_err(|_| RecordError::Malformed)
    }

    pub(crate) fn display_name(&mut self) -> Result<String, RecordError> {
        let name = self.text()?;
        display_name(name).map_err(|_| RecordError::Malformed)?;
        Ok(name.to_owned())
    }

    fn identifier(&mut self, max: usize) -> Result<String, RecordError> {
        let text = self.text()?;
        identifier(text, max).map_err(|_| RecordError::Malformed)?;
        Ok(text.to_owned())
    }

    /// Everything left, which the caller reads whole.
    pub(crate) fn rest(&mut self) -> &'a [u8] {
        std::mem::take(&mut self.0)
    }

    pub(crate) fn finish(&self) -> Result<(), RecordError> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(RecordError::Malformed)
        }
    }
}
