//! Replacing the account's keys after a device holding them was lost or
//! stolen.
//!
//! **The replacement** ([`AccountReplacement`]) is the successor of a fleet
//! document that moves the account to new identity and encryption keys,
//! authorised by the recovery key, which no device holds, or, where the
//! user has no recovery code, by the identity key being replaced
//! ([`ReplacementAuthority`]). It carries a
//! [`FleetSuccessor`] signed by the *new* identity key (the document it
//! leaves, the new epoch and the check naming the new document and fleet
//! key), the new encryption key, the enrolment of the device that ran the
//! replacement and the devices that remain, and the authority's signature
//! over all of that and the identity key it replaces; the recovery key also
//! signs in the backup generation it raises the account to
//! ([`AccountReplacement::generation`]), so a backup key record's chain
//! counts each of its links once. The remover's
//! enrolment travels in the replacement, under that signature, rather than
//! being looked up in the document: the old identity key can sign an
//! enrolment that clashes with any device's, which would leave a reader no
//! remover to follow. Who remains is the user's choice, never read from the
//! fleet: with the old identity key a thief can enrol devices of its own and
//! tombstone yours, and nothing tells its tombstone from an honest one.
//!
//! **Ranking.** A recovery-signed replacement outranks any other, then one
//! the old identity key signed, then a plain successor; within one
//! authority the higher check. Only a recovery-signed
//! replacement reinstates: the device that ran it, and the remaining
//! devices it seals the new fleet key to, count for following it even where
//! the old identity key (which the lost device holds) has tombstoned them.
//! One the old identity key signed counts only from a current remover, for
//! current devices, as a plain successor does; and as the lost device holds
//! that key too, it can race one of its own, which only the recovery code
//! then outranks.
//!
//! **A replacement starts the account's fleet epochs again**
//! ([`REPLACEMENT_EPOCH`]). Epochs order the moves one identity key signs,
//! and a replacement is the last thing that key's account reads: it names
//! the identity key it replaces and the document it leaves, so nothing it
//! says can count anywhere the account goes afterwards. So however high the
//! old key took the count, the account can always be moved off it.
//!
//! **Sealed account keys** ([`SealedAccountKeys`]): the device that replaces
//! the account's identity and encryption keys seals the new ones to each
//! remaining device's vault key, in the new fleet document, in its own word,
//! one record per member. The vault key is behind the app's unlock, so a
//! locked device follows the account and relays, but takes the new keys up,
//! and can sign as the account again, only once the app is next unlocked on
//! it.
//!
//! **What an envelope is for is bound in** as HPKE's associated data: the
//! fleet document it is written into, the new account identity key, the
//! sealer and the member. So it opens only in the document and record it
//! was sealed for. The envelope is HPKE base mode, which names no sender:
//! anyone with a member's vault public key can seal to it, and the sealer
//! is only the record's signature. So a member takes up what opens only if
//! it is exactly the account the followed replacement's authority signed,
//! its identity and encryption keys, under the recovery key the member
//! already holds: the recovery key is the account's, and no replacement
//! changes it.
//!
//! The byte form: `identity ‖ member ‖ sealed`, the member a device id, the
//! sealed field an envelope of an account's stored
//! form ([`SEALED_ACCOUNT_KEYS_BYTES`] long).

use crate::signature::Signature;
use keys_pairing::backup::GENERATION_BYTES;
use keys_pairing::hybrid::{KEM_PUBLIC_BYTES, KEY_ID_BYTES, KemPublic, KeyId};
use keys_pairing::keys::{
    RECOVERY_PUBLIC_KEY_BYTES, RECOVERY_SIGNATURE_BYTES, SIGNATURE_BYTES, SIGNING_PUBLIC_KEY_BYTES,
    signing_public_key_is_usable,
};
use keys_pairing::vault_seal::{SEALED_ACCOUNT_KEYS_BYTES, seal_account_keys};
use keys_pairing::{
    AccountKeys, AccountPublicKeys, DeviceVaultKey, FleetKey, RecoverySecret, RecoveryStatement,
    SignedStatement,
};

use super::SealError;
use super::carried::device_ids_are_canonical;
use super::record::{DeviceId, LENGTH_BYTES, Reader, RecordError, concat_ids, push_field};
use super::secrets::SealSecretsError;
use super::successor::{FleetSuccessor, SUCCESSOR_BYTES, SuccessorSecrets};
use crate::DeviceEnrolment;
use crate::enrolment::ENROLMENT_BYTES;
use crate::statement::DOC_ID_BYTES;

/// The version of the fields a replacement's authority signs. Version 1
/// named an X25519 encryption key, version 2 had the recovery key sign no
/// backup generation, version 3 named the survivors by their signing keys
/// where their ids now stand; none is read.
const REPLACEMENT_FIELDS_VERSION: u8 = 4;
/// Length of a replacement's authority byte.
pub(crate) const AUTHORITY_BYTES: usize = 1;
/// The byte form of [`ReplacementAuthority::Recovery`].
const AUTHORITY_RECOVERY: u8 = 1;
/// The byte form of [`ReplacementAuthority::AccountKey`].
const AUTHORITY_ACCOUNT_KEY: u8 = 2;
/// The recovery key's authorisation: the generation it raises the account
/// to and its SLH-DSA signature.
pub(crate) const RECOVERY_AUTHORISATION_BYTES: usize = GENERATION_BYTES + RECOVERY_SIGNATURE_BYTES;
/// The longer of the two authorisations after the authority byte: the
/// recovery key's, or the old identity key's composite signature.
const LONGEST_AUTHORISATION_BYTES: usize = if RECOVERY_AUTHORISATION_BYTES > SIGNATURE_BYTES {
    RECOVERY_AUTHORISATION_BYTES
} else {
    SIGNATURE_BYTES
};
/// A replacement's longest length besides its survivors: the new identity
/// and encryption keys, the remover's enrolment, the authority and the
/// longer of its authorisations, the survivors' length, and the successor (the
/// document it leaves, its epoch, its check and the new identity key's
/// signature).
const REPLACEMENT_FIXED_BYTES: usize = SIGNING_PUBLIC_KEY_BYTES
    + KEM_PUBLIC_BYTES
    + ENROLMENT_BYTES
    + AUTHORITY_BYTES
    + LONGEST_AUTHORISATION_BYTES
    + LENGTH_BYTES
    + SUCCESSOR_BYTES;
/// The most devices a replacement can name as remaining, the one running
/// it among them: enough for an account of the most devices it supports
/// ([`super::MAX_ACCOUNT_DEVICES`]) to lose one and keep the rest.
pub const MAX_SURVIVORS: usize = 15;
/// The fleet epoch of the document a replacement moves the account to: the
/// first one a move leads to. No replacement has another.
pub const REPLACEMENT_EPOCH: u64 = 1;
/// The longest replacement: one the recovery key signed, naming the most
/// survivors.
pub(crate) const MAX_REPLACEMENT_BYTES: usize =
    REPLACEMENT_FIXED_BYTES + MAX_SURVIVORS * KEY_ID_BYTES;

/// Labels the associated data, so it reads as nothing else.
const BINDING_LABEL: &[u8] = b"keys sealed account keys binding";
/// Length of the associated data.
const BINDING_BYTES: usize =
    BINDING_LABEL.len() + DOC_ID_BYTES + SIGNING_PUBLIC_KEY_BYTES + 2 * KEY_ID_BYTES;

/// A sealed account keys record's byte form: the new identity key, the
/// member and the sealed keys.
pub(super) const SEALED_KEYS_RECORD_BYTES: usize =
    SIGNING_PUBLIC_KEY_BYTES + KEY_ID_BYTES + SEALED_ACCOUNT_KEYS_BYTES;

/// The account's replacement keys, sealed by the device that replaced them
/// for one member.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedAccountKeys {
    identity: [u8; SIGNING_PUBLIC_KEY_BYTES],
    member: DeviceId,
    sealed: [u8; SEALED_ACCOUNT_KEYS_BYTES],
}

impl SealedAccountKeys {
    /// `account`, sealed by this device (`sealer`) for `member`, to be
    /// written into the fleet document `doc_id`. The envelope names no
    /// sealer of its own: the record's signature is the sealer's word.
    ///
    /// # Errors
    /// [`SealSecretsError::Seal`] if sealing fails.
    pub fn seal(
        doc_id: &[u8; DOC_ID_BYTES],
        account: &AccountKeys,
        sealer: &DeviceId,
        member: &DeviceEnrolment,
    ) -> Result<Self, SealSecretsError> {
        let identity = account.identity_public_key();
        let member_id = member.device_id();
        let aad = binding(doc_id, &identity, sealer, &member_id);
        let envelope = seal_account_keys(member.device_keys(), &aad, account)?;
        Ok(Self {
            identity,
            member: member_id,
            sealed: envelope,
        })
    }

    /// The replacement account keys, for this device (`me`, with vault key
    /// `vault_key`), as the record signed by `sealer` in the fleet document
    /// `doc_id` holds them. `None` unless the record is for `me`, opens for
    /// exactly this, and holds exactly the account `expected`: the identity
    /// and encryption keys the replacement being followed signed, under the
    /// recovery key `me` already holds. So an envelope anyone sealed to `me`
    /// (base mode names no sender) holds nothing `me` takes up unless it is
    /// the account the replacement's authority named.
    #[must_use]
    pub fn open(
        &self,
        doc_id: &[u8; DOC_ID_BYTES],
        me: &DeviceId,
        vault_key: &DeviceVaultKey,
        sealer: &DeviceId,
        expected: &AccountPublicKeys,
    ) -> Option<AccountKeys> {
        if self.member != *me || self.identity != expected.identity {
            return None;
        }
        let aad = binding(doc_id, &self.identity, sealer, me);
        let account = vault_key.open_account_keys(&aad, &self.sealed)?;
        (account.public_keys() == *expected).then_some(account)
    }

    /// The account identity key of the keys sealed.
    #[must_use]
    pub fn identity(&self) -> [u8; SIGNING_PUBLIC_KEY_BYTES] {
        self.identity
    }

    /// The device they are sealed to.
    #[must_use]
    pub fn member(&self) -> DeviceId {
        self.member
    }

    /// The record's subject within its kind: the member.
    pub(super) fn subject(&self) -> [&[u8]; 1] {
        [self.member.as_bytes()]
    }

    pub(super) fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.identity);
        out.extend_from_slice(self.member.as_bytes());
        out.extend_from_slice(&self.sealed);
    }

    pub(super) fn decode(reader: &mut Reader<'_>) -> Result<Self, RecordError> {
        let sealed = Self {
            identity: reader.array()?,
            member: reader.device_id()?,
            sealed: reader.array()?,
        };
        reader.finish()?;
        // A key, so one key has one spelling here.
        if !signing_public_key_is_usable(&sealed.identity) {
            return Err(RecordError::Malformed);
        }
        Ok(sealed)
    }
}

/// The associated data an envelope of the account keys `identity` names,
/// sealed by `sealer` for `member` in the fleet document `doc_id`, binds:
/// the label, the document, the identity key, the sealer and the member,
/// every field fixed in length.
fn binding(
    doc_id: &[u8; DOC_ID_BYTES],
    identity: &[u8; SIGNING_PUBLIC_KEY_BYTES],
    sealer: &DeviceId,
    member: &DeviceId,
) -> [u8; BINDING_BYTES] {
    let mut out = [0; BINDING_BYTES];
    let mut at = 0;
    for field in [
        BINDING_LABEL,
        doc_id,
        identity,
        sealer.as_bytes(),
        member.as_bytes(),
    ] {
        out[at..at + field.len()].copy_from_slice(field);
        at += field.len();
    }
    out
}

/// The keys a replacement moves the account to, as its authority signed
/// them: what a device following it carries to the new document, where
/// the account keys sealed to it must be exactly these
/// ([`SealedAccountKeys::open`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplacedBy {
    pub identity: [u8; SIGNING_PUBLIC_KEY_BYTES],
    pub encryption: KemPublic,
}

impl ReplacedBy {
    /// The new account's public keys, under the account's recovery key
    /// `recovery`, which no replacement changes.
    #[must_use]
    pub fn account(&self, recovery: &[u8; RECOVERY_PUBLIC_KEY_BYTES]) -> AccountPublicKeys {
        AccountPublicKeys {
            identity: self.identity,
            recovery: *recovery,
            encryption: self.encryption.clone(),
        }
    }
}

/// What authorised a replacement, the lower first: a recovery-signed one
/// outranks one the old identity key signed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ReplacementAuthority {
    /// The identity key being replaced, for a user without the recovery
    /// code. A lost device holding that key can sign one too.
    AccountKey,
    /// The recovery key, which no device holds.
    Recovery,
}

/// A replacement's authority with what it signed into the replacement and
/// its signature, which is as long as that authority's signatures are.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Authorisation {
    /// The recovery key: the backup generation it raises the account to,
    /// and its SLH-DSA signature, over that too.
    Recovery {
        generation: u32,
        signature: Box<[u8; RECOVERY_SIGNATURE_BYTES]>,
    },
    /// The replaced identity key's signature, boxed as the recovery key's
    /// is, so neither kind leaves the space of the other's signature
    /// unwritten.
    AccountKey(Signature),
}

impl Authorisation {
    fn authority(&self) -> ReplacementAuthority {
        match self {
            Self::Recovery { .. } => ReplacementAuthority::Recovery,
            Self::AccountKey(_) => ReplacementAuthority::AccountKey,
        }
    }

    fn generation(&self) -> Option<u32> {
        match self {
            Self::Recovery { generation, .. } => Some(*generation),
            Self::AccountKey(_) => None,
        }
    }

    fn signature(&self) -> &[u8] {
        match self {
            Self::Recovery { signature, .. } => &signature[..],
            Self::AccountKey(signature) => &signature[..],
        }
    }

    /// The authority byte, then, for the recovery key, the generation.
    fn encode_signed(&self, out: &mut Vec<u8>) {
        match self {
            Self::Recovery { generation, .. } => {
                out.push(AUTHORITY_RECOVERY);
                out.extend_from_slice(&generation.to_be_bytes());
            }
            Self::AccountKey(_) => out.push(AUTHORITY_ACCOUNT_KEY),
        }
    }

    /// Reads [`Self::encode_signed`], then a signature of its authority's
    /// length.
    fn decode(reader: &mut Reader<'_>) -> Result<Self, RecordError> {
        Ok(match reader.array::<1>()?[0] {
            AUTHORITY_RECOVERY => Self::Recovery {
                generation: u32::from_be_bytes(reader.array()?),
                signature: Box::new(reader.array()?),
            },
            AUTHORITY_ACCOUNT_KEY => Self::AccountKey(reader.array()?.into()),
            _ => return Err(RecordError::Malformed),
        })
    }
}

/// The recovery key, from the code the user enters, and the backup
/// generation its replacement raises the account to: one past the
/// generation of the backup key record the device running it holds
/// ([`crate::backup::BackupKeyRecord::code_link_generation`]).
#[derive(Clone, Copy)]
pub struct CodeAuthority<'a> {
    pub secret: &'a RecoverySecret,
    pub generation: u32,
}

/// The key that signs a replacement.
#[derive(Clone, Copy)]
pub enum ReplacementSigner<'a> {
    /// The recovery key, which also signs the generation it raises.
    Recovery(CodeAuthority<'a>),
    /// The account keys being replaced.
    AccountKey(&'a AccountKeys),
}

impl ReplacementSigner<'_> {
    /// The authority a replacement it signs has.
    #[must_use]
    pub fn authority(self) -> ReplacementAuthority {
        match self {
            Self::Recovery(_) => ReplacementAuthority::Recovery,
            Self::AccountKey(_) => ReplacementAuthority::AccountKey,
        }
    }

    /// The backup generation a replacement it signs raises the account to:
    /// only the recovery key raises one.
    fn generation(self) -> Option<u32> {
        match self {
            Self::Recovery(code) => Some(code.generation),
            Self::AccountKey(_) => None,
        }
    }
}

/// The account's move to new identity and encryption keys, authorised by
/// the recovery key or the identity key it replaces: the successor of the
/// fleet document it is written into.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountReplacement {
    identity: [u8; SIGNING_PUBLIC_KEY_BYTES],
    encryption: KemPublic,
    remover: DeviceEnrolment,
    survivors: Vec<DeviceId>,
    successor: FleetSuccessor,
    authorisation: Authorisation,
}

impl AccountReplacement {
    /// The replacement of the account whose identity key is `old_identity`
    /// and recovery key `recovery` by `new`, signed by `signer`: the
    /// successor to document `previous`, naming document `doc_id` under
    /// fleet key `key` at [`REPLACEMENT_EPOCH`], run by the device enrolled as
    /// `remover` (under `old_identity`), with `survivors` (`remover` among
    /// them) remaining.
    ///
    /// # Errors
    /// [`SealError::Record`] with [`RecordError::Invalid`] if `signer` isn't
    /// the account's recovery key or identity key, `new` isn't under
    /// `recovery` or has the identity key it replaces, `remover` isn't
    /// enrolled under `old_identity`, the survivors aren't one to
    /// [`MAX_SURVIVORS`] device ids with `remover` among them, or the
    /// successor can't be signed ([`FleetSuccessor::sign`]);
    /// [`SealError::Random`] if the system random source fails (the
    /// recovery key's signatures are hedged).
    #[allow(clippy::too_many_arguments)]
    pub fn sign(
        signer: ReplacementSigner<'_>,
        old_identity: &[u8; SIGNING_PUBLIC_KEY_BYTES],
        recovery: &[u8; RECOVERY_PUBLIC_KEY_BYTES],
        new: &AccountKeys,
        previous: &[u8; DOC_ID_BYTES],
        key: &FleetKey,
        doc_id: &[u8; DOC_ID_BYTES],
        remover: &DeviceEnrolment,
        survivors: impl IntoIterator<Item = DeviceId>,
    ) -> Result<Self, SealError> {
        let mut survivors: Vec<DeviceId> = survivors.into_iter().collect();
        survivors.sort_unstable();
        survivors.dedup();
        let public = new.public_keys();
        let signer_is_the_accounts = match signer {
            ReplacementSigner::Recovery(code) => code.secret.public_key() == *recovery,
            ReplacementSigner::AccountKey(keys) => keys.identity_public_key() == *old_identity,
        };
        if !signer_is_the_accounts
            || public.recovery != *recovery
            || public.identity == *old_identity
            || DeviceEnrolment::open(&remover.to_bytes(), old_identity).is_err()
            || !survivors_are_canonical(&survivors, &remover.device_id())
        {
            return Err(RecordError::Invalid.into());
        }
        let successor = FleetSuccessor::sign(new, previous, REPLACEMENT_EPOCH, key, doc_id)?;
        let mut replacement = Self {
            identity: public.identity,
            encryption: public.encryption,
            remover: remover.clone(),
            survivors,
            successor,
            // A stand-in until the fields are signed; never encoded.
            authorisation: Authorisation::AccountKey([0; SIGNATURE_BYTES].into()),
        };
        replacement.authorisation = replacement.with_signed_fields(
            old_identity,
            signer.generation(),
            |fields| match signer {
                ReplacementSigner::Recovery(code) => code
                    .secret
                    .sign_statement(RecoveryStatement::AccountReplaced, fields)
                    .map(|signature| Authorisation::Recovery {
                        generation: code.generation,
                        signature,
                    })
                    .map_err(|_| SealError::Random),
                ReplacementSigner::AccountKey(keys) => Ok(Authorisation::AccountKey(
                    keys.sign_statement(SignedStatement::AccountReplaced, fields)
                        .into(),
                )),
            },
        )?;
        Ok(replacement)
    }

    /// Whether its authority signed this replacement of the account whose
    /// identity key is `old_identity` and recovery key `recovery`.
    #[must_use]
    pub fn is_authorised(
        &self,
        old_identity: &[u8; SIGNING_PUBLIC_KEY_BYTES],
        recovery: &[u8; RECOVERY_PUBLIC_KEY_BYTES],
    ) -> bool {
        let generation = self.authorisation.generation();
        self.with_signed_fields(old_identity, generation, |fields| {
            match &self.authorisation {
                Authorisation::Recovery { signature, .. } => {
                    RecoveryStatement::AccountReplaced.verify(recovery, fields, signature)
                }
                Authorisation::AccountKey(signature) => {
                    SignedStatement::AccountReplaced.verify(old_identity, fields, signature)
                }
            }
        })
    }

    /// Whether `other` is this replacement, whatever its authority's
    /// signature's bytes: the same byte form with that signature left out,
    /// under the same authority. The recovery key signs hedged, so one
    /// replacement signed twice (a Lost or Stolen run again after it
    /// stopped part way) has two signatures; both are this replacement. The
    /// signatures it still compares (the remover's enrolment, the
    /// successor's) are deterministic as our keys sign them. A key holder's
    /// second signature of either is not the same replacement here: it is a
    /// distinct one with the same content, which that holder could have
    /// made anyway. A signature is only checked
    /// by [`Self::is_authorised`].
    #[must_use]
    pub fn is_same_as(&self, other: &Self) -> bool {
        self.subject() == other.subject()
    }

    /// The fields its authority signs, the backup `generation` it raises
    /// the account to last (the recovery key's only).
    fn with_signed_fields<T>(
        &self,
        old_identity: &[u8; SIGNING_PUBLIC_KEY_BYTES],
        generation: Option<u32>,
        with: impl FnOnce(&[&[u8]]) -> T,
    ) -> T {
        let epoch = self.successor.epoch().to_be_bytes();
        let check = self.successor.check();
        let previous = self.successor.previous();
        let survivors = concat_ids(&self.survivors);
        let remover = self.remover.to_bytes();
        let generation = generation.map(u32::to_be_bytes);
        let mut fields: Vec<&[u8]> = vec![
            &[REPLACEMENT_FIELDS_VERSION],
            old_identity,
            &self.identity,
            self.encryption.as_bytes(),
            &remover,
            &previous,
            &epoch,
            &check,
            &survivors,
        ];
        fields.extend(generation.as_ref().map(<[u8; GENERATION_BYTES]>::as_slice));
        with(&fields)
    }

    /// What authorised it.
    #[must_use]
    pub fn authority(&self) -> ReplacementAuthority {
        self.authorisation.authority()
    }

    /// The backup generation the recovery key signed into it, the one it
    /// raises the account to; `None` for one the old identity key signed,
    /// which raises none.
    #[must_use]
    pub fn generation(&self) -> Option<u32> {
        self.authorisation.generation()
    }

    /// Test-only: a survivor's twin of this replacement: the same one with
    /// its successor signed again by the new identity key, which the
    /// authority's signature doesn't cover ([`FleetSuccessor::twin`]).
    #[cfg(test)]
    pub(crate) fn with_twin_successor(&self) -> Self {
        Self {
            successor: self.successor.twin(),
            ..self.clone()
        }
    }

    /// The successor it is: signed by the new identity key.
    #[must_use]
    pub fn successor(&self) -> FleetSuccessor {
        self.successor.clone()
    }

    /// The new account identity key.
    #[must_use]
    pub fn identity(&self) -> [u8; SIGNING_PUBLIC_KEY_BYTES] {
        self.identity
    }

    /// The new account encryption key.
    #[must_use]
    pub fn encryption(&self) -> &KemPublic {
        &self.encryption
    }

    /// The new identity and encryption keys, as the authority signed them.
    #[must_use]
    pub fn replaced_by(&self) -> ReplacedBy {
        ReplacedBy {
            identity: self.identity,
            encryption: self.encryption.clone(),
        }
    }

    /// The enrolment of the device that ran the replacement, under the
    /// identity key it replaces.
    #[must_use]
    pub fn remover(&self) -> &DeviceEnrolment {
        &self.remover
    }

    /// The devices that remain, the remover among them, in ascending order.
    #[must_use]
    pub fn survivors(&self) -> &[DeviceId] {
        &self.survivors
    }

    /// Whether it names `device` as remaining.
    #[must_use]
    pub fn names(&self, device: &DeviceId) -> bool {
        self.survivors.binary_search(device).is_ok()
    }

    /// Whether `secrets` are what the remover (`sealer`) sealed, for this
    /// replacement's successor, for a device it names.
    pub(super) fn sealed_by_remover(&self, sealer: &DeviceId, secrets: &SuccessorSecrets) -> bool {
        *sealer == self.remover.device_id() && self.for_named(secrets)
    }

    /// Whether `secrets` are the remover's ([`Self::sealed_by_remover`]) and
    /// count even where the old identity key has tombstoned the remover or
    /// the member: only under the recovery key.
    pub(super) fn reinstates(&self, sealer: &DeviceId, secrets: &SuccessorSecrets) -> bool {
        self.authority() == ReplacementAuthority::Recovery
            && self.sealed_by_remover(sealer, secrets)
    }

    /// Whether `secrets`, by whichever sealer, are for a device this
    /// replacement reinstates: only under the recovery key.
    pub(super) fn reinstates_member(&self, secrets: &SuccessorSecrets) -> bool {
        self.authority() == ReplacementAuthority::Recovery && self.for_named(secrets)
    }

    /// Whether `secrets` are for this replacement's successor and a device it
    /// names.
    fn for_named(&self, secrets: &SuccessorSecrets) -> bool {
        secrets.is_for(&self.successor) && self.names(&secrets.member())
    }

    /// The record's subject within its kind: all of it but its own
    /// signature, so each distinct replacement has a slot of its own, and
    /// one made to copy another's successor, or any other part of it, can't
    /// put that other out of what a reader keeps.
    pub(super) fn subject(&self) -> Vec<u8> {
        let mut subject = Vec::new();
        self.encode_unsigned(&mut subject);
        subject
    }

    pub(super) fn encode(&self, out: &mut Vec<u8>) -> Result<(), RecordError> {
        if !survivors_are_canonical(&self.survivors, &self.remover.device_id()) {
            return Err(RecordError::Invalid);
        }
        out.extend_from_slice(&self.identity);
        out.extend_from_slice(self.encryption.as_bytes());
        out.extend_from_slice(&self.remover.to_bytes());
        self.authorisation.encode_signed(out);
        out.extend_from_slice(self.authorisation.signature());
        push_field(out, &concat_ids(&self.survivors));
        self.successor.encode(out);
        Ok(())
    }

    /// The record's byte form without its signature, in a fixed order.
    fn encode_unsigned(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.identity);
        out.extend_from_slice(self.encryption.as_bytes());
        out.extend_from_slice(&self.remover.to_bytes());
        self.authorisation.encode_signed(out);
        push_field(out, &concat_ids(&self.survivors));
        self.successor.encode(out);
    }

    /// The replacement on its own, as a backup's chain carries it.
    pub(crate) fn to_bytes(&self) -> Result<Vec<u8>, RecordError> {
        let mut out = Vec::new();
        self.encode(&mut out)?;
        Ok(out)
    }

    /// Reads [`Self::to_bytes`] back, as a replacement of the account whose
    /// identity key is `old_identity` (see [`Self::decode`]).
    pub(crate) fn from_bytes(
        bytes: &[u8],
        old_identity: &[u8; SIGNING_PUBLIC_KEY_BYTES],
    ) -> Result<Self, RecordError> {
        let mut reader = Reader(bytes);
        let replacement = Self::decode(&mut reader, old_identity)?;
        reader.finish()?;
        Ok(replacement)
    }

    /// Reads a replacement of the account whose identity key is
    /// `old_identity`, checking the remover's enrolment under it and the new
    /// identity key's signature on the successor. The authority's is
    /// checked by whoever knows the account ([`Self::is_authorised`]).
    pub(super) fn decode(
        reader: &mut Reader<'_>,
        old_identity: &[u8; SIGNING_PUBLIC_KEY_BYTES],
    ) -> Result<Self, RecordError> {
        let identity: [u8; SIGNING_PUBLIC_KEY_BYTES] = reader.array()?;
        let encryption = KemPublic::from_bytes(&reader.array::<KEM_PUBLIC_BYTES>()?)
            .map_err(|_| RecordError::Malformed)?;
        let remover: [u8; ENROLMENT_BYTES] = reader.array()?;
        let remover = DeviceEnrolment::open(&remover, old_identity)?;
        let authorisation = Authorisation::decode(reader)?;
        let (survivors, rest) = reader.field()?.as_chunks::<KEY_ID_BYTES>();
        if !rest.is_empty() {
            return Err(RecordError::Malformed);
        }
        let survivors: Vec<DeviceId> = survivors.iter().copied().map(KeyId::from_bytes).collect();
        if identity == *old_identity
            || !signing_public_key_is_usable(&identity)
            || !survivors_are_canonical(&survivors, &remover.device_id())
        {
            return Err(RecordError::Malformed);
        }
        let successor = FleetSuccessor::decode(reader, &identity)?;
        Ok(Self {
            identity,
            encryption,
            remover,
            survivors,
            successor,
            authorisation,
        })
    }
}

/// One to [`MAX_SURVIVORS`] device ids in ascending order, `remover`
/// among them.
fn survivors_are_canonical(survivors: &[DeviceId], remover: &DeviceId) -> bool {
    device_ids_are_canonical(survivors, MAX_SURVIVORS) && survivors.binary_search(remover).is_ok()
}
