//! A vault's members carried into a new fleet document by a removal.
//!
//! A device is a member of a vault in a fleet document when a current
//! device wrote it the vault's secrets there ([`super::secrets`]). Those
//! records are each device's own word, so a removal can't copy them into
//! the new document; each remaining device seals itself the vaults it holds
//! there once the app is unlocked on it ([`super::removal::carry_over`]).
//! Until it does, the new document doesn't show it as a member, and a later
//! removal of it would leave out a vault it still holds.
//!
//! So the device running a removal also writes, for each vault it doesn't
//! re-key, the account's statement of who may hold it ([`CarriedMembers`]):
//! every device that was a member, or was sealed the vault's secrets, at or
//! above the vault's epoch in the old document, or that such a statement
//! there named, less the removed device. What removing a device re-keys is
//! every vault it may hold by any of these ([`super::read::FleetVault::may_hold`]).
//!
//! A device sealed the vault above its epoch in the old document is carried
//! at the epoch it was sealed at, so it still counts once that epoch's
//! record arrives.
//!
//! **Lifecycle.** A statement counts for the vault's epoch it names, with
//! that epoch's document, or for an epoch above the reader's (that epoch's
//! record may not have reached it). Below the vault's epoch it is moot, and
//! a reader doesn't keep it; at the epoch for another document it doesn't
//! count. Several at the epoch count together: each names devices
//! that may hold it, and a removed device isn't current, so it is left out
//! whatever names it. The next removal supersedes those at or below the
//! vault's epoch as it reads it: it doesn't copy them into its new
//! document, and writes its own; those above it, it copies as they are.
//! Only the account signs one, but the signature doesn't name the fleet
//! document, so anyone with the fleet key can copy a genuine one from an
//! earlier fleet document into a later one, where it counts while the vault
//! is still at the epoch it names: it only ever widens what a removal
//! re-keys, with names that were true when signed.
//!
//! Byte form: `vault_id ‖ doc_id ‖ epoch ‖ count ‖ members ‖ signature`,
//! the members usable Ed25519 keys (device ids) in strictly ascending order,
//! at least one and at most [`MAX_CARRIED_MEMBERS`]; signed over `version ‖
//! vault_id ‖ doc_id ‖ epoch ‖ count ‖ members`.

use keys_pairing::keys::{PUBLIC_KEY_BYTES, SIGNATURE_BYTES, ed25519_public_key_is_usable};
use keys_pairing::{AccountKeys, SignedStatement};

use super::record::{DeviceId, EPOCH_BYTES, Reader, RecordError, VaultId};
use super::secrets::EpochBinding;
use crate::statement::{DOC_ID_BYTES, MAX_PAYLOAD_BYTES};

/// The version of the fields the account identity key signs.
const CARRIED_FIELDS_VERSION: u8 = 1;
/// The record's length but for its members.
const FIXED_BYTES: usize = size_of::<VaultId>() + DOC_ID_BYTES + EPOCH_BYTES + 1 + SIGNATURE_BYTES;
/// The most members one statement names.
pub const MAX_CARRIED_MEMBERS: usize = 28;
/// The longest carried-members record.
pub(crate) const MAX_CARRIED_BYTES: usize = FIXED_BYTES + MAX_CARRIED_MEMBERS * PUBLIC_KEY_BYTES;

/// The account's statement that `members` may hold vault `vault_id`'s
/// secrets at `epoch`, whose document is `doc_id`. Made by the account
/// identity key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CarriedMembers {
    vault_id: VaultId,
    doc_id: [u8; DOC_ID_BYTES],
    epoch: u64,
    members: Vec<DeviceId>,
    signature: [u8; SIGNATURE_BYTES],
}

impl CarriedMembers {
    /// The account's statement that `members` may hold the vault at
    /// `binding`.
    ///
    /// # Errors
    /// [`RecordError::Invalid`] if there are none, more than
    /// [`MAX_CARRIED_MEMBERS`], or one isn't a usable device id.
    pub fn sign(
        account: &AccountKeys,
        binding: &EpochBinding,
        members: impl IntoIterator<Item = DeviceId>,
    ) -> Result<Self, RecordError> {
        let mut members: Vec<DeviceId> = members.into_iter().collect();
        members.sort_unstable();
        members.dedup();
        if !members_are_canonical(&members) {
            return Err(RecordError::Invalid);
        }
        let mut carried = Self {
            vault_id: binding.vault_id,
            doc_id: binding.doc_id,
            epoch: binding.epoch,
            members,
            signature: [0; SIGNATURE_BYTES],
        };
        carried.signature = account.sign_statement(
            SignedStatement::VaultCarriedMembers,
            &[&[CARRIED_FIELDS_VERSION], &carried.fields()],
        );
        Ok(carried)
    }

    #[must_use]
    pub fn vault_id(&self) -> VaultId {
        self.vault_id
    }

    #[must_use]
    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    /// The vault, document and epoch it names.
    #[must_use]
    pub fn binding(&self) -> EpochBinding {
        EpochBinding {
            vault_id: self.vault_id,
            doc_id: self.doc_id,
            epoch: self.epoch,
        }
    }

    /// The devices it names, in ascending order.
    #[must_use]
    pub fn members(&self) -> &[DeviceId] {
        &self.members
    }

    /// Whether it counts for the vault at `binding`: it names that epoch
    /// and its document, or a higher epoch.
    #[must_use]
    pub fn counts_at(&self, binding: &EpochBinding) -> bool {
        self.vault_id == binding.vault_id
            && (self.epoch > binding.epoch
                || (self.epoch == binding.epoch && self.doc_id == binding.doc_id))
    }

    /// The record's subject within its kind: all of it but the signature,
    /// so each distinct statement has a slot of its own and none hides
    /// another.
    pub(super) fn subject(&self) -> Vec<u8> {
        self.fields()
    }

    pub(super) fn encode(&self, out: &mut Vec<u8>) -> Result<(), RecordError> {
        if !members_are_canonical(&self.members) {
            return Err(RecordError::Invalid);
        }
        self.encode_fields(out);
        out.extend_from_slice(&self.signature);
        Ok(())
    }

    pub(super) fn decode(
        reader: &mut Reader<'_>,
        identity: &[u8; PUBLIC_KEY_BYTES],
    ) -> Result<Self, RecordError> {
        let vault_id = reader.array()?;
        let doc_id = reader.array()?;
        let epoch = reader.u64()?;
        let [count] = reader.array()?;
        let count = usize::from(count);
        if count > MAX_CARRIED_MEMBERS {
            return Err(RecordError::Malformed);
        }
        let mut members = Vec::with_capacity(count);
        for _ in 0..count {
            members.push(reader.array()?);
        }
        let carried = Self {
            vault_id,
            doc_id,
            epoch,
            members,
            signature: reader.array()?,
        };
        reader.finish()?;
        // The count and order first, then the signature, and only then the
        // key checks, so unsigned bytes cost one signature check at most.
        if !members_are_ordered(&carried.members) {
            return Err(RecordError::Malformed);
        }
        if !SignedStatement::VaultCarriedMembers.verify(
            identity,
            &[&[CARRIED_FIELDS_VERSION], &carried.fields()],
            &carried.signature,
        ) {
            return Err(RecordError::NotAccountSigned);
        }
        if !device_ids_are_usable(&carried.members) {
            return Err(RecordError::Malformed);
        }
        Ok(carried)
    }

    /// The fields after the version, as written.
    fn encode_fields(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.vault_id);
        out.extend_from_slice(&self.doc_id);
        out.extend_from_slice(&self.epoch.to_be_bytes());
        out.push(self.count());
        for member in &self.members {
            out.extend_from_slice(member);
        }
    }

    /// The fields after the version, as one buffer.
    fn fields(&self) -> Vec<u8> {
        let mut fields = Vec::with_capacity(FIXED_BYTES + self.members.len() * PUBLIC_KEY_BYTES);
        self.encode_fields(&mut fields);
        fields
    }

    /// The member count, which [`members_are_canonical`] bounds.
    fn count(&self) -> u8 {
        u8::try_from(self.members.len()).expect("at most MAX_CARRIED_MEMBERS")
    }
}

/// At least one and at most [`MAX_CARRIED_MEMBERS`], each a usable Ed25519
/// key (so one device has one id here), in strictly ascending order.
fn members_are_canonical(members: &[DeviceId]) -> bool {
    device_ids_are_canonical(members, MAX_CARRIED_MEMBERS)
}

fn members_are_ordered(members: &[DeviceId]) -> bool {
    device_ids_are_ordered(members, MAX_CARRIED_MEMBERS)
}

/// At least one and at most `max` device ids, each a usable Ed25519 key
/// (so one device has one id here), in strictly ascending order.
pub(super) fn device_ids_are_canonical(ids: &[DeviceId], max: usize) -> bool {
    // The cheap checks first: each key check costs a scalar multiplication.
    device_ids_are_ordered(ids, max) && device_ids_are_usable(ids)
}

/// At least one and at most `max`, in strictly ascending order.
fn device_ids_are_ordered(ids: &[DeviceId], max: usize) -> bool {
    (1..=max).contains(&ids.len()) && ids.windows(2).all(|pair| pair[0] < pair[1])
}

/// Each a usable Ed25519 key.
fn device_ids_are_usable(ids: &[DeviceId]) -> bool {
    ids.iter().all(ed25519_public_key_is_usable)
}

const _: () = assert!(MAX_CARRIED_MEMBERS <= u8::MAX as usize);
const _: () = assert!(MAX_CARRIED_BYTES <= MAX_PAYLOAD_BYTES);
