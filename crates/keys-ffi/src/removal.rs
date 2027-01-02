//! Removing a device across the FFI, and every remaining device following
//! the account to its new fleet document.
//!
//! **Removing** (Remove Device and Lost or Stolen both start here). From a
//! fresh read of the fleet ([`FleetReadResult::succession`]), the device
//! running the removal re-keys every vault the removed device is a member
//! of ([`FleetSuccession::vaults_to_rekey`]): a new vault document and a new
//! keyfile each, and the KDBX re-encrypted under it. It makes a new fleet
//! document and key, and plans the removal
//! ([`FleetSuccession::plan_removal`]) with the fleet epoch it accepted. It
//! keeps the new fleet key, ticket and epoch and each re-keyed vault's
//! ticket and keyfile before writing anything, writes the plan's
//! new-document entries into the new document and its old-document entries
//! into the old one ([`FleetRemovalPlan`]), then puts the new fleet key,
//! document and epoch in place of the old and carries its own word over
//! like any remaining device. It writes nothing more to the old document.
//! If it stops before the old document's last entry (the tombstone, or for
//! Lost or Stolen the replacement) is written, it plans again from a fresh
//! read with what it kept, and writes both again; once that is in, the
//! removal is done.
//!
//! **Following.** A device whose read of its fleet document names a
//! successor ([`FleetReadResult::successor_epoch`]) opens it
//! ([`FleetSuccession::follow`]) with the fleet epoch it last accepted:
//! a successor at or below that epoch is refused, so an old document can't
//! send the device back. It joins the new document with the ticket, reads
//! it, carries its own word over ([`FleetSuccession::carry_over`]: what it
//! sealed itself and the others among it) and
//! stores the new key, document and epoch in place of the old. A locked
//! device follows too, with its relay key; once unlocked, it opens the
//! keyfile keys and passwords of the vaults re-keyed for it.
//!
//! **Lost or Stolen** is a removal that also replaces the account's
//! identity and encryption keys, under the recovery code or, for a user
//! without it, the old identity key ([`FleetSuccession::plan_lost_or_stolen`]).
//! Without the code, the lost device holds that key too and can race the
//! replacement with one of its own: the handover says so plainly, and that
//! the recovery code, entered later from a device still reading the old
//! document, still outranks both there (a device that already followed the
//! lost device's is paired again). The device running it makes
//! the new account keys ([`PairingAccountKeys::replaced`]) and keeps them
//! with the rest before writing anything. A device following it learns the
//! new identity key from [`FollowedFleet::new_identity`], reads the new
//! document as that identity's, and once unlocked takes up the new account
//! keys ([`FleetSuccession::take_up_account_keys`]).
//!
//! **A new recovery code** is such a replacement under a new code
//! ([`FleetSuccession::plan_new_recovery_code`]; [`NewRecoveryCode`] has how
//! the code is made). A device follows it with
//! [`FleetSuccession::follow_move`], not [`FleetSuccession::follow`]: it
//! learns the new recovery key too
//! ([`FollowedFleet::new_recovery`]) and takes its backup key from the new
//! document ([`FleetSuccession::new_backup_key`]) instead of carrying its own.
//!
//! [`NewRecoveryCode`]: crate::NewRecoveryCode
//!
//! **Removed.** A device whose read lists it among
//! [`FleetReadResult::removed`] has been removed, unless the read's
//! [`FleetReadResult::replacement`] is the recovery key's
//! ([`FleetReplacementAuthority::Recovery`]) and names it: the recovery
//! code reinstated it, so it follows ([`FleetSuccession::follow`]). One the
//! old identity key signed reinstates nobody. Otherwise it says so to
//! the user (pointing at the recovery code if the account's keys may be in
//! someone else's hands) and stops syncing; it keeps reading, in case a
//! replacement naming it arrives. Nothing of the new document opens for it.
//!
//! [`FleetReadResult::succession`]: crate::fleet::FleetReadResult::succession
//! [`FleetReadResult::successor_epoch`]: crate::fleet::FleetReadResult::successor_epoch
//! [`FleetReadResult::removed`]: crate::fleet::FleetReadResult::removed
//! [`FleetReadResult::replacement`]: crate::fleet::FleetReadResult::replacement

// uniffi exports take owned arguments.
#![allow(clippy::needless_pass_by_value)]

use std::collections::BTreeSet;
use std::sync::Arc;

use keys_account::fleet::{
    self, CodeAuthority, FleetRecord, FleetView, FollowedSuccessor, LeftOutVault, LostOrStolenPlan,
    MAX_FLEET_TICKET_BYTES, MovedFrom, NewAccount, NewFleet, NewRecovery, NotTheOldDocument,
    RecoveryChangeId, RekeyedVault, RemovalPlan, RemovalRaced, RemovalRefused, Remover,
    SuccessorRefused, VaultId,
};
use keys_account::statement::DOC_ID_BYTES;
use keys_account::{DeviceEnrolment, WriteAccess, next_sequence};
use keys_pairing as kp;
use keys_pairing::vault_seal::{KEYFILE_KEY_BYTES, VaultFactors};
use zeroize::Zeroizing;

use keys_account::fleet::DeviceId;

use crate::account::{AccountFfiError, DeviceSyncKeys, DeviceVaultKey, id32, key32, signing_key};
use crate::backup::{AccountKeysReplacement, BackupKey, code_link_generation};
#[cfg(doc)]
use crate::fleet::FleetReplacementAuthority;
use crate::fleet::{FleetKey, SealedFleetEntry, vault_id};
use crate::new_recovery_code::{CheckedRecoveryCode, NewRecoveryCodeAsks};
use crate::pairing::{PairingAccountKeys, kem_public_or};
use crate::vault_secrets::new_factors;

impl From<RemovalRefused> for AccountFfiError {
    fn from(refused: RemovalRefused) -> Self {
        match refused {
            RemovalRefused::NotCurrent => Self::RemovalTargetNotCurrent,
            RemovalRefused::RemoverNotCurrent => Self::DeviceUnknown,
            RemovalRefused::MemberNotCurrent(_) => Self::RemovalMemberNotCurrent,
            RemovalRefused::Itself => Self::RemovalOfItself,
            RemovalRefused::NotTheAccount => Self::RemovalNotTheAccount,
            RemovalRefused::MovedOn => Self::RemovalMovedOn,
            RemovalRefused::OutOfStep => Self::RemovalOutOfStep,
            RemovalRefused::VaultsUnindexed(_) => Self::RemovalVaultsUnindexed,
            RemovalRefused::SameDocument => Self::RemovalSameDocument,
            RemovalRefused::SameKeyfile(_) => Self::RemovalSameKeyfile,
            RemovalRefused::VaultsNotRekeyed(_) => Self::RemovalVaultsNotRekeyed,
            RemovalRefused::AnotherDeviceMayHold(_) => Self::RemovalAnotherDeviceMayHold,
            RemovalRefused::NotHeldByRemover(_) => Self::RemovalNotHeldByRemover,
            RemovalRefused::UnknownVault(_) => Self::VaultUnknown,
            RemovalRefused::GivenTwice(_) => Self::RemovalVaultGivenTwice,
            RemovalRefused::FleetTicketNotForDocument => Self::FleetTicketInvalid,
            RemovalRefused::VaultTicketNotForDocument(_) => Self::VaultTicketInvalid,
            RemovalRefused::MoveUnproven(_) => Self::RemovalMoveUnproven,
            RemovalRefused::NotTheRecoveryKey => Self::RemovalNotTheRecoveryKey,
            RemovalRefused::SurvivorNotEnrolled(_) => Self::RemovalSurvivorNotEnrolled,
            RemovalRefused::SurvivorRemoved(_) => Self::RemovalSurvivorRemoved,
            RemovalRefused::VaultEpochExhausted(_) => Self::RemovalVaultEpochExhausted,
            RemovalRefused::TooLarge => Self::RemovalTooLarge,
            RemovalRefused::UnknownWritersUnread => Self::RemovalUnknownWritersUnread,
            RemovalRefused::PasswordTooLong(_) => Self::VaultPasswordTooLong,
            RemovalRefused::Random => Self::Random,
            RemovalRefused::Seal(error) => error.into(),
            RemovalRefused::Record(error) => error.into(),
        }
    }
}

impl From<SuccessorRefused> for AccountFfiError {
    fn from(refused: SuccessorRefused) -> Self {
        match refused {
            SuccessorRefused::NoSuccessor => Self::FleetSuccessorNone,
            SuccessorRefused::Stale { .. } => Self::FleetSuccessorStale,
            // What `follow` says of a change of the recovery code: it isn't
            // for a caller that keeps the recovery key it has.
            SuccessorRefused::NothingOpens | SuccessorRefused::ChangesRecoveryKey => {
                Self::FleetSuccessorNotOpened
            }
            SuccessorRefused::NeedsYes => Self::FleetSuccessorNeedsYes,
        }
    }
}

/// This device's enrolment from its own stored bytes, `enrolment`, if they
/// are this device's (`me`) under the account identity key `identity`.
pub(crate) fn own_enrolment(
    enrolment: &[u8],
    identity: &[u8; kp::keys::SIGNING_PUBLIC_KEY_BYTES],
    me: &DeviceId,
) -> Result<DeviceEnrolment, AccountFfiError> {
    DeviceEnrolment::open(enrolment, identity)
        .ok()
        .filter(|enrolment| enrolment.device_id() == *me)
        .ok_or(AccountFfiError::DeviceUnknown)
}

/// What a write ticket gives access to: a client's ticket parser.
pub(crate) fn write_access(ticket: &[u8]) -> Option<WriteAccess> {
    keys_iroh_sync::ticket_write_access(ticket)
}

/// The document a write ticket is for.
pub(crate) fn write_document(ticket: &[u8]) -> Option<[u8; DOC_ID_BYTES]> {
    write_access(ticket).map(|access| access.doc_id)
}

/// The key of a keyfile, given as its file contents in any format a vault's
/// keyfile may take.
pub(crate) fn keyfile_key(
    keyfile: &[u8],
) -> Result<Zeroizing<[u8; KEYFILE_KEY_BYTES]>, AccountFfiError> {
    if keyfile.is_empty() {
        return Err(AccountFfiError::KeyfileEmpty);
    }
    Ok(Zeroizing::new(
        keepass_core::keyfile_hash(keyfile).map_err(|_| AccountFfiError::KeyfileUnreadable)?,
    ))
}

/// Entries sealed in order at a device's next sequences in one document.
#[derive(uniffi::Record, Debug, Clone, PartialEq, Eq)]
pub struct SealedFleetBatch {
    /// Write each under its key with this device's author, in order.
    pub entries: Vec<SealedFleetEntry>,
    /// The last sequence used, to store for the next write in the document;
    /// `None` if there was nothing to write.
    pub last_sequence: Option<u64>,
}

/// Seals `records` with `keys` under `fleet_key` for document `doc_id`, at
/// the sequences after `last_sequence` as of `now_micros`.
fn seal_batch(
    keys: &DeviceSyncKeys,
    fleet_key: &FleetKey,
    doc_id: &[u8; DOC_ID_BYTES],
    records: &[FleetRecord],
    mut last_sequence: Option<u64>,
    now_micros: u64,
) -> Result<SealedFleetBatch, AccountFfiError> {
    let mut entries = Vec::with_capacity(records.len());
    for record in records {
        let sequence = next_sequence(last_sequence, now_micros)
            .ok_or(AccountFfiError::FleetSequencesUsedUp)?;
        let sealed = fleet::seal_record(fleet_key.inner(), doc_id, &keys.inner, sequence, record)?;
        entries.push(SealedFleetEntry {
            key: sealed.key.to_vec(),
            value: sealed.value,
        });
        last_sequence = Some(sequence);
    }
    Ok(SealedFleetBatch {
        entries,
        last_sequence,
    })
}

// ─── a read's succession ────────────────────────────────────────────────────

/// A fleet read, for removing a device from it and following it to the
/// account's next document.
#[derive(uniffi::Object)]
pub struct FleetSuccession {
    view: FleetView,
    /// The fleet key the document was read with: what a removal seals the
    /// old document's entries under, and what a new key mustn't be.
    key: Arc<FleetKey>,
}

impl FleetSuccession {
    pub(crate) fn new(view: FleetView, key: Arc<FleetKey>) -> Arc<Self> {
        Arc::new(Self { view, key })
    }

    /// The read.
    pub(crate) fn view(&self) -> &FleetView {
        &self.view
    }

    /// The fleet key the document was read with.
    pub(crate) fn key(&self) -> &Arc<FleetKey> {
        &self.key
    }

    /// `me`'s enrolment, if it is a current device in this read.
    fn enrolment_of(&self, me: &DeviceSyncKeys) -> Result<&DeviceEnrolment, AccountFfiError> {
        let id = me.inner.device_id();
        self.view
            .devices
            .iter()
            .map(|device| &device.enrolment)
            .find(|enrolment| enrolment.device_id() == id)
            .ok_or(AccountFfiError::DeviceUnknown)
    }

    /// A removal's inputs checked and read: the new fleet document's ticket
    /// and id (a fresh key, not the one this read was made with), and each
    /// re-keyed vault's ticket, document and new factors.
    fn removal_inputs(
        &self,
        new_key: &FleetKey,
        new_ticket: Vec<u8>,
        rekeyed: Vec<RekeyedVaultInput>,
        written_off: Vec<Vec<u8>>,
    ) -> Result<RemovalInputs, AccountFfiError> {
        let written_off = written_off
            .iter()
            .map(|id| vault_id(id))
            .collect::<Result<Vec<_>, _>>()?;
        let new_ticket = Zeroizing::new(new_ticket);
        let rekeyed: Vec<SecretRekeyedVault> = rekeyed.into_iter().map(Into::into).collect();
        let new_doc_id = match write_document(&new_ticket) {
            Some(doc_id) if new_ticket.len() <= MAX_FLEET_TICKET_BYTES => doc_id,
            _ => return Err(AccountFfiError::FleetTicketInvalid),
        };
        // The removed device holds the old key: the new one must differ.
        if new_key.inner().successor_check(&new_doc_id)
            == self.key.inner().successor_check(&new_doc_id)
        {
            return Err(AccountFfiError::RemovalSameFleetKey);
        }
        let mut factors = Vec::with_capacity(rekeyed.len());
        let mut doc_ids = Vec::with_capacity(rekeyed.len());
        let mut from = Vec::with_capacity(rekeyed.len());
        for vault in &rekeyed {
            factors.push(new_factors(&vault.keyfile)?);
            doc_ids.push(write_document(&vault.ticket).ok_or(AccountFfiError::VaultTicketInvalid)?);
            let current =
                write_access(&vault.current_ticket).ok_or(AccountFfiError::VaultTicketInvalid)?;
            from.push((current, keyfile_key(&vault.current_keyfile)?));
        }
        Ok(RemovalInputs {
            new_doc_id,
            new_ticket,
            rekeyed,
            factors,
            doc_ids,
            from,
            written_off,
        })
    }

    /// Plans a replacement of the account's keys with `plan`, one of the
    /// crate's two planners, from what every such plan takes.
    #[allow(clippy::too_many_arguments)]
    fn plan_replacement(
        &self,
        me: Arc<DeviceSyncKeys>,
        my_enrolment: &[u8],
        account: &PairingAccountKeys,
        survivors: &[Vec<u8>],
        new_key: Arc<FleetKey>,
        new_ticket: Vec<u8>,
        rekeyed: Vec<RekeyedVaultInput>,
        plan: impl FnOnce(
            &Remover<'_>,
            &[DeviceId],
            &NewFleet<'_>,
            &[RekeyedVault<'_>],
        ) -> Result<LostOrStolenPlan, RemovalRefused>,
    ) -> Result<Arc<FleetLostOrStolenPlan>, AccountFfiError> {
        let my_enrolment = own_enrolment(
            my_enrolment,
            &account.inner.identity_public_key(),
            &me.inner.device_id(),
        )?;
        let survivors = ids(survivors)?;
        let inputs = self.removal_inputs(&new_key, new_ticket, rekeyed, Vec::new())?;
        let plan = plan(
            &Remover {
                account: &account.inner,
                enrolment: &my_enrolment,
            },
            &survivors,
            &inputs.new_fleet(&new_key),
            &inputs.rekeyed()?,
        )?;
        let writes = self.writes(me, new_key, inputs.new_doc_id);
        Ok(Arc::new(FleetLostOrStolenPlan { plan, writes }))
    }

    /// What a planned removal or replacement seals its records with.
    fn writes(
        &self,
        remover: Arc<DeviceSyncKeys>,
        new_key: Arc<FleetKey>,
        new_doc_id: [u8; DOC_ID_BYTES],
    ) -> PlannedWrites {
        PlannedWrites {
            remover,
            old_doc_id: self.view.doc_id,
            old_key: Arc::clone(&self.key),
            new_key,
            new_doc_id,
        }
    }
}

/// A removal's inputs, checked, the secrets among them wiped when dropped.
struct RemovalInputs {
    new_doc_id: [u8; DOC_ID_BYTES],
    new_ticket: Zeroizing<Vec<u8>>,
    rekeyed: Vec<SecretRekeyedVault>,
    factors: Vec<VaultFactors>,
    doc_ids: Vec<[u8; DOC_ID_BYTES]>,
    /// Where this device holds each re-keyed vault: what its current ticket
    /// gives access to, and that epoch's keyfile key.
    from: Vec<(WriteAccess, Zeroizing<[u8; KEYFILE_KEY_BYTES]>)>,
    written_off: Vec<VaultId>,
}

impl RemovalInputs {
    fn new_fleet<'a>(&'a self, key: &'a FleetKey) -> NewFleet<'a> {
        NewFleet {
            key: key.inner(),
            doc_id: self.new_doc_id,
            ticket: &self.new_ticket,
        }
    }

    fn rekeyed(&self) -> Result<Vec<RekeyedVault<'_>>, AccountFfiError> {
        self.rekeyed
            .iter()
            .zip(&self.factors)
            .zip(&self.doc_ids)
            .zip(&self.from)
            .map(|(((vault, factors), doc_id), (access, from_key))| {
                Ok(RekeyedVault {
                    vault_id: vault_id(&vault.vault_id)?,
                    doc_id: *doc_id,
                    ticket: &vault.ticket,
                    factors,
                    password: &vault.password,
                    members: ids(&vault.members)?,
                    from: MovedFrom {
                        access,
                        keyfile_key: from_key,
                    },
                })
            })
            .collect()
    }
}

/// Device ids, each 32 bytes.
fn ids(devices: &[Vec<u8>]) -> Result<Vec<DeviceId>, AccountFfiError> {
    devices.iter().map(|device| id32(device)).collect()
}

/// A vault re-keyed for a removal: its new document's write `ticket`, its
/// new `keyfile` (the file contents, in any format a vault's keyfile may
/// take; the KDBX is re-encrypted under it), its master `password` from here
/// on (UTF-8 bytes; the one it has, or a new one), the remaining devices the
/// user chose as its `members`, by device id, and where this device holds
/// it now: the write ticket of that epoch's document (`current_ticket`) and
/// its keyfile (`current_keyfile`, the file contents), which together prove
/// the move so members know a holder made it. That must be the
/// document this device syncs the vault on: a vault whose latest re-key it
/// hasn't taken up yet is taken up first. Past an epoch no remaining device
/// may hold (the account identity key alone can sign one, moving the vault
/// to a document nobody syncs), it is instead the document below it that
/// this device still syncs the vault on and says it holds it on. The plan
/// checks only the fleet's records: that the ticket is for the indexed
/// document, or (removing a device) for one this device's holding names
/// below the vault's epoch, or (Lost or Stolen) any other document, on
/// this device's word. It can't tell whether this device or any member
/// still syncs the vault there, so a ticket for another document would
/// prove a move no member takes up.
#[derive(uniffi::Record)]
pub struct RekeyedVaultInput {
    pub vault_id: Vec<u8>,
    pub ticket: Vec<u8>,
    pub keyfile: Vec<u8>,
    pub password: Vec<u8>,
    pub members: Vec<Vec<u8>>,
    pub current_ticket: Vec<u8>,
    pub current_keyfile: Vec<u8>,
}

/// A [`RekeyedVaultInput`] whose tickets, keyfiles and password are wiped
/// when dropped.
struct SecretRekeyedVault {
    vault_id: Vec<u8>,
    ticket: Zeroizing<Vec<u8>>,
    keyfile: Zeroizing<Vec<u8>>,
    password: Zeroizing<Vec<u8>>,
    members: Vec<Vec<u8>>,
    current_ticket: Zeroizing<Vec<u8>>,
    current_keyfile: Zeroizing<Vec<u8>>,
}

impl From<RekeyedVaultInput> for SecretRekeyedVault {
    fn from(vault: RekeyedVaultInput) -> Self {
        Self {
            vault_id: vault.vault_id,
            ticket: Zeroizing::new(vault.ticket),
            keyfile: Zeroizing::new(vault.keyfile),
            password: Zeroizing::new(vault.password),
            members: vault.members,
            current_ticket: Zeroizing::new(vault.current_ticket),
            current_keyfile: Zeroizing::new(vault.current_keyfile),
        }
    }
}

/// The account's next fleet document, opened by a device following it.
#[derive(uniffi::Record)]
pub struct FollowedFleet {
    /// Its fleet epoch: store it as the epoch this device has accepted.
    pub epoch: u64,
    pub doc_id: Vec<u8>,
    /// Store it in place of the old fleet key.
    pub key: Arc<FleetKey>,
    /// The document's write ticket, to join it with. A secret: don't log it.
    pub ticket: Vec<u8>,
    /// The account's new identity key, if the account's keys were replaced
    /// (Lost or Stolen): store it in place of the old one, and read the new
    /// document as that identity's, under the recovery key this device has
    /// unless `new_recovery` gives another. Once the app is unlocked, take up the new account keys from the new document
    /// ([`FleetSuccession::take_up_account_keys`]).
    pub new_identity: Option<Vec<u8>>,
    /// The new account encryption key the replacement signed, beside
    /// `new_identity`: keep it until the new account keys are taken up,
    /// which must hold exactly it.
    pub new_encryption: Option<Vec<u8>>,
    /// The account's new recovery key, if the recovery code changed with the
    /// keys: store it in place of the old one with `new_identity`, and read
    /// the new document under both.
    pub new_recovery: Option<Vec<u8>>,
    /// The replacement itself, beside `new_identity`: carry the backup key
    /// past it ([`AccountKeysReplacement::carry_backup_key`]) and store it
    /// with the new identity key. With `new_recovery` there is nothing to
    /// carry: take the new one from the new document
    /// ([`FleetSuccession::new_backup_key`]).
    pub replacement: Option<Arc<AccountKeysReplacement>>,
}

impl From<FollowedSuccessor> for FollowedFleet {
    fn from(followed: FollowedSuccessor) -> Self {
        let replacement = followed.replacement;
        Self {
            epoch: followed.epoch,
            doc_id: followed.doc_id.to_vec(),
            key: FleetKey::wrap(followed.key),
            ticket: followed.ticket.to_vec(),
            new_identity: replacement.as_ref().map(|r| r.identity().to_vec()),
            new_encryption: replacement
                .as_ref()
                .map(|r| r.encryption().as_bytes().to_vec()),
            new_recovery: replacement
                .as_ref()
                .and_then(|r| r.new_recovery())
                .map(|recovery| recovery.to_vec()),
            replacement: replacement.map(|r| AccountKeysReplacement::wrap(Arc::from(r))),
        }
    }
}

#[uniffi::export]
impl FleetSuccession {
    /// The vaults this read's entries (seals, carried members, holdings of
    /// the secrets) name without the vault's epoch record, ascending: its
    /// record hasn't arrived, or (from a device holding a removal up) there
    /// is no such vault. A removal from this read refuses until they are
    /// indexed or written off.
    #[must_use]
    pub fn unindexed_vaults(&self) -> Vec<FleetUnindexedVault> {
        let ids = |devices: &[DeviceId]| devices.iter().map(|d| d.as_bytes().to_vec()).collect();
        self.view
            .unindexed
            .iter()
            .map(|vault| FleetUnindexedVault {
                vault_id: vault.vault_id.to_vec(),
                written_by: ids(&vault.written_by),
                names: ids(&vault.names),
            })
            .collect()
    }

    /// The vaults, by id, that removing `device` re-keys: each it may hold
    /// as this read has it (a member at its current epoch, a device that
    /// sealed a member its secrets there or says it holds them, sealed them
    /// above that epoch, or named by the account's carried members).
    ///
    /// # Errors
    /// [`AccountFfiError::InvalidKeyLength`].
    pub fn vaults_to_rekey(&self, device: Vec<u8>) -> Result<Vec<Vec<u8>>, AccountFfiError> {
        let device = id32(&device)?;
        Ok(self
            .view
            .vaults
            .iter()
            .filter(|vault| vault.may_hold(&device))
            .map(|vault| vault.vault_id.to_vec())
            .collect())
    }

    /// Plans removing the device `removed`, run by this device (`me`, with
    /// the account's keys, since removal is user-present), which has accepted fleet epochs up to
    /// `accepted_epoch`, from this read, which must be fresh: the new fleet
    /// document's key `new_key` and write ticket `new_ticket`, and every
    /// vault in [`Self::vaults_to_rekey`], re-keyed, as `rekeyed`, or
    /// written off, as `written_off`.
    ///
    /// **Writing off** is for a vault no remaining device may hold (the
    /// removed device was its one holder, so nothing can re-key it): it
    /// leaves the account (its epoch, look and carried members aren't copied
    /// into the new document) and the removed device keeps its copy. Write
    /// off a vault only once the user has confirmed it by name, told that it
    /// was only on the removed device, that it will be removed from the
    /// account, and that the removed device keeps its copy.
    ///
    /// A vault in [`Self::unindexed_vaults`] is different: the read doesn't
    /// show it as the account's at all, so the removal can't tell who holds
    /// it. Read again first (after syncing with a peer); if its record still
    /// hasn't arrived, the user may write it off, shown it by id with the
    /// devices its entries name, told that it leaves the account for every
    /// device and that the removed device may keep it open. Whether that's
    /// right is the user's to judge: it skips the check that no remaining
    /// device holds it.
    ///
    /// A vault that can't be re-keyed
    /// ([`AccountFfiError::RemovalVaultEpochExhausted`]: a holder of the
    /// account identity key put it at the highest epoch there is) may be
    /// written off too, though remaining devices hold it and are syncing it.
    /// Tell the user, by name, that it leaves the account on every device
    /// and that the removed device keeps its copy and its ticket. Every
    /// remaining device then stops syncing that vault's old document once
    /// it finds the vault gone from the new fleet document, and adding it again
    /// means a new vault: a new document and a new keyfile, never the old
    /// ones, which the removed device still holds.
    ///
    /// **A re-keyed vault's members are the user's choice**, by device id as
    /// the client knows them from outside the fleet: the rule, "Whom to seal
    /// to", is in KNOWN-SECURITY-LIMITATIONS.md §5.
    ///
    /// # Errors
    /// [`AccountFfiError::InvalidKeyLength`],
    /// [`AccountFfiError::InvalidVaultIdLength`];
    /// [`AccountFfiError::RemovalTargetNotCurrent`] if `removed` isn't a
    /// current device (already removed, or never the account's);
    /// [`AccountFfiError::DeviceUnknown`] if this device isn't;
    /// [`AccountFfiError::RemovalMemberNotCurrent`] if a re-keyed vault's
    /// member isn't a remaining current device;
    /// [`AccountFfiError::RemovalOfItself`];
    /// [`AccountFfiError::RemovalNotTheAccount`] if `account` didn't enrol
    /// this device; [`AccountFfiError::RemovalMovedOn`] if this read already
    /// names another successor (follow it, and remove from there);
    /// [`AccountFfiError::RemovalOutOfStep`] if this read isn't at
    /// `accepted_epoch` (read again once the record naming the document has
    /// arrived); [`AccountFfiError::RemovalVaultsUnindexed`] if it names a
    /// vault in [`Self::unindexed_vaults`] that isn't written off; [`AccountFfiError::RemovalSameDocument`] if a new document
    /// is the one it replaces;
    /// [`AccountFfiError::RemovalVaultsNotRekeyed`] if a vault in
    /// [`Self::vaults_to_rekey`] is neither re-keyed nor written off;
    /// [`AccountFfiError::RemovalAnotherDeviceMayHold`] if a remaining
    /// device may hold a vault in `written_off`;
    /// [`AccountFfiError::RemovalNotHeldByRemover`] if this device may not
    /// hold a vault it re-keys, or isn't among that vault's chosen members;
    /// [`AccountFfiError::VaultUnknown`] for a re-keyed or written-off vault
    /// that isn't the account's;
    /// [`AccountFfiError::RemovalVaultGivenTwice`] for one given twice;
    /// [`AccountFfiError::FleetTicketInvalid`] if `new_ticket` isn't a write
    /// ticket or is too long to seal;
    /// [`AccountFfiError::RemovalSameFleetKey`] if `new_key` is the key this
    /// read was made with;
    /// [`AccountFfiError::VaultTicketInvalid`] likewise for a vault's;
    /// [`AccountFfiError::KeyfileEmpty`], [`AccountFfiError::KeyfileUnreadable`];
    /// [`AccountFfiError::Random`].
    #[allow(clippy::too_many_arguments)]
    pub fn plan_removal(
        &self,
        accepted_epoch: u64,
        removed: Vec<u8>,
        me: Arc<DeviceSyncKeys>,
        account: Arc<PairingAccountKeys>,
        new_key: Arc<FleetKey>,
        new_ticket: Vec<u8>,
        rekeyed: Vec<RekeyedVaultInput>,
        written_off: Vec<Vec<u8>>,
    ) -> Result<Arc<FleetRemovalPlan>, AccountFfiError> {
        let removed = id32(&removed)?;
        let inputs = self.removal_inputs(&new_key, new_ticket, rekeyed, written_off)?;
        let plan = fleet::plan_removal(
            &self.view,
            accepted_epoch,
            &removed,
            &Remover {
                account: &account.inner,
                enrolment: self.enrolment_of(&me)?,
            },
            &inputs.new_fleet(&new_key),
            &inputs.rekeyed()?,
            &inputs.written_off,
            write_access,
        )?;
        let writes = self.writes(me, new_key, inputs.new_doc_id);
        Ok(Arc::new(FleetRemovalPlan { plan, writes }))
    }

    /// The vaults Lost or Stolen would leave out of the account, in ascending
    /// order of id, run by the device `me` re-keying the vaults `rekeyed`
    /// (those it holds and can open, each on the document it syncs it on
    /// now) and keeping the devices `survivors`,
    /// as this read has it. Each stops syncing on every device, its file
    /// staying where it is, until the user adds it to the account again.
    ///
    /// Show these before running it, each with the devices that hold it:
    /// the user can open a vault here that `me` holds, or run Lost or Stolen
    /// from another device that holds it.
    ///
    /// # Errors
    /// [`AccountFfiError::InvalidKeyLength`],
    /// [`AccountFfiError::InvalidVaultIdLength`].
    pub fn vaults_left_out(
        &self,
        me: Arc<DeviceSyncKeys>,
        rekeyed: Vec<FleetVaultHere>,
        survivors: Vec<Vec<u8>>,
    ) -> Result<Vec<FleetLeftOutVault>, AccountFfiError> {
        let rekeyed = rekeyed
            .iter()
            .map(|vault| {
                let doc_id = <[u8; DOC_ID_BYTES]>::try_from(vault.doc_id.as_slice())
                    .map_err(|_| AccountFfiError::InvalidKeyLength)?;
                Ok((vault_id(&vault.vault_id)?, doc_id))
            })
            .collect::<Result<_, AccountFfiError>>()?;
        let mut kept: BTreeSet<DeviceId> = ids(&survivors)?.into_iter().collect();
        kept.insert(me.inner.device_id());
        Ok(fleet::vaults_left_out(&self.view, &rekeyed, &kept)
            .into_iter()
            .map(Into::into)
            .collect())
    }

    /// The People Lost or Stolen, run from this device (`me`) with the
    /// account's keys `account`, would leave out, keeping it and the devices
    /// `survivors`: those only a device it removes has verified, ascending by
    /// id. Name them before running it: each is gone from the account, with
    /// whatever was shared with them, until verified as a new Person. The rest
    /// stay verified, but they know the account by its old keys: to go on
    /// sharing with one, remove and verify them again too.
    ///
    /// # Errors
    /// [`AccountFfiError::InvalidKeyLength`].
    pub fn people_left_out(
        &self,
        me: Arc<DeviceSyncKeys>,
        account: Arc<PairingAccountKeys>,
        survivors: Vec<Vec<u8>>,
    ) -> Result<Vec<Vec<u8>>, AccountFfiError> {
        let mut kept: BTreeSet<DeviceId> = ids(&survivors)?.into_iter().collect();
        kept.insert(me.inner.device_id());
        let recovery = account.inner.recovery_public_key();
        Ok(fleet::people_left_out(&self.view, &recovery, &kept)
            .iter()
            .map(|person| person.to_vec())
            .collect())
    }

    /// Plans Lost or Stolen: replacing the account's identity and encryption
    /// keys (`account`) with `new_account` ([`PairingAccountKeys::replaced`],
    /// stored before anything is written) under the recovery code the user
    /// typed, `recovery_code`, or, for a user without it (`None`), under the
    /// old identity key, keeping the devices `survivors` and removing
    /// every other, run by this device (`me`) from this read, which must be
    /// fresh and of the document this device is at. The new fleet document, its
    /// key, and the vaults re-keyed are as for [`Self::plan_removal`]:
    /// give every vault this device holds and can open. Every other vault is
    /// left out ([`Self::vaults_left_out`], and
    /// `FleetLostOrStolenPlan::left_out` for what the plan did), as is one
    /// this read doesn't let this device re-key.
    ///
    /// **Who remains is the user's choice**, by device as the client knows
    /// them from outside the fleet: with the old identity key a thief can
    /// enrol devices of its own and tombstone the account's, so with the
    /// recovery code a device listed as removed can be chosen (it is
    /// reinstated), and every device not chosen is removed. This device
    /// always remains. A device whose enrolment clashes in this read can't
    /// be chosen: it pairs again. This device names itself by its own
    /// stored enrolment, `my_enrolment` (the one its pairing bundle
    /// carried), not by the read's, so a thief signing an enrolment that
    /// clashes with it can't stop it running Lost or Stolen.
    ///
    /// **Without the recovery code** the lost device can race the
    /// replacement with one of its own (it holds the same old key), and
    /// nothing is reinstated: this device and every survivor must be
    /// current. The handover tells the user so, and that entering the
    /// recovery code later, from a device still reading the old document,
    /// outranks either replacement there; a device that already followed the
    /// lost device's is paired again. A replacement starts the account's
    /// fleet epochs again, at 1, whatever epoch the read shows.
    ///
    /// **With the recovery code, the replacement signs the backup
    /// generation it raises the account to**: one past that of the backup
    /// key this device holds, `backup_key` (`None` for a device without
    /// one; ignored without the code), which must vouch for `account`. Pass
    /// the one it holds before this run, and store the carried one only with
    /// the new account keys: a run planned again needs one that vouches for
    /// `account` too, and signs the generation its first plan signed. A
    /// device whose backup key is behind catches up as it carries it past
    /// the replacement; one whose backup key is at or past that generation
    /// (set up again on it alone) can't, is told so ([`crate::backup::BackupFfiError::BackupKeyOutOfStep`]),
    /// and sets it up again from the code.
    ///
    /// **This device re-keys only vaults it holds**, as for
    /// [`Self::plan_removal`], but the read can't check it: the old identity
    /// key can make the read show this device holding nothing. Never re-key
    /// one it doesn't hold, which would move the account to an empty
    /// document.
    ///
    /// # Errors
    /// As [`Self::plan_removal`] but never
    /// [`AccountFfiError::RemovalOutOfStep`] or one about a vault this device
    /// can't re-key, and
    /// [`AccountFfiError::RemovalNotTheRecoveryKey`] if `recovery_code`
    /// isn't this account's or `new_account` isn't new keys under it;
    /// [`AccountFfiError::RemovalBackupKeyNotVouched`] if, with it,
    /// `backup_key` doesn't vouch for `account` (set it up again from the
    /// code first);
    /// [`AccountFfiError::RemovalSurvivorNotEnrolled`] if a survivor isn't
    /// enrolled in this read; [`AccountFfiError::DeviceUnknown`] if
    /// `my_enrolment` isn't this device's under the account identity key,
    /// or, without the recovery code, this device isn't current;
    /// [`AccountFfiError::RemovalSurvivorRemoved`] if, without the recovery
    /// code, a survivor was removed; [`AccountFfiError::RemovalMovedOn`] if
    /// the account's keys have been replaced from this document already by
    /// the recovery key, or, without it, by anyone;
    /// [`AccountFfiError::Random`] if the system random source fails (the
    /// recovery key signs hedged).
    #[allow(clippy::too_many_arguments)]
    pub fn plan_lost_or_stolen(
        &self,
        me: Arc<DeviceSyncKeys>,
        my_enrolment: Vec<u8>,
        account: Arc<PairingAccountKeys>,
        recovery_code: Option<String>,
        backup_key: Option<Arc<BackupKey>>,
        new_account: Arc<PairingAccountKeys>,
        survivors: Vec<Vec<u8>>,
        new_key: Arc<FleetKey>,
        new_ticket: Vec<u8>,
        rekeyed: Vec<RekeyedVaultInput>,
    ) -> Result<Arc<FleetLostOrStolenPlan>, AccountFfiError> {
        let account_recovery = account.inner.recovery_public_key();
        let recovery = recovery_code
            .map(|code| {
                let code = Zeroizing::new(code);
                let secret = keys_account::check_recovery_code(&code, &account_recovery)
                    .map_err(|_| AccountFfiError::RemovalNotTheRecoveryKey)?;
                let generation = code_link_generation(backup_key.as_deref(), &account)
                    .map_err(|_| AccountFfiError::RemovalBackupKeyNotVouched)?;
                Ok::<_, AccountFfiError>((secret, generation))
            })
            .transpose()?;
        let new_account = NewAccount {
            keys: &new_account.inner,
            recovery: recovery.as_ref().map(|(secret, generation)| CodeAuthority {
                secret,
                generation: *generation,
            }),
        };
        self.plan_replacement(
            me,
            &my_enrolment,
            &account,
            &survivors,
            new_key,
            new_ticket,
            rekeyed,
            |by, survivors, new_fleet, rekeyed| {
                fleet::plan_lost_or_stolen(
                    &self.view,
                    by,
                    &new_account,
                    survivors,
                    new_fleet,
                    rekeyed,
                    write_access,
                )
            },
        )
    }

    /// Plans changing the account's recovery code to `new_code`, which the
    /// person has typed back, and its keys with it
    /// ([`CheckedRecoveryCode::new_account`], stored before anything is
    /// written). The rest is as for [`Self::plan_lost_or_stolen`]: this
    /// device and `survivors` stay and every other device is removed, and
    /// every vault this device holds and can open is re-keyed. Everyone the
    /// account verified is left out, to be verified again: show
    /// [`Self::people_left_out`] of the new account first.
    ///
    /// With `old_code`, as the user typed it, every device kept follows by
    /// itself. Without it (`None`) each asks its user for the new code first,
    /// and until then the old code still stands there and outranks this.
    ///
    /// The backup key starts again under the new code: store the plan's
    /// (`FleetLostOrStolenPlan::new_backup_key`) with the new account keys.
    /// Backups written before open with the old code only.
    ///
    /// # Errors
    /// As [`Self::plan_lost_or_stolen`] but never
    /// [`AccountFfiError::RemovalBackupKeyNotVouched`];
    /// [`AccountFfiError::RemovalNotTheRecoveryKey`] if `old_code` isn't this
    /// account's, or `new_code` is; [`AccountFfiError::RemovalMovedOn`] also
    /// if a change to this code is here already, to another document or
    /// keeping other devices: plan that one again, or make another code.
    #[allow(clippy::too_many_arguments)]
    pub fn plan_new_recovery_code(
        &self,
        me: Arc<DeviceSyncKeys>,
        my_enrolment: Vec<u8>,
        account: Arc<PairingAccountKeys>,
        old_code: Option<String>,
        new_code: Arc<CheckedRecoveryCode>,
        survivors: Vec<Vec<u8>>,
        new_key: Arc<FleetKey>,
        new_ticket: Vec<u8>,
        rekeyed: Vec<RekeyedVaultInput>,
    ) -> Result<Arc<FleetLostOrStolenPlan>, AccountFfiError> {
        let old_code = old_code
            .map(|code| {
                let code = Zeroizing::new(code);
                keys_account::check_recovery_code(&code, &account.inner.recovery_public_key())
                    .map_err(|_| AccountFfiError::RemovalNotTheRecoveryKey)
            })
            .transpose()?;
        let new_recovery = NewRecovery {
            keys: new_code.account(),
            new_code: new_code.secret(),
            old_code: old_code.as_ref(),
        };
        self.plan_replacement(
            me,
            &my_enrolment,
            &account,
            &survivors,
            new_key,
            new_ticket,
            rekeyed,
            |by, survivors, new_fleet, rekeyed| {
                fleet::plan_recovery_change(
                    &self.view,
                    by,
                    &new_recovery,
                    survivors,
                    new_fleet,
                    rekeyed,
                    write_access,
                )
            },
        )
    }

    /// The account's backup key under the new recovery code that this
    /// document was moved to, from a read of it as the new account: store it
    /// in place of this device's own, which the old code signed. Take it once,
    /// while following that change and before following on from here: no later
    /// document has it, and one set up again since outranks it. `None` until
    /// it arrives, and in a document the account came to under the code it
    /// had.
    #[must_use]
    pub fn new_backup_key(&self) -> Option<Arc<BackupKey>> {
        self.view
            .backup_key()
            .map(|binding| BackupKey::wrap(binding.clone().into()))
    }

    /// The account's replacement keys sealed for this device (`me`, with its
    /// vault key `my_key`, so once the app is unlocked) in this read of the
    /// account's fleet document, if a current device sealed them and they
    /// are exactly the keys the followed replacement signed: the account
    /// this document is read as (`account_identity`), its new encryption
    /// key (`account_encryption`, from [`FollowedFleet::new_encryption`]),
    /// under `account_recovery`, the recovery key this device already
    /// holds, or [`FollowedFleet::new_recovery`] where the code changed. Store their stored form in place of the old account keys.
    /// `None`: none here for this device, or none opens.
    ///
    /// # Errors
    /// [`AccountFfiError::InvalidKeyLength`] if a key isn't its length, or
    /// `account_encryption` is 1,216 bytes that aren't an X-Wing key.
    pub fn take_up_account_keys(
        &self,
        me: Arc<DeviceSyncKeys>,
        my_key: Arc<DeviceVaultKey>,
        account_identity: Vec<u8>,
        account_encryption: Vec<u8>,
        account_recovery: Vec<u8>,
    ) -> Result<Option<Arc<PairingAccountKeys>>, AccountFfiError> {
        let expected = kp::AccountPublicKeys {
            identity: signing_key(&account_identity)?,
            recovery: key32(&account_recovery)?,
            encryption: kem_public_or(
                &account_encryption,
                AccountFfiError::InvalidKeyLength,
                AccountFfiError::InvalidKeyLength,
            )?,
        };
        let me = me.inner.device_id();
        Ok(self
            .view
            .sealed_account_keys
            .iter()
            .filter(|(_, sealed)| sealed.identity() == expected.identity)
            .filter(|(sealer, _)| {
                self.view
                    .devices
                    .iter()
                    .any(|device| device.enrolment.device_id() == *sealer)
            })
            .find_map(|(sealer, sealed)| {
                sealed.open(&self.view.doc_id, &me, my_key.inner(), sealer, &expected)
            })
            .map(|keys| {
                Arc::new(PairingAccountKeys {
                    inner: Arc::new(keys),
                })
            }))
    }

    /// This device's enrolment (`me`) as this read holds it, signed by the
    /// identity key the document is read as. After taking up replacement
    /// account keys, store it in place of the enrolment stored at pairing,
    /// which the replaced identity key signed: a later Lost or Stolen asks
    /// for this device's enrolment under the account's current keys.
    /// `None`: the read holds none for this device, or one clashing with
    /// another.
    #[must_use]
    pub fn enrolment(&self, me: Arc<DeviceSyncKeys>) -> Option<Vec<u8>> {
        let me = me.inner.device_id();
        self.view
            .enrolled
            .iter()
            .find(|enrolment| enrolment.device_id() == me)
            .map(|enrolment| enrolment.to_bytes().to_vec())
    }

    /// The account's next fleet document, for this device `me`, which has
    /// accepted fleet epochs up to `accepted_epoch` (0 until it first
    /// follows one). Needs only the relay key, so a locked device follows.
    ///
    /// # Errors
    /// [`AccountFfiError::FleetSuccessorNone`] if this read names none;
    /// [`AccountFfiError::FleetSuccessorStale`] if it doesn't replace the
    /// account's keys and its epoch isn't above `accepted_epoch`;
    /// [`AccountFfiError::FleetSuccessorNotOpened`] if it changes the
    /// account's recovery code ([`Self::follow_move`] follows that), or if
    /// nothing a current device sealed opens for this device to the key and
    /// ticket the successor names: not yet (they arrive apart from the
    /// successor), or not for this device. Neither ever means the
    /// device was removed: [`crate::fleet::FleetReadResult::removed`] says
    /// that.
    pub fn follow(
        &self,
        accepted_epoch: u64,
        me: Arc<DeviceSyncKeys>,
    ) -> Result<FollowedFleet, AccountFfiError> {
        Ok(self
            .view
            .open_successor(accepted_epoch, &me.inner, write_access)?
            .into())
    }

    /// The new recovery code this read asks this device's (`me`) user about,
    /// if one waits for a yes and nothing outranks it.
    #[must_use]
    pub fn new_recovery_code_asks(&self, me: Arc<DeviceSyncKeys>) -> Option<NewRecoveryCodeAsks> {
        self.view
            .recovery_change_asks(&me.inner.device_id())
            .map(Into::into)
    }

    /// On the device that made a new recovery code, from a read of the
    /// document it moved the account to: the characters its other devices
    /// are asked with ([`NewRecoveryCodeAsks::characters`]), to show for as
    /// long as one of them may still ask
    /// ([`crate::SyncAccountStatus::yet_to_follow`]). `recovery` is the
    /// account's recovery key, the new one. `None` before any move. A later
    /// move, such as removing a device, ends this: the characters are then
    /// of no change a device asks about.
    ///
    /// # Errors
    /// [`AccountFfiError::InvalidKeyLength`].
    pub fn new_recovery_code_characters(
        &self,
        recovery: Vec<u8>,
    ) -> Result<Option<String>, AccountFfiError> {
        let recovery = key32(&recovery)?;
        Ok(self
            .view
            .recovery_change_characters(recovery)
            .map(|characters| characters.to_string()))
    }

    /// As [`Self::follow`], and following a change of the account's recovery
    /// code too, for a caller that stores the new recovery key
    /// ([`FollowedFleet::new_recovery`]). One the old code signed is
    /// followed locked or not, without a `yes`. One it didn't waits for the
    /// user's `yes` to it here: the [`NewRecoveryCodeAsks::change`] they were
    /// asked about ([`Self::new_recovery_code_asks`]). Any other replacement
    /// of the account's keys outranks it, and is followed without one; Remove
    /// Device doesn't, and waits behind it.
    ///
    /// # Errors
    /// As [`Self::follow`]; [`AccountFfiError::InvalidKeyLength`] for a `yes`
    /// that isn't a change; and [`AccountFfiError::FleetSuccessorNeedsYes`]
    /// if a change waits for a yes and `yes` isn't to one waiting here: ask,
    /// and until then stay, syncing nothing.
    pub fn follow_move(
        &self,
        accepted_epoch: u64,
        me: Arc<DeviceSyncKeys>,
        yes: Option<Vec<u8>>,
    ) -> Result<FollowedFleet, AccountFfiError> {
        let yes = yes
            .map(|change| key32(&change))
            .transpose()?
            .map(RecoveryChangeId::of);
        Ok(self
            .view
            .open_move(accepted_epoch, &me.inner, yes.as_ref(), write_access)?
            .into())
    }

    /// What this device (`me`) says again in the account's new fleet
    /// document, from this read of the old one, sealed for the new one
    /// (`new`, under the key it was read with) at its sequences there after
    /// `last_sequence` (`None` in a document it hasn't written to) as of
    /// `now_micros`: what it says about itself, what it holds, the invites it
    /// issued or opened, and what it sealed itself and others of each vault
    /// still on the epoch it sealed it at, its password with it. It needs no
    /// key of any vault, so a locked device carries as much.
    ///
    /// # Errors
    /// [`AccountFfiError::FleetNotTheSuccessor`] if `new` doesn't carry the
    /// account's successor from this document to it, under the key it was
    /// read with;
    /// [`AccountFfiError::DeviceUnknown`] if this device isn't current in
    /// `new`; [`AccountFfiError::FleetSequencesUsedUp`];
    /// [`AccountFfiError::Random`].
    pub fn carry_over(
        &self,
        new: Arc<FleetSuccession>,
        me: Arc<DeviceSyncKeys>,
        last_sequence: Option<u64>,
        now_micros: u64,
    ) -> Result<SealedFleetBatch, AccountFfiError> {
        // The new document carries the account's successor that moved it
        // there from this one (the device running the removal carries over
        // before it writes that successor here).
        let moved_here = new.view.account_records.iter().any(|record| {
            matches!(record, FleetRecord::FleetSuccessor(successor)
                if successor.leaves(&self.view.doc_id)
                    && successor.names(new.key.inner(), &new.view.doc_id))
        });
        if !moved_here {
            return Err(AccountFfiError::FleetNotTheSuccessor);
        }
        let enrolment = new.enrolment_of(&me)?;
        seal_batch(
            &me,
            &new.key,
            &new.view.doc_id,
            &fleet::carry_over(&self.view, &new.view, enrolment),
            last_sequence,
            now_micros,
        )
    }
}

// ─── a planned removal ──────────────────────────────────────────────────────

/// Where a removal or replacement writes, and what it seals with.
struct PlannedWrites {
    remover: Arc<DeviceSyncKeys>,
    old_doc_id: [u8; DOC_ID_BYTES],
    /// The key the old document was read with.
    old_key: Arc<FleetKey>,
    new_key: Arc<FleetKey>,
    new_doc_id: [u8; DOC_ID_BYTES],
}

impl PlannedWrites {
    fn seal_new_doc(
        &self,
        records: &[FleetRecord],
        last_sequence: Option<u64>,
        now_micros: u64,
    ) -> Result<SealedFleetBatch, AccountFfiError> {
        seal_batch(
            &self.remover,
            &self.new_key,
            &self.new_doc_id,
            records,
            last_sequence,
            now_micros,
        )
    }

    fn seal_old_doc(
        &self,
        records: &[FleetRecord],
        last_sequence: Option<u64>,
        now_micros: u64,
    ) -> Result<SealedFleetBatch, AccountFfiError> {
        seal_batch(
            &self.remover,
            &self.old_key,
            &self.old_doc_id,
            records,
            last_sequence,
            now_micros,
        )
    }
}

/// What a removal writes, sealed by the device running it.
#[derive(uniffi::Object)]
pub struct FleetRemovalPlan {
    plan: RemovalPlan,
    writes: PlannedWrites,
}

#[uniffi::export]
impl FleetRemovalPlan {
    /// The new document's fleet epoch: store it as the epoch this device has
    /// accepted, with the new key and document.
    #[must_use]
    pub fn epoch(&self) -> u64 {
        self.plan.epoch
    }

    /// The new document's id.
    #[must_use]
    pub fn new_doc_id(&self) -> Vec<u8> {
        self.writes.new_doc_id.to_vec()
    }

    /// The new document's entries, sealed by the device running the removal
    /// at the sequences after `last_sequence` (`None` the first time; a
    /// removal written again after a stop gives the last it used): write
    /// them first, with that device's author, so the document is whole when
    /// the others follow to it.
    ///
    /// # Errors
    /// [`AccountFfiError::FleetSequencesUsedUp`], [`AccountFfiError::Random`].
    pub fn seal_new_doc(
        &self,
        last_sequence: Option<u64>,
        now_micros: u64,
    ) -> Result<SealedFleetBatch, AccountFfiError> {
        self.writes
            .seal_new_doc(&self.plan.new_doc, last_sequence, now_micros)
    }

    /// The old document's entries (each remaining device's key and ticket,
    /// this one's included, then the successor, then the tombstone), sealed
    /// under the key the old document was read with, at the sequences after
    /// `last_sequence`,
    /// this device's last there. Write them, in order, once the new
    /// document's are: nothing is written to the old document after.
    ///
    /// # Errors
    /// [`AccountFfiError::FleetSequencesUsedUp`], [`AccountFfiError::Random`].
    pub fn seal_old_doc(
        &self,
        last_sequence: Option<u64>,
        now_micros: u64,
    ) -> Result<SealedFleetBatch, AccountFfiError> {
        self.writes
            .seal_old_doc(&self.plan.old_doc, last_sequence, now_micros)
    }

    /// Whether another removal moved the account on from the old document
    /// too, as `old_now`, a read of the old document once this removal's
    /// entries are in it, shows. Keep reading the old document while serving
    /// it; on [`FleetRemovalRace::AlsoRemoved`] tell the user the account
    /// split and ask them to remove each device named again, from this
    /// device; on [`FleetRemovalRace::AccountReplaced`], tell them this
    /// device pairs again. `None`: no other removal has reached this reader.
    ///
    /// # Errors
    /// [`AccountFfiError::RemovalNotTheOldDocument`] if `old_now` is a read
    /// of another document.
    pub fn raced(
        &self,
        old_now: Arc<FleetSuccession>,
    ) -> Result<Option<FleetRemovalRace>, AccountFfiError> {
        let raced = self
            .plan
            .raced(&old_now.view)
            .map_err(|NotTheOldDocument| AccountFfiError::RemovalNotTheOldDocument)?;
        Ok(raced.map(|raced| match raced {
            RemovalRaced::AlsoRemoved(devices) => FleetRemovalRace::AlsoRemoved {
                devices: devices.iter().map(|id| id.as_bytes().to_vec()).collect(),
            },
            RemovalRaced::NoOtherTombstone => FleetRemovalRace::NoOtherTombstone,
            RemovalRaced::AccountReplaced => FleetRemovalRace::AccountReplaced,
        }))
    }
}

/// What Lost or Stolen, or a change of the recovery code, writes, sealed by
/// the device running it.
#[derive(uniffi::Object)]
pub struct FleetLostOrStolenPlan {
    plan: LostOrStolenPlan,
    writes: PlannedWrites,
}

impl FleetLostOrStolenPlan {
    /// The plan.
    pub(crate) fn plan(&self) -> &LostOrStolenPlan {
        &self.plan
    }
}

#[uniffi::export]
impl FleetLostOrStolenPlan {
    /// The new document's fleet epoch: store it as the epoch this device has
    /// accepted, with the new key, document and account keys.
    #[must_use]
    pub fn epoch(&self) -> u64 {
        self.plan.epoch
    }

    /// The new document's id.
    #[must_use]
    pub fn new_doc_id(&self) -> Vec<u8> {
        self.writes.new_doc_id.to_vec()
    }

    /// The vaults the new document leaves out, for the user to add to the
    /// account again.
    #[must_use]
    pub fn left_out(&self) -> Vec<FleetLeftOutVault> {
        self.plan.left_out.iter().cloned().map(Into::into).collect()
    }

    /// The People the new document leaves out
    /// ([`FleetSuccession::people_left_out`]).
    #[must_use]
    pub fn people_left_out(&self) -> Vec<Vec<u8>> {
        let people = self.plan.people_left_out.iter();
        people.map(|person| person.to_vec()).collect()
    }

    /// The new document's entries, as for
    /// [`FleetRemovalPlan::seal_new_doc`]: write them first.
    ///
    /// # Errors
    /// [`AccountFfiError::FleetSequencesUsedUp`], [`AccountFfiError::Random`].
    pub fn seal_new_doc(
        &self,
        last_sequence: Option<u64>,
        now_micros: u64,
    ) -> Result<SealedFleetBatch, AccountFfiError> {
        self.writes
            .seal_new_doc(&self.plan.new_doc, last_sequence, now_micros)
    }

    /// The old document's entries (each remaining device's key and ticket,
    /// this one's included, then the replacement, which removes every device
    /// it doesn't name), sealed under
    /// the key the old document was read with: write them, in order, once
    /// the new document's are. Nothing is written to the old document after.
    ///
    /// # Errors
    /// [`AccountFfiError::FleetSequencesUsedUp`], [`AccountFfiError::Random`].
    pub fn seal_old_doc(
        &self,
        last_sequence: Option<u64>,
        now_micros: u64,
    ) -> Result<SealedFleetBatch, AccountFfiError> {
        self.writes
            .seal_old_doc(&self.plan.old_doc, last_sequence, now_micros)
    }
}

/// A vault a fleet read's entries name without its epoch record.
#[derive(uniffi::Record, Debug, Clone, PartialEq, Eq)]
pub struct FleetUnindexedVault {
    pub vault_id: Vec<u8>,
    /// The devices that wrote those entries, ascending.
    pub written_by: Vec<Vec<u8>>,
    /// The current devices the entries say may hold it (sealed it, were
    /// sealed it, are carried for it, or say they hold its secrets),
    /// ascending: what a client tells the user before writing it off.
    pub names: Vec<Vec<u8>>,
}

/// A vault as this device holds it, for [`FleetSuccession::vaults_left_out`].
#[derive(uniffi::Record, Debug, Clone, PartialEq, Eq)]
pub struct FleetVaultHere {
    /// The vault's id in the account.
    pub vault_id: Vec<u8>,
    /// The document this device syncs it on, which may be one the account
    /// has since moved it off.
    pub doc_id: Vec<u8>,
}

/// A vault Lost or Stolen leaves out of the account
/// ([`FleetSuccession::vaults_left_out`]).
#[derive(uniffi::Record, Debug, Clone, PartialEq, Eq)]
pub struct FleetLeftOutVault {
    pub vault_id: Vec<u8>,
    /// The devices that stay and say themselves they hold it, ascending.
    pub held_by: Vec<Vec<u8>>,
}

impl From<LeftOutVault> for FleetLeftOutVault {
    fn from(vault: LeftOutVault) -> Self {
        Self {
            vault_id: vault.vault_id.to_vec(),
            held_by: vault
                .held_by
                .iter()
                .map(|device| device.as_bytes().to_vec())
                .collect(),
        }
    }
}

/// Another removal from the same old fleet document, which moved the
/// account to a document of its own: the remaining devices are split
/// between the two until the user removes again each device the other
/// removed.
#[derive(uniffi::Enum, Debug, Clone, PartialEq, Eq)]
pub enum FleetRemovalRace {
    /// The devices the other removal removed and this one didn't, in
    /// ascending order of device id: each is still current in this
    /// removal's new document, so the user removes each again from here.
    AlsoRemoved { devices: Vec<Vec<u8>> },
    /// The other removal's successor is in the old document, and no
    /// tombstone of a device this one didn't remove has reached this reader:
    /// read again, or it removed the same device as this one.
    NoOtherTombstone,
    /// Lost or Stolen replaced the account's keys from the old document,
    /// outranking this removal: every device still reading the old document
    /// follows the replacement, and this device, like every device that
    /// followed this removal, pairs again. Tell the user so; never follow a
    /// replacement from here. If the user didn't run Lost or Stolen
    /// themselves and the replacement isn't the recovery key's
    /// ([`crate::fleet::FleetReadResult::replacement`]), the account key is in someone
    /// else's hands: the devices on this removal's new document are
    /// unaffected, and the user runs Lost or Stolen from there instead.
    AccountReplaced,
}

#[cfg(test)]
mod tests {
    use keys_account::EnrolmentRequest;
    use keys_pairing::{AccountKeys, DeviceKeys};

    use super::*;

    #[test]
    fn a_device_names_itself_only_by_its_own_enrolment_under_the_account() {
        let (account, _) = AccountKeys::generate().expect("rng");
        let (other_account, _) = AccountKeys::generate().expect("rng");
        let enrol = |account: &AccountKeys, keys: &DeviceKeys| {
            let id = || {
                kp::keys::ed25519_half(
                    &DeviceKeys::generate()
                        .expect("rng")
                        .sync_keys()
                        .signing_public_key(),
                )
            };
            DeviceEnrolment::sign(account, &EnrolmentRequest::sign(keys, id(), id()))
                .expect("usable keys")
                .to_bytes()
                .to_vec()
        };
        let me = DeviceKeys::generate().expect("rng");
        let other = DeviceKeys::generate().expect("rng");
        let identity = account.identity_public_key();
        let my_id = me.sync_keys().device_id();

        let mine = own_enrolment(&enrol(&account, &me), &identity, &my_id).expect("mine");
        assert_eq!(mine.device_id(), my_id);
        for bytes in [
            enrol(&account, &other),
            enrol(&other_account, &me),
            Vec::new(),
        ] {
            assert!(matches!(
                own_enrolment(&bytes, &identity, &my_id),
                Err(AccountFfiError::DeviceUnknown)
            ));
        }
    }
}
