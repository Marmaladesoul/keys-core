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
//! If it stops before the old document's last entry (the tombstone) is
//! written, it plans again from a fresh read with what it kept, and writes
//! both again; once the tombstone is in, the removal is done.
//!
//! **Following.** A device whose read of its fleet document names a
//! successor ([`FleetReadResult::successor_epoch`]) opens it
//! ([`FleetSuccession::follow`]) with the fleet epoch it last accepted:
//! a successor at or below that epoch is refused, so an old document can't
//! send the device back. It joins the new document with the ticket, reads
//! it, carries its own word over ([`FleetSuccession::carry_over`]) and
//! stores the new key, document and epoch in place of the old. A locked
//! device follows too, with its relay key, and carries over without its
//! vault key; once unlocked, it seals itself each vault it holds that it
//! isn't yet a member of in the new document
//! ([`crate::vault_secrets::FleetVaultSecrets::seal_for`], itself as both
//! sealer and member) and opens the keyfile keys of the vaults re-keyed for
//! it.
//!
//! **Removed.** A device whose read lists it among
//! [`FleetReadResult::removed`] has been removed: it says so to the user
//! and stops syncing. Nothing of the new document opens for it.
//!
//! [`FleetReadResult::succession`]: crate::fleet::FleetReadResult::succession
//! [`FleetReadResult::successor_epoch`]: crate::fleet::FleetReadResult::successor_epoch
//! [`FleetReadResult::removed`]: crate::fleet::FleetReadResult::removed

// uniffi exports take owned arguments.
#![allow(clippy::needless_pass_by_value)]

use std::sync::Arc;

use keys_account::fleet::{
    self, CarriedOver, FleetRecord, FleetView, HeldVault, MAX_FLEET_TICKET_BYTES, NewFleet,
    NotTheOldDocument, RekeyedVault, RemovalPlan, RemovalRaced, RemovalRefused, Remover,
    SuccessorRefused,
};
use keys_account::statement::DOC_ID_BYTES;
use keys_account::{DeviceEnrolment, next_sequence};
use keys_pairing::vault_seal::KEYFILE_KEY_BYTES;
use zeroize::Zeroizing;

use crate::account::{AccountFfiError, DeviceSyncKeys, DeviceVaultKey, key32};
use crate::fleet::{FleetKey, SealedFleetEntry, vault_id};
use crate::pairing::PairingAccountKeys;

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
            RemovalRefused::VaultsNotRekeyed(_) => Self::RemovalVaultsNotRekeyed,
            RemovalRefused::AnotherDeviceMayHold(_) => Self::RemovalAnotherDeviceMayHold,
            RemovalRefused::NotHeldByRemover(_) => Self::RemovalNotHeldByRemover,
            RemovalRefused::UnknownVault(_) => Self::VaultUnknown,
            RemovalRefused::GivenTwice(_) => Self::RemovalVaultGivenTwice,
            RemovalRefused::FleetTicketNotForDocument => Self::FleetTicketInvalid,
            RemovalRefused::VaultTicketNotForDocument(_) => Self::VaultTicketInvalid,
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
            SuccessorRefused::NothingOpens => Self::FleetSuccessorNotOpened,
        }
    }
}

/// The document a write ticket is for: a client's ticket parser.
fn write_document(ticket: &[u8]) -> Option<[u8; DOC_ID_BYTES]> {
    keys_iroh_sync::write_ticket_document(ticket)
}

/// The key of a keyfile, given as its file contents in any format a vault's
/// keyfile may take.
fn keyfile_key(keyfile: &[u8]) -> Result<Zeroizing<[u8; KEYFILE_KEY_BYTES]>, AccountFfiError> {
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

    /// `me`'s enrolment, if it is a current device in this read.
    fn enrolment_of(&self, me: &DeviceSyncKeys) -> Result<&DeviceEnrolment, AccountFfiError> {
        let id = me.inner.signing_public_key();
        self.view
            .devices
            .iter()
            .map(|device| &device.enrolment)
            .find(|enrolment| enrolment.device_id() == id)
            .ok_or(AccountFfiError::DeviceUnknown)
    }
}

/// A vault re-keyed for a removal: its new document's write `ticket`, its
/// new `keyfile` (the file contents, in any format a vault's keyfile may
/// take; the KDBX is re-encrypted under it), and the remaining devices the
/// user chose as its `members`, by device id.
#[derive(uniffi::Record)]
pub struct RekeyedVaultInput {
    pub vault_id: Vec<u8>,
    pub ticket: Vec<u8>,
    pub keyfile: Vec<u8>,
    pub members: Vec<Vec<u8>>,
}

/// A [`RekeyedVaultInput`] whose ticket and keyfile are wiped when dropped.
struct SecretRekeyedVault {
    vault_id: Vec<u8>,
    ticket: Zeroizing<Vec<u8>>,
    keyfile: Zeroizing<Vec<u8>>,
    members: Vec<Vec<u8>>,
}

impl From<RekeyedVaultInput> for SecretRekeyedVault {
    fn from(vault: RekeyedVaultInput) -> Self {
        Self {
            vault_id: vault.vault_id,
            ticket: Zeroizing::new(vault.ticket),
            keyfile: Zeroizing::new(vault.keyfile),
            members: vault.members,
        }
    }
}

/// A vault this device holds, as it keeps it: the write `ticket` of the
/// vault's current document and its `keyfile` (the file contents).
#[derive(uniffi::Record)]
pub struct HeldVaultInput {
    pub vault_id: Vec<u8>,
    pub ticket: Vec<u8>,
    pub keyfile: Vec<u8>,
}

/// A [`HeldVaultInput`] whose ticket and keyfile are wiped when dropped.
struct SecretHeldVault {
    vault_id: Vec<u8>,
    ticket: Zeroizing<Vec<u8>>,
    keyfile: Zeroizing<Vec<u8>>,
}

impl From<HeldVaultInput> for SecretHeldVault {
    fn from(vault: HeldVaultInput) -> Self {
        Self {
            vault_id: vault.vault_id,
            ticket: Zeroizing::new(vault.ticket),
            keyfile: Zeroizing::new(vault.keyfile),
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
}

/// What a device says again in the account's new fleet document.
#[derive(uniffi::Record)]
pub struct FleetCarryOver {
    pub sealed: SealedFleetBatch,
    /// Vaults it holds whose secrets it couldn't seal to itself: no vault key
    /// was given (the app is locked), or the ticket isn't for the vault's
    /// current document in the new one (a vault re-keyed by the removal,
    /// whose new secrets it opens instead).
    pub not_resealed: Vec<Vec<u8>>,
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
        let ids = |devices: &[[u8; 32]]| devices.iter().map(|d| d.to_vec()).collect();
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
        let device = key32(&device)?;
        Ok(self
            .view
            .vaults
            .iter()
            .filter(|vault| vault.may_hold(&device))
            .map(|vault| vault.vault_id.to_vec())
            .collect())
    }

    /// Plans removing the device `removed`, run by this device (`me`, with
    /// its vault key `my_key`, since removal is user-present, and the
    /// account's keys), which has accepted fleet epochs up to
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
    /// [`AccountFfiError::SealerVaultKeyMismatch`] if `my_key` isn't this
    /// device's enrolled vault key; [`AccountFfiError::Random`].
    #[allow(clippy::too_many_arguments)]
    pub fn plan_removal(
        &self,
        accepted_epoch: u64,
        removed: Vec<u8>,
        me: Arc<DeviceSyncKeys>,
        my_key: Arc<DeviceVaultKey>,
        account: Arc<PairingAccountKeys>,
        new_key: Arc<FleetKey>,
        new_ticket: Vec<u8>,
        rekeyed: Vec<RekeyedVaultInput>,
        written_off: Vec<Vec<u8>>,
    ) -> Result<Arc<FleetRemovalPlan>, AccountFfiError> {
        let removed = key32(&removed)?;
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
        let mut keyfile_keys = Vec::with_capacity(rekeyed.len());
        let mut doc_ids = Vec::with_capacity(rekeyed.len());
        for vault in &rekeyed {
            keyfile_keys.push(keyfile_key(&vault.keyfile)?);
            doc_ids.push(write_document(&vault.ticket).ok_or(AccountFfiError::VaultTicketInvalid)?);
        }
        let rekeyed = rekeyed
            .iter()
            .zip(&keyfile_keys)
            .zip(doc_ids)
            .map(|((vault, keyfile_key), doc_id)| {
                Ok(RekeyedVault {
                    vault_id: vault_id(&vault.vault_id)?,
                    doc_id,
                    ticket: &vault.ticket,
                    keyfile_key,
                    members: vault
                        .members
                        .iter()
                        .map(|member| key32(member))
                        .collect::<Result<_, _>>()?,
                })
            })
            .collect::<Result<Vec<_>, AccountFfiError>>()?;
        let plan = fleet::plan_removal(
            &self.view,
            accepted_epoch,
            &removed,
            &Remover {
                account: &account.inner,
                enrolment: self.enrolment_of(&me)?,
                vault_key: my_key.inner(),
            },
            &NewFleet {
                key: new_key.inner(),
                doc_id: new_doc_id,
                ticket: &new_ticket,
            },
            &rekeyed,
            &written_off,
            write_document,
        )?;
        Ok(Arc::new(FleetRemovalPlan {
            plan,
            remover: me,
            old_doc_id: self.view.doc_id,
            old_key: Arc::clone(&self.key),
            new_key,
            new_doc_id,
        }))
    }

    /// The account's next fleet document, for this device `me`, which has
    /// accepted fleet epochs up to `accepted_epoch` (0 until it first
    /// follows one). Needs only the relay key, so a locked device follows.
    ///
    /// # Errors
    /// [`AccountFfiError::FleetSuccessorNone`] if this read names none;
    /// [`AccountFfiError::FleetSuccessorStale`] if its epoch isn't above
    /// `accepted_epoch`; [`AccountFfiError::FleetSuccessorNotOpened`] if
    /// nothing a current device sealed opens for this device to the key and
    /// ticket the successor names: not yet (they arrive apart from the
    /// successor), or not for this device. That alone never means the
    /// device was removed: [`crate::fleet::FleetReadResult::removed`] says
    /// that.
    pub fn follow(
        &self,
        accepted_epoch: u64,
        me: Arc<DeviceSyncKeys>,
    ) -> Result<FollowedFleet, AccountFfiError> {
        let followed = self
            .view
            .open_successor(accepted_epoch, &me.inner, write_document)?;
        Ok(FollowedFleet {
            epoch: followed.epoch,
            doc_id: followed.doc_id.to_vec(),
            key: FleetKey::wrap(followed.key),
            ticket: followed.ticket.to_vec(),
        })
    }

    /// What this device (`me`) says again in the account's new fleet
    /// document, from this read of the old one, sealed for the new one
    /// (`new`, under the key it was read with) at its sequences there after
    /// `last_sequence` (`None` in a document it hasn't written to) as of
    /// `now_micros`: what it says about itself, what it holds, the invites it
    /// issued or opened and, given its vault key (`my_key`, once the app is
    /// unlocked), the secrets of each vault it holds (`held`) sealed to
    /// itself, so it stays a member.
    ///
    /// # Errors
    /// [`AccountFfiError::InvalidVaultIdLength`];
    /// [`AccountFfiError::FleetNotTheSuccessor`] if `new` doesn't carry the
    /// account's successor from this document to it, under the key it was
    /// read with;
    /// [`AccountFfiError::DeviceUnknown`] if this device isn't current in
    /// `new`; [`AccountFfiError::KeyfileEmpty`],
    /// [`AccountFfiError::KeyfileUnreadable`];
    /// [`AccountFfiError::SealerVaultKeyMismatch`] if `my_key` isn't this
    /// device's enrolled vault key; [`AccountFfiError::VaultTicketInvalid`]
    /// for a ticket too long to seal;
    /// [`AccountFfiError::FleetSequencesUsedUp`]; [`AccountFfiError::Random`].
    #[allow(clippy::too_many_arguments)]
    pub fn carry_over(
        &self,
        new: Arc<FleetSuccession>,
        me: Arc<DeviceSyncKeys>,
        my_key: Option<Arc<DeviceVaultKey>>,
        held: Vec<HeldVaultInput>,
        last_sequence: Option<u64>,
        now_micros: u64,
    ) -> Result<FleetCarryOver, AccountFfiError> {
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
        let held: Vec<SecretHeldVault> = held.into_iter().map(Into::into).collect();
        let keyfile_keys = held
            .iter()
            .map(|vault| keyfile_key(&vault.keyfile))
            .collect::<Result<Vec<_>, _>>()?;
        let held = held
            .iter()
            .zip(&keyfile_keys)
            .map(|(vault, keyfile_key)| {
                Ok(HeldVault {
                    vault_id: vault_id(&vault.vault_id)?,
                    ticket: &vault.ticket,
                    keyfile_key,
                })
            })
            .collect::<Result<Vec<_>, AccountFfiError>>()?;
        let CarriedOver {
            records,
            not_resealed,
        } = fleet::carry_over(
            &self.view,
            &new.view,
            enrolment,
            my_key.as_deref().map(DeviceVaultKey::inner),
            &held,
            write_document,
        )?;
        Ok(FleetCarryOver {
            sealed: seal_batch(
                &me,
                &new.key,
                &new.view.doc_id,
                &records,
                last_sequence,
                now_micros,
            )?,
            not_resealed: not_resealed.iter().map(|id| id.to_vec()).collect(),
        })
    }
}

// ─── a planned removal ──────────────────────────────────────────────────────

/// What a removal writes, sealed by the device running it.
#[derive(uniffi::Object)]
pub struct FleetRemovalPlan {
    plan: RemovalPlan,
    remover: Arc<DeviceSyncKeys>,
    old_doc_id: [u8; DOC_ID_BYTES],
    /// The key the old document was read with.
    old_key: Arc<FleetKey>,
    new_key: Arc<FleetKey>,
    new_doc_id: [u8; DOC_ID_BYTES],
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
        self.new_doc_id.to_vec()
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
        seal_batch(
            &self.remover,
            &self.new_key,
            &self.new_doc_id,
            &self.plan.new_doc,
            last_sequence,
            now_micros,
        )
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
        seal_batch(
            &self.remover,
            &self.old_key,
            &self.old_doc_id,
            &self.plan.old_doc,
            last_sequence,
            now_micros,
        )
    }

    /// Whether another removal moved the account on from the old document
    /// too, as `old_now`, a read of the old document once this removal's
    /// entries are in it, shows. Keep reading the old document while serving
    /// it; on [`FleetRemovalRace::AlsoRemoved`] tell the user the account
    /// split and ask them to remove each device named again, from this
    /// device. `None`: no other removal has reached this reader.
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
                devices: devices.iter().map(|id| id.to_vec()).collect(),
            },
            RemovalRaced::NoOtherTombstone => FleetRemovalRace::NoOtherTombstone,
        }))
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
}
