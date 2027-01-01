//! Removing a device: the one procedure Remove Device runs.
//!
//! A removed device holds everything it was ever given: the fleet key and
//! the fleet document's write ticket, and each vault's ticket and keyfile
//! it was a member of. None of it can be taken back, so the account moves
//! on from all of it ([`plan_removal`]):
//!
//! 1. **Every vault the device may hold** (a member at its current epoch,
//!    or sealed its secrets above it) is re-keyed: a new document and a new keyfile at the next epoch, sealed
//!    by the device running the removal to each remaining member it chose
//!    ([`RekeyedVault`]). That device must hold every such vault: removal
//!    refuses, naming them, until it does, so it never leaves a vault the
//!    removed device can still open.
//! 2. **The device is tombstoned**, which outranks its enrolment for good.
//! 3. **A new fleet document under a new fleet key.** The old document gets,
//!    for each remaining device (the one running the removal included), the
//!    new key and ticket sealed to its relay key, then the account's
//!    successor record (the document it leaves, the new epoch, and a check
//!    naming the new document and key; [`super::successor`]), then the
//!    tombstone, last, so a removal stopped part way can be written again.
//!    Nothing else is written to the old document from then on: the removed
//!    device reads it.
//! 4. **The new document starts with the account's own records** (the
//!    remaining devices' enrolments, this removal's tombstone, every vault's
//!    epoch, the People's pins and retirements, and the successor that names
//!    it; nothing of a device an earlier removal removed, so what an account
//!    keeps doesn't grow with its removals), the re-keyed vaults'
//!    new epochs and secrets, for each vault not re-keyed the devices that
//!    may hold it ([`super::carried`]), and what any device may set (the
//!    devices' names, the vaults' looks, which devices should sync which
//!    vaults, the settings, the People's names),
//!    which the device running the removal writes as its own word.
//!
//! What a device says about itself only that device can write, so each
//! remaining device, the one running the removal included, says it again in
//! the new document once it follows ([`carry_over`]): what it says about
//! itself, what it holds, the secrets it sealed and the passwords it wrote
//! for each vault that wasn't re-keyed, so the members stay members, and the
//! invites it issued or opened.
//!
//! What this doesn't do: replace the account identity key (Lost or Stolen
//! does that), or check that the removed device is honest. It still holds
//! the account key, so a hostile one could sign as the account; if there is
//! any doubt about who has it, the verb is Lost or Stolen.

use std::collections::{BTreeMap, BTreeSet};

use keys_pairing::vault_seal::VaultFactors;
use keys_pairing::{AccountKeys, FleetKey};

use super::carried::{CarriedMembers, MAX_CARRIED_MEMBERS};
use super::intent::SwitchIntent;
use super::password::{PasswordSlot, PasswordVersion, VaultPassword};
use super::people::{PersonId, PersonName, PersonRemoved};
use super::read::{DeviceWord, FleetVault, FleetView, PersonState};
use super::record::{
    DeviceId, FleetRecord, LeftDocument, MovedFrom, RecordError, Tombstone, VaultEpoch, VaultId,
    move_keys,
};
use super::secrets::{EpochBinding, HeldSecrets, SealSecretsError, VaultSecrets};
use super::successor::{FleetSuccessor, SuccessorSecrets};
use crate::DeviceEnrolment;
use crate::statement::DOC_ID_BYTES;
use crate::ticket::WriteAccess;

/// The device running the removal: its enrolment, and the account's keys
/// (removal is a user-present act, so the app is unlocked).
pub struct Remover<'a> {
    pub account: &'a AccountKeys,
    pub enrolment: &'a DeviceEnrolment,
}

/// The account's new fleet document, made by the device running the
/// removal: its key, its id and its write ticket.
pub struct NewFleet<'a> {
    pub key: &'a FleetKey,
    pub doc_id: [u8; DOC_ID_BYTES],
    pub ticket: &'a [u8],
}

/// A vault re-keyed by the device running the removal: its new document's
/// id and write ticket, its new factors (its new keyfile's key, and a new
/// password key), its master password from here on (the one it had, or a new
/// one the user chose), the remaining devices the user chose as its members (never read from the fleet: KNOWN-SECURITY-
/// LIMITATIONS.md §5, "Whom to seal to"), and where the device running the
/// removal holds the vault now (`from`), whose keyfile key proves the move
/// ([`RekeyProof`](super::RekeyProof)): the document it syncs the vault on, having taken up
/// any earlier re-key of it first. The vault's KDBX is the caller's to
/// re-encrypt under the new keyfile.
pub struct RekeyedVault<'a> {
    pub vault_id: VaultId,
    pub doc_id: [u8; DOC_ID_BYTES],
    pub ticket: &'a [u8],
    pub factors: &'a VaultFactors,
    pub password: &'a [u8],
    pub members: Vec<DeviceId>,
    pub from: MovedFrom<'a>,
}

/// What a removal writes: into the old document, and into the new one, each
/// with the writer's own author and next sequences, the new document's
/// first.
#[derive(Debug, Clone)]
pub struct RemovalPlan {
    /// The new document's fleet epoch.
    pub epoch: u64,
    pub old_doc: Vec<FleetRecord>,
    pub new_doc: Vec<FleetRecord>,
    /// What [`RemovalPlan::raced`] compares a later read of the old
    /// document with.
    left: Left,
}

/// The old document as a removal left it: its id, the device removed, the
/// devices already removed there before, and the removal's successor.
#[derive(Debug, Clone)]
struct Left {
    doc_id: [u8; DOC_ID_BYTES],
    removed: DeviceId,
    removed_before: BTreeSet<DeviceId>,
    successor: FleetSuccessor,
}

/// Another removal from the same old document, which moved the account to
/// a document of its own: the remaining devices are split between the two,
/// each half still holding as current a device the other half removed,
/// until the user removes that device again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RemovalRaced {
    /// Its tombstones name these devices, which this removal didn't remove,
    /// in ascending order: each is still current in this removal's new
    /// document, so the user removes each again from there.
    AlsoRemoved(Vec<DeviceId>),
    /// Its successor is in the old document, and no tombstone of a device
    /// this removal didn't remove has reached this reader yet: read again,
    /// or it removed the same device as this one did.
    NoOtherTombstone,
    /// Lost or Stolen replaced the account's keys from the old document,
    /// which outranks this removal's successor: every device still reading
    /// the old document follows the replacement, and this device, like every
    /// device that followed this removal, no longer reads the old document
    /// and pairs again. One the user didn't run, signed by the old identity key
    /// rather than the recovery key, means that key is in someone else's
    /// hands: the user runs Lost or Stolen from this removal's new document
    /// instead. So does a change of the recovery key that waits for the
    /// user's yes: it holds the devices that haven't followed this removal.
    AccountReplaced,
}

/// A read given to [`RemovalPlan::raced`] isn't of the document the removal
/// left.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the read isn't of the document the removal left")]
pub struct NotTheOldDocument;

impl RemovalPlan {
    /// Whether another removal moved the account on from the old document
    /// too, as `old_now`, a read of that document once this removal's
    /// entries are written, shows. Two devices that each plan a removal
    /// before reading the other's successor both run: the device running a
    /// removal keeps reading the old document while it serves it, and tells
    /// the user if this says so.
    ///
    /// # Errors
    /// [`NotTheOldDocument`] if `old_now` is a read of another document.
    pub fn raced(&self, old_now: &FleetView) -> Result<Option<RemovalRaced>, NotTheOldDocument> {
        let left = &self.left;
        if old_now.doc_id != left.doc_id {
            return Err(NotTheOldDocument);
        }
        if old_now.replacing.is_some() {
            return Ok(Some(RemovalRaced::AccountReplaced));
        }
        let also_removed: Vec<DeviceId> = old_now
            .removed
            .iter()
            .filter(|device| **device != left.removed && !left.removed_before.contains(*device))
            .copied()
            .collect();
        if !also_removed.is_empty() {
            return Ok(Some(RemovalRaced::AlsoRemoved(also_removed)));
        }
        let other_successor = old_now.account_records.iter().any(|record| {
            matches!(record, FleetRecord::FleetSuccessor(successor)
                if successor.leaves(&left.doc_id) && *successor != left.successor)
        });
        Ok(other_successor.then_some(RemovalRaced::NoOtherTombstone))
    }
}

/// Why a removal can't run.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RemovalRefused {
    /// The device to remove isn't a current device of the account: already
    /// removed, or never one of its.
    #[error("the device isn't one of the account's")]
    NotCurrent,
    /// The device running the removal can't remove itself.
    #[error("the device running the removal can't remove itself")]
    Itself,
    /// The device running the removal isn't a current device.
    #[error("the device running the removal isn't one of the account's")]
    RemoverNotCurrent,
    /// The account keys given aren't the ones the remover's enrolment is
    /// signed by.
    #[error("the account keys aren't the ones that enrolled the device running the removal")]
    NotTheAccount,
    /// The old document already names a successor other than this
    /// removal's: the account has moved on from it, and a removal runs on
    /// the document it moved to.
    #[error("the account has moved on from this document")]
    MovedOn,
    /// The read of the old document isn't at the fleet epoch the device
    /// accepted: the successor record naming it hasn't arrived, or it names
    /// another epoch. Read again once it has.
    #[error("the read isn't at the fleet epoch this device accepted")]
    OutOfStep,
    /// Seals or carried members in the read name these vaults, and their
    /// epoch records haven't arrived: removal would leave them behind. Read
    /// again once they have; if they never do (a stray or made-up entry),
    /// the user writes them off by name.
    #[error("the read is missing vaults' epoch records")]
    VaultsUnindexed(Vec<VaultId>),
    /// A new document is the one it replaces (for a re-keyed vault, its
    /// current one or the one it moves from).
    #[error("a new document is the one it replaces")]
    SameDocument,
    /// A re-keyed vault's new keyfile key is the one it moves off: whoever
    /// held the vault there would hold it at the new epoch too.
    #[error("a re-keyed vault's keyfile is the one it moves off")]
    SameKeyfile(VaultId),
    /// The removed device may hold these vaults (a member at their epoch,
    /// sealed them above it, or named by carried members) and they are
    /// neither re-keyed nor written off: removal would leave them open to
    /// it.
    #[error("vaults the removed device holds aren't re-keyed")]
    VaultsNotRekeyed(Vec<VaultId>),
    /// A re-keyed vault isn't in the account's index, or a written-off one
    /// isn't in it or among the vaults the read names without an epoch
    /// record.
    #[error("a re-keyed or written-off vault isn't one of the account's")]
    UnknownVault(VaultId),
    /// A vault is given twice: re-keyed twice, written off twice, or both.
    #[error("a vault is given twice")]
    GivenTwice(VaultId),
    /// A vault to write off may be held by a remaining device (one of its
    /// holders at its epoch, or sealed it above that; a device locked since
    /// among them; or one that says it holds the vault's secrets at any
    /// epoch) that hasn't said it let the vault go: write off only a
    /// vault no remaining device may hold, or one that can't be re-keyed
    /// ([`Self::VaultEpochExhausted`]).
    #[error("a remaining device may hold a vault to write off")]
    AnotherDeviceMayHold(VaultId),
    /// The device running the removal may not hold a vault it re-keys on
    /// the document it proves the move from, or isn't among the members it
    /// chose for it: it re-keys only a vault it holds, and stays a member
    /// of it. A move proven from a document below the vault's epoch is
    /// refused this way too where a remaining device may hold the vault at
    /// that epoch: that device would be stranded, so this one takes that
    /// epoch up first. A sync service also refuses it for a vault it syncs
    /// on no document, by the vault's id, or on several, none of them the
    /// one the read indexes it at or shows it holding it on.
    #[error("the device running the removal doesn't hold a vault it re-keys")]
    NotHeldByRemover(VaultId),
    /// A vault's epoch is already the highest there is (only the account
    /// identity key can sign one there, or carried members at it), so it
    /// can't be re-keyed: the user writes it off by name and adds it to the
    /// account again.
    #[error("a vault's epoch can't go any higher; write it off and add it again")]
    VaultEpochExhausted(VaultId),
    /// A re-keyed vault's chosen member isn't a remaining device.
    #[error("a re-keyed vault's member isn't a remaining device")]
    MemberNotCurrent(DeviceId),
    /// Lost or Stolen: the recovery key isn't the account's, or the new
    /// account keys aren't new keys under it.
    #[error("the recovery code isn't this account's")]
    NotTheRecoveryKey,
    /// Lost or Stolen: a device chosen to remain isn't enrolled in the
    /// read, or its enrolment clashes with another (which the old identity
    /// key can sign), so there is no key to seal to it: it pairs again.
    #[error("a device chosen to remain isn't enrolled")]
    SurvivorNotEnrolled(DeviceId),
    /// Lost or Stolen without the recovery code: a device chosen to remain
    /// was removed (perhaps by a thief holding the old identity key). Only
    /// the recovery code reinstates it.
    #[error("a device chosen to remain was removed; only the recovery code reinstates it")]
    SurvivorRemoved(DeviceId),
    /// The new fleet document's ticket doesn't give write access to it.
    #[error("the fleet ticket isn't the write ticket of the new document")]
    FleetTicketNotForDocument,
    /// A re-keyed vault's ticket doesn't give write access to its new
    /// document.
    #[error("a re-keyed vault's ticket isn't the write ticket of its new document")]
    VaultTicketNotForDocument(VaultId),
    /// A re-keyed vault moves from neither its current epoch, under the
    /// keyfile key the account committed to there, nor, removing a device,
    /// an epoch below it that the device running the removal says it holds
    /// the vault at. Lost or Stolen takes an epoch below on the word of the
    /// device running it, whose own holding a thief may have tombstoned
    /// out of the read: the proof is still under that epoch's keyfile key,
    /// which only its holders have.
    #[error("a re-keyed vault's move isn't from an epoch the remover holds")]
    MoveUnproven(VaultId),
    /// The device running the removal would write more entries to the new
    /// document than a reader takes from one writer, less what it needs
    /// free to take part after, so no device would read the account in full
    /// again. Raised by the sync service, which knows those caps, not by
    /// [`plan_removal`]. What it carries grows with the account's vaults
    /// (each one's epoch, look, members and switch intents, released or
    /// not), its devices past and present (each removed device's enrolment
    /// and tombstone), its People and its settings. Nothing is written.
    /// What can make it fit, depending on which of those it is: writing off vaults no remaining device holds
    /// (released on every remaining device first), or Lost or Stolen
    /// keeping fewer devices, which then pair again.
    #[error("the account holds too much for a removal to carry over")]
    TooLarge,
    /// Removing a device waits to read every writer to the account's
    /// document but that device, and the only ones still unread are
    /// writers the account doesn't count among its devices. Anyone holding
    /// the document's write secret (a removed or lost device) can keep that
    /// up, so asking again may never succeed: Lost or Stolen, which reads
    /// only the devices kept, is the way past. Nothing is written.
    #[error("writers the account doesn't count are unread, so the removal waits")]
    UnknownWritersUnread,
    /// A re-keyed vault's master password is longer than
    /// [`super::MAX_VAULT_PASSWORD_BYTES`].
    #[error("a re-keyed vault's password is too long to send to the account's devices")]
    PasswordTooLong(VaultId),
    /// The system random source failed while signing: nothing was made.
    #[error("the system random source failed")]
    Random,
    #[error(transparent)]
    Seal(#[from] SealSecretsError),
    #[error(transparent)]
    Record(#[from] RecordError),
}

impl From<super::SealError> for RemovalRefused {
    fn from(error: super::SealError) -> Self {
        match error {
            super::SealError::Record(error) => Self::Record(error),
            super::SealError::Random => Self::Random,
        }
    }
}

/// What removing `removed` from the account writes, run by the device `by`,
/// which has accepted fleet epochs up to `accepted_epoch`, as read from the
/// old document (`old`, a fresh read by the device running the removal),
/// with the new fleet document `new_fleet` and the vaults re-keyed for it,
/// `rekeyed`. `write_access` reads a ticket: what it gives, if it is a write
/// ticket.
///
/// The plan is the same for the same inputs but for fresh envelopes (and the
/// random id of each re-keyed vault's first password version), and
/// the old document's records are in the order a partial write can be run
/// again from: the successor's secrets, then the successor, then the
/// tombstone. So a caller keeps the new fleet document's key and ticket,
/// and each re-keyed vault's ticket and factors, before writing anything;
/// and if it stops before the tombstone is written, plans again with them
/// and writes it all again. Once the tombstone is in, the removal is done.
///
/// # Errors
/// [`RemovalRefused`] if `removed` or the remover isn't a current device,
/// they are the same, the account keys aren't the remover's account's, the
/// read isn't at `accepted_epoch` or the account has moved on from it, a
/// vault the removed device may hold is neither re-keyed nor written off,
/// a re-keyed vault or member isn't the account's, a vault to write off may
/// be held by a remaining device, the read names a vault without its epoch
/// record, the remover doesn't hold a vault it re-keys, a new document is
/// the old one or a ticket isn't its document's, or sealing fails.
///
/// The new fleet key must be one the removed device doesn't hold: a caller
/// with the old document's key checks they differ (keys-ffi does).
///
/// `written_off`: vaults no remaining device may hold (the removed device
/// was their one holder), which leave the account instead of being
/// re-keyed: their epochs, looks and carried members aren't copied into the
/// new document, and the removed device keeps the copy it has. A vault the
/// read names only without its epoch record ([`FleetView::unindexed`]) can
/// be written off too, once it isn't going to arrive. A client writes off a
/// vault only once the user has confirmed it by name.
#[allow(clippy::too_many_arguments)]
pub fn plan_removal(
    old: &FleetView,
    accepted_epoch: u64,
    removed: &DeviceId,
    by: &Remover<'_>,
    new_fleet: &NewFleet<'_>,
    rekeyed: &[RekeyedVault<'_>],
    written_off: &[VaultId],
    write_access: impl Fn(&[u8]) -> Option<WriteAccess>,
) -> Result<RemovalPlan, RemovalRefused> {
    check_in_step(old, accepted_epoch, removed, by, new_fleet, &write_access)?;
    // The removed device's own entries are all a removal's read may miss,
    // and what they say of its holdings it could already overwrite.
    let (rekeyed_ids, written_off) = check_vaults(old, removed, rekeyed, written_off)?;
    check_held_by_remover(old, &by.enrolment.device_id(), rekeyed)?;
    let remains = |device: &DeviceId| device != removed;
    // What the new document carries nothing of the old epoch for.
    let replaced =
        |vault_id: &VaultId| rekeyed_ids.contains(vault_id) || written_off.contains(vault_id);

    let epoch = accepted_epoch.checked_add(1).ok_or(RecordError::Invalid)?;
    let successor = FleetSuccessor::sign(
        by.account,
        &old.doc_id,
        epoch,
        new_fleet.key,
        &new_fleet.doc_id,
    )?;
    let remaining: Vec<&DeviceEnrolment> = old
        .devices
        .iter()
        .map(|d| &d.enrolment)
        .filter(|e| e.device_id() != *removed)
        .collect();

    // The old document: the new key and ticket for each remaining device,
    // this one included (so it can follow too, should it lose them before
    // it has), then the successor, then the tombstone, which ends the
    // removal: until it is in, the removal can be planned and written again.
    let tombstone = Tombstone::sign(by.account, removed);
    let mut old_doc = remaining
        .iter()
        .map(|member| {
            SuccessorSecrets::seal(
                &old.doc_id,
                &successor,
                &by.enrolment.device_id(),
                member,
                new_fleet.key,
                new_fleet.ticket,
            )
            .map(FleetRecord::SuccessorSecrets)
        })
        .collect::<Result<Vec<_>, _>>()?;
    old_doc.push(FleetRecord::FleetSuccessor(successor.clone()));
    old_doc.push(FleetRecord::Tombstone(tombstone.clone()));

    // The end of an invite goes over only while another device could bring
    // its own older word on it.
    let another = |device: &DeviceId| remains(device) && *device != by.enrolment.device_id();

    // The new document: the successor that names it, the account's own
    // records (all but older successors, a backup key, the epochs being replaced, what is
    // of a device no longer here, and the ends of invites nothing could bring
    // back), the tombstone, which a device
    // that follows copies into the old document if it isn't there yet, the
    // removals of People, the re-keyed vaults, then what any device may set.
    let mut new_doc = vec![
        FleetRecord::FleetSuccessor(successor.clone()),
        FleetRecord::Tombstone(tombstone),
    ];
    new_doc.extend(
        old.account_records
            .iter()
            .filter(|record| match record {
                FleetRecord::FleetSuccessor(_)
                | FleetRecord::AccountReplacement(_)
                | FleetRecord::BackupKey(_)
                | FleetRecord::Tombstone(_)
                | FleetRecord::PersonRemoved(_) => false,
                FleetRecord::Enrolment(enrolment) => {
                    let device = enrolment.device_id();
                    remains(&device) && !old.is_removed(&device)
                }
                FleetRecord::CarriedMembers(carried) => {
                    !replaced(&carried.vault_id()) && ahead_of_index(old, carried)
                }
                FleetRecord::VaultEpoch(epoch) => !replaced(&epoch.vault_id()),
                FleetRecord::PersonRetired(end) => {
                    old.people.may_come_back(&end.person_id(), another)
                }
                _ => true,
            })
            .cloned(),
    );
    new_doc.extend(removals_kept(old, by.account, &remaining));
    for vault in rekeyed {
        new_doc.extend(rekey(
            old,
            by.account,
            by,
            &remaining,
            vault,
            Counted::Every,
            &write_access,
        )?);
    }
    for vault in old.vaults.iter().filter(|v| !replaced(&v.vault_id)) {
        new_doc.extend(carry_members(by.account, vault, remains)?);
    }
    new_doc.extend(settable(
        old,
        remains,
        |_| true,
        |vault_id| {
            !written_off.contains(vault_id) && old.vaults.iter().any(|v| v.vault_id == *vault_id)
        },
        |person| old.people.person(person).is_some(),
    ));
    Ok(RemovalPlan {
        epoch,
        old_doc,
        new_doc,
        left: Left {
            doc_id: old.doc_id,
            removed: *removed,
            removed_before: old.removed.iter().copied().collect(),
            successor,
        },
    })
}

/// What any device may set, as `old` has it from the devices `counts` picks,
/// for the device running the removal to write as its own word in the new
/// document: the names of the devices that `remains`, the vaults' looks,
/// whether each device that remains should sync each vault, the settings and
/// the names of the People who go over.
pub(super) fn settable(
    old: &FleetView,
    remains: impl Fn(&DeviceId) -> bool,
    counts: impl Fn(&DeviceId) -> bool,
    carried_vault: impl Fn(&VaultId) -> bool,
    carried_person: impl Fn(&PersonId) -> bool,
) -> Vec<FleetRecord> {
    let mut latest: BTreeMap<Vec<u8>, &DeviceWord> = BTreeMap::new();
    for word in old.any_device_words.iter().filter(|word| counts(&word.by)) {
        let goes_over = match &word.record {
            FleetRecord::DeviceName(name) => remains(&name.device_id),
            FleetRecord::VaultLook(look) => carried_vault(&look.vault_id),
            FleetRecord::PersonName(name) => carried_person(&name.person_id),
            _ => true,
        };
        if goes_over {
            let newest = latest.entry(word.record.slot()).or_insert(word);
            if (word.sequence, word.by) > (newest.sequence, newest.by) {
                *newest = word;
            }
        }
    }
    let mut records: Vec<FleetRecord> = latest.into_values().map(|w| w.record.clone()).collect();
    records.extend(
        old.vaults
            .iter()
            .filter(|v| carried_vault(&v.vault_id))
            .flat_map(|v| {
                v.switches
                    .iter()
                    // A removed device's word goes with it, as does an
                    // intent about it.
                    .filter(|switch| remains(&switch.device_id) && remains(&switch.by))
                    .map(|switch| {
                        FleetRecord::SwitchIntent(SwitchIntent {
                            vault_id: v.vault_id,
                            device_id: switch.device_id,
                            on: switch.on,
                        })
                    })
            }),
    );
    records
}

/// Which records count as a sign that a device the plan leaves in place may
/// hold a vault at its epoch.
#[derive(Debug, Clone, Copy)]
pub(super) enum Counted {
    /// Every record, as a removal reads them.
    Every,
    /// Lost or Stolen, run against whoever has the lost devices: only what
    /// the devices it leaves in place signed themselves. Their carried
    /// members (which the old account identity key can sign), what the
    /// removed devices sealed, and seals above the vault's epoch (whose
    /// sealer the read doesn't keep) are left out.
    OnlyRemaining,
}

/// Every vault the removed device may hold is re-keyed or written off, each
/// once, and only a vault no remaining device may hold, or one that can't be
/// re-keyed ([`RemovalRefused::VaultEpochExhausted`]), is written off: the
/// vaults re-keyed and the vaults written off.
fn check_vaults(
    old: &FleetView,
    removed: &DeviceId,
    rekeyed: &[RekeyedVault<'_>],
    written_off: &[VaultId],
) -> Result<(BTreeSet<VaultId>, BTreeSet<VaultId>), RemovalRefused> {
    let mut given = BTreeSet::new();
    let known = |vault_id: &VaultId| old.vaults.iter().find(|v| v.vault_id == *vault_id);
    for vault in rekeyed {
        if known(&vault.vault_id).is_none() {
            return Err(RemovalRefused::UnknownVault(vault.vault_id));
        }
        if !given.insert(vault.vault_id) {
            return Err(RemovalRefused::GivenTwice(vault.vault_id));
        }
    }
    let unindexed: BTreeSet<VaultId> = old.unindexed.iter().map(|v| v.vault_id).collect();
    for vault_id in written_off {
        if !given.insert(*vault_id) {
            return Err(RemovalRefused::GivenTwice(*vault_id));
        }
        let Some(vault) = known(vault_id) else {
            // A vault entries name without its epoch record: the user leaves
            // it behind by name.
            if unindexed.contains(vault_id) {
                continue;
            }
            return Err(RemovalRefused::UnknownVault(*vault_id));
        };
        // A vault already at the highest epoch there is can't be re-keyed,
        // so the user writes it off however many devices hold it, and adds
        // it to the account again.
        if next_epoch(old, vault).is_none() {
            continue;
        }
        // A device that says it has let the vault go holds no copy of this
        // epoch to re-key; one sealed it above this epoch may yet.
        let remains = |id: &DeviceId| {
            id != removed && old.devices.iter().any(|d| d.enrolment.device_id() == *id)
        };
        let remaining_may_hold = may_hold_at_epoch(vault, Counted::Every, remains)
            // A remaining device that says it holds the vault's secrets at
            // any epoch counts too: the account identity key (which a
            // removed device holds) can sign an epoch no remaining device
            // holds, and writing the vault off then would leave them
            // publishing where the removed device reads.
            || vault.holdings.iter().any(|(holder, holding)| {
                remains(holder) && holding.has_secrets && !holding.released
            });
        if remaining_may_hold {
            return Err(RemovalRefused::AnotherDeviceMayHold(*vault_id));
        }
    }
    let left_behind: Vec<VaultId> = old
        .unindexed
        .iter()
        .map(|vault| vault.vault_id)
        .filter(|vault| !given.contains(vault))
        .collect();
    if !left_behind.is_empty() {
        return Err(RemovalRefused::VaultsUnindexed(left_behind));
    }
    let not_handled: Vec<VaultId> = old
        .vaults
        .iter()
        .filter(|v| v.may_hold(removed) && !given.contains(&v.vault_id))
        .map(|v| v.vault_id)
        .collect();
    if !not_handled.is_empty() {
        return Err(RemovalRefused::VaultsNotRekeyed(not_handled));
    }
    Ok((
        rekeyed.iter().map(|v| v.vault_id).collect(),
        written_off.iter().copied().collect(),
    ))
}

/// The checks before anything is planned: who removes whom, with which
/// account keys, from a read in step with the device, to a new fleet
/// document that is one.
fn check_in_step(
    old: &FleetView,
    accepted_epoch: u64,
    removed: &DeviceId,
    by: &Remover<'_>,
    new_fleet: &NewFleet<'_>,
    write_access: &impl Fn(&[u8]) -> Option<WriteAccess>,
) -> Result<(), RemovalRefused> {
    let remover_id = by.enrolment.device_id();
    if *removed == remover_id {
        return Err(RemovalRefused::Itself);
    }
    if DeviceEnrolment::open(&by.enrolment.to_bytes(), &by.account.identity_public_key()).is_err() {
        return Err(RemovalRefused::NotTheAccount);
    }
    let current = |id: &DeviceId| old.devices.iter().find(|d| d.enrolment.device_id() == *id);
    if current(removed).is_none() {
        return Err(RemovalRefused::NotCurrent);
    }
    if current(&remover_id).is_none_or(|d| !d.enrolment.has_request_of(by.enrolment)) {
        return Err(RemovalRefused::RemoverNotCurrent);
    }
    // A successor naming this very removal's document is its own, from a
    // write that stopped before the tombstone.
    if old
        .successor
        .as_deref()
        .is_some_and(|successor| !successor.names(new_fleet.key, &new_fleet.doc_id))
    {
        return Err(RemovalRefused::MovedOn);
    }
    check_at_accepted_epoch(old, accepted_epoch)?;
    check_new_document(old, new_fleet, write_access)
}

/// The read is at the fleet epoch the device accepted. The account's first
/// document is epoch 0 and nothing names it; every later one is named by
/// the successor record that moved the account there.
fn check_at_accepted_epoch(old: &FleetView, accepted_epoch: u64) -> Result<(), RemovalRefused> {
    if old.epoch == (accepted_epoch > 0).then_some(accepted_epoch) {
        Ok(())
    } else {
        Err(RemovalRefused::OutOfStep)
    }
}

/// The new fleet document is a document of its own that its ticket writes
/// to.
pub(super) fn check_new_document(
    old: &FleetView,
    new_fleet: &NewFleet<'_>,
    write_access: &impl Fn(&[u8]) -> Option<WriteAccess>,
) -> Result<(), RemovalRefused> {
    if new_fleet.doc_id == old.doc_id {
        return Err(RemovalRefused::SameDocument);
    }
    if write_access(new_fleet.ticket).is_none_or(|access| access.doc_id != new_fleet.doc_id) {
        return Err(RemovalRefused::FleetTicketNotForDocument);
    }
    Ok(())
}

/// How far above a vault's epoch a device's seal can be and still raise the
/// epoch a re-key signs: an epoch advances by one per re-key, so a few in
/// flight at once is already more than happens.
const SEALED_AHEAD_REACH: u64 = 4;

/// The device running a removal, `by`, may hold each vault it re-keys
/// from the vault's own document, so it has the vault's data to move. One
/// it proves from anywhere else, [`check_proven_from`] checks.
fn check_held_by_remover(
    old: &FleetView,
    by: &DeviceId,
    rekeyed: &[RekeyedVault<'_>],
) -> Result<(), RemovalRefused> {
    match rekeyed.iter().find(|vault| {
        !old.vaults.iter().any(|v| {
            v.vault_id == vault.vault_id && (vault.from.access.doc_id != v.doc_id || v.may_hold(by))
        })
    }) {
        Some(vault) => Err(RemovalRefused::NotHeldByRemover(vault.vault_id)),
        None => Ok(()),
    }
}

/// Whether a re-key of `vault` by `by` may prove its move from `from_doc`:
/// the vault's own document, or one below it where no device that
/// `remains` may hold the vault at its epoch, as `counted` counts. An epoch
/// no remaining device took up (one the account identity key signed
/// without a holder's proof, moving the vault to a document none of them
/// syncs) would otherwise leave the vault neither re-keyable nor safe to
/// write off; proving from where they still sync it brings them along, as
/// each checks the proof against the document it syncs.
///
/// A removal takes the document from below the epoch only where `by` says
/// it holds the vault's secrets there; elsewhere the move proves nothing
/// ([`RemovalRefused::MoveUnproven`]). Under Lost or Stolen the document is
/// the caller's to say, as what it holds is: the old identity key can make
/// the read show this device holding nothing (a tombstone of it). Below the
/// epoch the key the move is proven under isn't checked, as the read keeps
/// only the current epoch's commitment: a key other than the one that
/// epoch committed to makes a proof its holders refuse (`MoveUnproven`),
/// which fails safe, and a later re-key from that document brings them
/// along. A remaining device that may hold
/// the vault at its epoch would be stranded by a move from below, so `by`
/// takes that epoch up first ([`RemovalRefused::NotHeldByRemover`]).
fn check_proven_from(
    vault: &FleetVault,
    by: &DeviceId,
    from: &MovedFrom<'_>,
    counted: Counted,
    remains: impl Fn(&DeviceId) -> bool,
) -> Result<(), RemovalRefused> {
    if from.access.doc_id == vault.doc_id {
        // From the current epoch: under the key the account committed to
        // there, or the proof would prove nothing to its other holders.
        // Under Lost or Stolen that commitment is the old identity key's
        // word, which can name any key: the other holders check the proof
        // against the one they hold the vault with.
        return match counted {
            Counted::Every if !vault.commits_to(from.keyfile_key) => {
                Err(RemovalRefused::MoveUnproven(vault.vault_id))
            }
            Counted::Every | Counted::OnlyRemaining => Ok(()),
        };
    }
    if let Counted::Every = counted {
        // Below the vault's epoch by its order: epoch, then document, as a
        // reader orders two epochs of one number.
        let held_below = vault.holdings.iter().any(|(holder, holding)| {
            holder == by
                && holding.doc_id == from.access.doc_id
                && (holding.epoch, holding.doc_id) < (vault.epoch, vault.doc_id)
                && holding.has_secrets
                && !holding.released
        });
        if !held_below {
            return Err(RemovalRefused::MoveUnproven(vault.vault_id));
        }
    }
    if may_hold_at_epoch(vault, counted, remains) {
        return Err(RemovalRefused::NotHeldByRemover(vault.vault_id));
    }
    Ok(())
}

/// Whether a device that `remains` may hold `vault` at its epoch, as
/// `counted` counts: under [`Counted::Every`], one of its
/// [`holders`](FleetVault::holders) that hasn't let it go, or one sealed it
/// above that epoch; under [`Counted::OnlyRemaining`], only by its own
/// holding or a remaining device's seal.
fn may_hold_at_epoch(
    vault: &FleetVault,
    counted: Counted,
    remains: impl Fn(&DeviceId) -> bool,
) -> bool {
    match counted {
        Counted::Every => {
            vault
                .holders()
                .iter()
                .any(|id| remains(id) && !vault.current_holding(id).is_some_and(|h| h.released))
                || vault.sealed_ahead.iter().any(|(ahead, _)| remains(ahead))
        }
        Counted::OnlyRemaining => vault.held_at_epoch_by(remains),
    }
}

/// The epoch a re-key of `vault` signs: above every epoch it may already
/// be at somewhere (sealed above the index, or carried there), so no late
/// record of one outranks it. `None` if that is past the highest epoch
/// there is, which only a holder of the account identity key can bring
/// about. A seal is a device's own word, so only one a plausible step ahead
/// counts here: a far-off one (up to `u64::MAX`) would otherwise choose the
/// epoch the account signs, or leave none to sign.
pub(super) fn next_epoch(old: &FleetView, vault: &FleetVault) -> Option<u64> {
    let in_reach = vault.epoch.saturating_add(SEALED_AHEAD_REACH);
    vault
        .sealed_ahead
        .iter()
        .map(|(_, ahead)| ahead.epoch)
        .filter(|epoch| *epoch <= in_reach)
        .chain(
            old.account_records
                .iter()
                .filter_map(|record| match record {
                    FleetRecord::CarriedMembers(carried)
                        if carried.vault_id() == vault.vault_id =>
                    {
                        Some(carried.epoch())
                    }
                    _ => None,
                }),
        )
        .fold(vault.epoch, u64::max)
        .checked_add(1)
}

/// Whether Lost or Stolen, keeping the devices that `remains`, can re-key the
/// vault `vault_id` from the document `from_doc`, where the device running it
/// holds it, as `old` has the vault: `old` indexes it, no remaining device
/// would be stranded ([`check_proven_from`]), and its epoch can go higher.
/// The one answer to which vaults go over, before a run as in it.
pub(super) fn can_rekey(
    old: &FleetView,
    vault_id: &VaultId,
    from_doc: &[u8; DOC_ID_BYTES],
    remains: impl Fn(&DeviceId) -> bool,
) -> bool {
    old.vaults
        .iter()
        .find(|vault| vault.vault_id == *vault_id)
        .is_some_and(|vault| {
            let strands = vault.doc_id != *from_doc
                && may_hold_at_epoch(vault, Counted::OnlyRemaining, remains);
            !strands && next_epoch(old, vault).is_some()
        })
}

/// A re-keyed vault's records in the new document: its next epoch, signed
/// by `account`, and its secrets sealed by `by` to each chosen member, each
/// one of the `remaining` devices.
#[allow(clippy::too_many_arguments)]
pub(super) fn rekey(
    old: &FleetView,
    account: &AccountKeys,
    by: &Remover<'_>,
    remaining: &[&DeviceEnrolment],
    vault: &RekeyedVault<'_>,
    counted: Counted,
    write_access: &impl Fn(&[u8]) -> Option<WriteAccess>,
) -> Result<Vec<FleetRecord>, RemovalRefused> {
    let current = old
        .vaults
        .iter()
        .find(|v| v.vault_id == vault.vault_id)
        .ok_or(RemovalRefused::UnknownVault(vault.vault_id))?;
    // A document and its keyfile key belong to one epoch: each re-key moves
    // to a document the transport has just made, under a keyfile just
    // minted. The move proof (`keys_pairing::vault_seal::VaultMove`)
    // carries no epoch of the document it moves from, so these checks keep
    // a re-key from reusing the current or moved-from document or key; an
    // older epoch's could only be reused by a holder of it, and the proof
    // binds the document moved from and the new epoch's number anyway.
    if vault.doc_id == current.doc_id || vault.doc_id == vault.from.access.doc_id {
        return Err(RemovalRefused::SameDocument);
    }
    if *vault.factors.keyfile_key == *vault.from.keyfile_key {
        return Err(RemovalRefused::SameKeyfile(vault.vault_id));
    }
    let access = write_access(vault.ticket)
        .filter(|access| access.doc_id == vault.doc_id)
        .ok_or(RemovalRefused::VaultTicketNotForDocument(vault.vault_id))?;
    if !vault.members.contains(&by.enrolment.device_id()) {
        return Err(RemovalRefused::NotHeldByRemover(vault.vault_id));
    }
    let remains = |id: &DeviceId| remaining.iter().any(|e| e.device_id() == *id);
    check_proven_from(
        current,
        &by.enrolment.device_id(),
        &vault.from,
        counted,
        remains,
    )?;
    let next =
        next_epoch(old, current).ok_or(RemovalRefused::VaultEpochExhausted(vault.vault_id))?;
    let members = vault
        .members
        .iter()
        .map(|member| {
            remaining
                .iter()
                .copied()
                .find(|e| e.device_id() == *member)
                .ok_or(RemovalRefused::MemberNotCurrent(*member))
        })
        .collect::<Result<Vec<_>, _>>()?;
    // Proven from the document it moves from alone: the move keys of any
    // before it are sealed to this device's vault key, which a removal isn't
    // given.
    // Its present password isn't in the new document, so either slot is free.
    moved_epoch(
        account,
        &by.enrolment.device_id(),
        vault,
        &access,
        next,
        &[LeftDocument::from(&vault.from)],
        &members,
        PasswordSlot::A,
    )
    .map_err(|error| match error {
        SealSecretsError::PasswordTooLong => RemovalRefused::PasswordTooLong(vault.vault_id),
        error => error.into(),
    })
}

/// The records of `vault`'s epoch `next` on the document `access` writes to,
/// in the order to write them: its secrets sealed by `sealer` to each of
/// `members`, with the move keys of `left`; its password, in `sealer`'s slot
/// `slot`; and last the epoch, signed by `account` and proven from each of
/// `left`.
#[allow(clippy::too_many_arguments)]
pub(super) fn moved_epoch(
    account: &AccountKeys,
    sealer: &DeviceId,
    vault: &RekeyedVault<'_>,
    access: &WriteAccess,
    next: u64,
    left: &[LeftDocument],
    members: &[&DeviceEnrolment],
    slot: PasswordSlot,
) -> Result<Vec<FleetRecord>, SealSecretsError> {
    let epoch = VaultEpoch::sign(account, &vault.vault_id, access, next, vault.factors, left);
    let binding = epoch.binding();
    let held = HeldSecrets {
        ticket: vault.ticket,
        doc_secret: &access.secret,
        factors: vault.factors,
        move_keys: &move_keys(left),
    };
    let mut records = members
        .iter()
        .map(|member| {
            VaultSecrets::seal(sealer, &binding, &epoch.checks(), member, &held)
                .map(FleetRecord::VaultSecrets)
        })
        .collect::<Result<Vec<_>, _>>()?;
    records.push(FleetRecord::VaultPassword(Box::new(VaultPassword::seal(
        sealer,
        &binding,
        slot,
        PasswordVersion::first()?,
        &vault.factors.password_key,
        vault.password,
    )?)));
    records.push(FleetRecord::VaultEpoch(epoch));
    Ok(records)
}

/// A vault not re-keyed: the account's statement, for the new document, of
/// the devices that may hold it (its [`holders`](FleetVault::holders) at
/// its epoch, and every device sealed it above) that `remains`, signed by
/// `account`, in as many records as they take ([`MAX_CARRIED_MEMBERS`] a
/// record; a reader counts them together); nothing if that leaves none.
///
/// A device sealed the vault above its epoch is carried at the epoch it was
/// sealed at, so it still counts once that epoch's record arrives.
pub(super) fn carry_members(
    account: &AccountKeys,
    vault: &FleetVault,
    remains: impl Fn(&DeviceId) -> bool,
) -> Result<Vec<FleetRecord>, RecordError> {
    let binding = vault.binding();
    let mut by_epoch: BTreeMap<(u64, [u8; DOC_ID_BYTES]), BTreeSet<DeviceId>> = BTreeMap::new();
    by_epoch
        .entry((binding.epoch, binding.doc_id))
        .or_default()
        .extend(vault.holders());
    for (device, ahead) in &vault.sealed_ahead {
        by_epoch
            .entry((ahead.epoch, ahead.doc_id))
            .or_default()
            .insert(*device);
    }
    let mut records = Vec::new();
    for ((epoch, doc_id), devices) in by_epoch {
        let devices: Vec<DeviceId> = devices.into_iter().filter(|d| remains(d)).collect();
        let binding = EpochBinding {
            vault_id: vault.vault_id,
            doc_id,
            epoch,
        };
        for chunk in devices.chunks(MAX_CARRIED_MEMBERS) {
            records.push(FleetRecord::CarriedMembers(CarriedMembers::sign(
                account,
                &binding,
                chunk.iter().copied(),
            )?));
        }
    }
    Ok(records)
}

/// The removals of People that go along to a new document of the devices
/// `remaining`, signed by `account`: each while the word it ends is one of
/// theirs, naming those whose it is.
pub(super) fn removals_kept(
    old: &FleetView,
    account: &AccountKeys,
    remaining: &[&DeviceEnrolment],
) -> Vec<FleetRecord> {
    let mut kept = Vec::new();
    for (person, mut word_of) in old.people.ended_word() {
        word_of.retain(|device| remaining.iter().any(|e| e.device_id() == *device));
        if !word_of.is_empty() {
            let removals = PersonRemoved::sign(account, &person, &word_of);
            kept.extend(removals.into_iter().map(FleetRecord::PersonRemoved));
        }
    }
    kept
}

/// Whether carried members name an epoch above the one `old` has for their
/// vault: that epoch's record may not have reached the device running the
/// removal, so it copies them as they are rather than carrying their
/// devices at an epoch that will be moot. (Carried members of a vault `old`
/// has no epoch for refuse the removal unless the vault is written off.)
fn ahead_of_index(old: &FleetView, carried: &CarriedMembers) -> bool {
    old.vaults
        .iter()
        .find(|vault| vault.vault_id == carried.vault_id())
        .is_some_and(|vault| carried.epoch() > vault.epoch)
}

/// What this device (`me`) says again in the account's new fleet document,
/// in the order to write it under its own author (what it says about itself
/// last): of what it said in the old one, each statement newer than its own
/// in the same slot of the new one, so carrying over again (a device
/// following once more, or after writing to the old document) carries what it
/// said since, and never buries what it has said in the new one; as read from
/// the old one (`old`, its last read there) and the new one (`new`): what it
/// says about itself, what it holds, the secrets it sealed each current
/// member and the password it wrote of a vault the new one keeps at the same
/// epoch and document, the invites it issued or opened, and, unless the
/// account's keys were replaced on the way, its pins of People and links to
/// friendships that the new one hasn't got, with the name of whoever has none
/// there, and each end it wrote of a Person the new one still has; and, not
/// its own word, the account's record naming the new document, so that it
/// doesn't rest on the device that made the move alone. None of it needs
/// the app unlocked: a device that holds a vault but hasn't sealed itself its
/// secrets there takes its part once it is ([`super::plan_take_part`]).
#[must_use]
pub fn carry_over(old: &FleetView, new: &FleetView, me: &DeviceEnrolment) -> Vec<FleetRecord> {
    let me_id = me.device_id();
    // A statement of the old document's, unless the new one has a newer
    // or the same in its slot.
    let newer = |record: &FleetRecord| match (
        old.sequence_of(&me_id, record),
        new.sequence_of(&me_id, record),
    ) {
        (Some(there), Some(here)) => there > here,
        _ => true,
    };
    let mut records = Vec::new();
    let current = |device: &DeviceId| {
        new.devices
            .iter()
            .any(|d| d.enrolment.device_id() == *device)
    };
    // A vault written off by the removal isn't in the new document.
    for vault in &old.vaults {
        let Some(here) = new.vaults.iter().find(|v| v.vault_id == vault.vault_id) else {
            continue;
        };
        if let Some((_, holding)) = vault.holdings.iter().find(|(id, _)| *id == me_id) {
            records.push(FleetRecord::Holding(holding.clone()));
        }
        // The secrets it sealed each current member, and the password it
        // wrote, where the vault is at the same epoch and document there:
        // they bind no fleet document, so they open there as they are, and a
        // member that hasn't opened them yet still finds them.
        if here.binding() == vault.binding() {
            let sealed = vault
                .members
                .iter()
                .filter(|member| current(&member.device_id))
                .flat_map(|member| &member.sealed)
                .filter(|(sealer, _)| *sealer == me_id);
            records.extend(sealed.map(|(_, secrets)| FleetRecord::VaultSecrets(secrets.clone())));
            let written = vault.passwords.iter().filter(|(by, _)| *by == me_id);
            records.extend(
                written.map(|(_, password)| FleetRecord::VaultPassword(Box::new(password.clone()))),
            );
        }
    }
    for person in &old.people.people {
        match &person.state {
            PersonState::Invited(issued) | PersonState::AwaitingVerification(issued) => {
                records.extend(mine(issued, &me_id).map(FleetRecord::IssuedInvite));
            }
            PersonState::TheyInvited(received) => {
                records.extend(mine(received, &me_id).map(FleetRecord::ReceivedInvite));
            }
            PersonState::Connected(_) | PersonState::VerifyAgain(_) => {}
        }
    }
    records.retain(&newer);
    // The device that made the move copies those it has read. A replacement
    // signs again those that go over: under the old key none is read there,
    // and one written there would take the place of the one signed again.
    if old.identity == new.identity {
        let missing = old.account_records.iter().filter(|record| match record {
            // Of somebody removed there too: the end outranks them, and the
            // next move takes it along for this device's word as well.
            FleetRecord::PersonPin(pin) => pin.verified_by() == me_id,
            FleetRecord::FriendshipLink(link) => link.linked_by() == me_id,
            // Another device's is for that one to bring: one no longer in the
            // account may have written it since.
            FleetRecord::PersonRetired(end) => {
                old.sequence_of(&me_id, record).is_some()
                    && new.people.person(&end.person_id()).is_some()
            }
            FleetRecord::PersonRemoved(end) => {
                let person = end.person_id();
                new.people.person(&person).is_some()
                    && (old.people.removed.iter())
                        .any(|ended| ended.removal == *end && ended.written_by.contains(&me_id))
            }
            _ => false,
        });
        records.extend(
            missing
                .filter(|record| !new.account_records.contains(record))
                .cloned(),
        );
        records.extend(names_of_verified_by(&me_id, old, new));
    }
    records.extend(
        new.account_records
            .iter()
            .find(|record| {
                matches!(record, FleetRecord::FleetSuccessor(successor)
                    if Some(successor.epoch()) == new.epoch
                        && Some(successor.previous()) == new.previous)
            })
            .cloned(),
    );
    // What it says about itself goes last: once that is in the new
    // document, the rest of its word, written before it, is too.
    if let Some(info) = old
        .devices
        .iter()
        .find(|d| d.enrolment.device_id() == me_id)
        .and_then(|d| d.info.clone())
        .map(FleetRecord::DeviceInfo)
        .filter(newer)
    {
        records.push(info);
    }
    records
}

/// The names `old` has for the People `me` verified who have none in `new`.
fn names_of_verified_by<'a>(
    me: &'a DeviceId,
    old: &'a FleetView,
    new: &'a FleetView,
) -> impl Iterator<Item = FleetRecord> + 'a {
    old.account_records.iter().filter_map(move |record| {
        let FleetRecord::PersonPin(pin) = record else {
            return None;
        };
        let person_id = pin.person_id();
        let named = (new.people.person(&person_id)).is_some_and(|person| person.name.is_some());
        if pin.verified_by() != *me || named || new.people.is_removed(&person_id) {
            return None;
        }
        let name = old.people.person(&person_id)?.name.clone()?;
        Some(FleetRecord::PersonName(PersonName { person_id, name }))
    })
}

/// The invites among `invites` that `me` wrote.
fn mine<'a, T: Clone + 'a>(
    invites: &'a [(DeviceId, T)],
    me: &'a DeviceId,
) -> impl Iterator<Item = T> + 'a {
    invites
        .iter()
        .filter(move |(device, _)| device == me)
        .map(|(_, invite)| invite.clone())
}
