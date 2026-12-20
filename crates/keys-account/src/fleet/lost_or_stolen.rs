//! Lost or Stolen: removing devices and replacing the account's keys, the
//! procedure for when a device holding them may be in someone else's hands.
//!
//! Remove Device ([`super::removal`]) leaves the account identity key where
//! it is, so a removed device that still holds it can sign as the account.
//! Lost or Stolen moves the account to new identity and encryption keys,
//! authorised by the recovery key, which no device holds, or, for a user
//! without the recovery code, by the old identity key itself
//! ([`plan_lost_or_stolen`]):
//!
//! 1. **The user chooses the devices that remain**, never read from the
//!    fleet: with the old identity key a thief can enrol devices of its own
//!    and tombstone the account's, and nothing tells its records from
//!    honest ones. The device running it always remains. Under the recovery
//!    key, a device the old identity key tombstoned can be chosen, which
//!    reinstates it; without it, a removed device can't be chosen, and the
//!    device running it must itself be current. Every other device is
//!    removed, the lost one among them.
//! 2. **Every vault a removed device may hold, and every vault the device
//!    running it holds, is re-keyed** under the new identity key, or (if no
//!    remaining device may hold it) written off, as Remove Device does.
//!    Re-keying every vault the device running it holds puts the vault's
//!    epoch above anything the old identity key signed for it.
//! 3. **The old document gets**, for each remaining device, the new fleet
//!    key and ticket sealed to it, then the recovery-signed replacement
//!    ([`AccountReplacement`]) naming the remaining devices, then the old
//!    identity key's tombstone of each device it removes, last, so a
//!    partial write can be run again. A recovery-signed replacement
//!    outranks any other, and a device it names follows it even if the old
//!    identity key tombstoned it; one the old identity key signed outranks
//!    any plain successor, but the lost device can race it with one of its
//!    own, and only the recovery code then outranks that.
//! 4. **The new document is the new identity key's**: the successor that
//!    names it, every enrolment the old document holds that doesn't clash
//!    with another, and the remover's (so the removed devices' ids stay
//!    spent), a tombstone of every device not remaining,
//!    the vaults' epochs, carried members and the People's pins and
//!    retirements signed again, the re-keyed vaults, the vaults' remaining
//!    holders, the new account keys sealed to each remaining device
//!    ([`SealedAccountKeys`]), and what any device may set.
//!
//! Each remaining device follows to the new document, carries over its own
//! word there ([`super::removal::carry_over`]), and takes up the new account
//! keys once the app is next unlocked on it.
//!
//! What it can't do: reach a device that already followed a successor the
//! old identity key signed (the thief chose who got that document's key; it
//! pairs again), or tell a forged vault epoch, carried members or pin the
//! old identity key signed from an honest one for a vault the device
//! running it doesn't hold (those are signed again as read); see the
//! crate's known security limitations.

use std::collections::BTreeSet;

use keys_pairing::AccountKeys;

use super::read::FleetView;
use super::record::{DeviceId, FleetRecord, RecordError, Tombstone, VaultId};
use super::removal::{
    Counted, NewFleet, ReadCompleteness, RekeyedVault, RemovalRefused, Remover, ahead_of_index,
    carry_members, check_new_document, check_vaults, rekey, settable,
};
use super::replacement::{
    AccountReplacement, CodeAuthority, ReplacementAuthority, ReplacementSigner, SealedAccountKeys,
};
use super::successor::{FleetSuccessor, SuccessorSecrets};
use crate::DeviceEnrolment;
use crate::statement::DOC_ID_BYTES;

/// The account's new keys, and what authorises them.
pub struct NewAccount<'a> {
    pub keys: &'a AccountKeys,
    /// The recovery key, from the recovery code the user enters, with the
    /// backup generation it raises the account to; `None` for a user
    /// without it, and the identity key being replaced signs
    /// ([`ReplacementAuthority::AccountKey`]). A run planned again signs
    /// the generation its first plan signed, whatever this says.
    pub recovery: Option<CodeAuthority<'a>>,
}

/// What Lost or Stolen writes: into the old document, and into the new one,
/// each with the writer's own author and next sequences, the new document's
/// first.
#[derive(Debug, Clone)]
pub struct LostOrStolenPlan {
    /// The new document's fleet epoch.
    pub epoch: u64,
    /// The replacement of the account's keys, as written into the old
    /// document: what a device carries its backup key record past.
    pub replacement: AccountReplacement,
    pub old_doc: Vec<FleetRecord>,
    pub new_doc: Vec<FleetRecord>,
}

/// What replacing the account's keys writes, run by the device `by` (its
/// account keys the ones being replaced), which has accepted fleet epochs
/// up to `accepted_epoch`, as read from the old document (`old`, a fresh
/// read by `by`), with the new keys `new_account`, the devices the user
/// chose to remain `survivors` (`by` remains whether named or not), the new
/// fleet document `new_fleet` and the vaults re-keyed for it, `rekeyed`.
/// `read` says whether `old` listed and fetched every entry: when it
/// missed any, every indexed vault must be re-keyed or written off, since
/// the missing entries may be the evidence of which vaults a removed device
/// holds (another removed device's seals to it, which it couldn't have
/// overwritten). A vault a remaining device holds still can't be written
/// off, so one only another survivor holds waits until `by` holds it and
/// can re-key it. What counts as a remaining device holding a vault is only
/// what the remaining devices signed themselves (a seal one made, a holding
/// of its own), and only what they wrote names a vault the index doesn't
/// have: the carried members the old account identity key signs and what
/// the removed devices sealed or named are whoever has them's to forge, so
/// they would otherwise let it make up vaults that can't be written off, or
/// names the user must write off one by one. So a vault a survivor holds
/// with nothing of its own or another survivor's to show for it (only
/// carried members) can be written off, and is then not re-keyed.
/// `write_document` reads a ticket: the document it gives write access to,
/// if any.
///
/// The plan is the same for the same inputs but for fresh envelopes, and
/// the old document's records are in the order a partial write can be run
/// again from. So a caller keeps the new account keys, the new fleet
/// document's key and ticket, and each re-keyed vault's ticket and keyfile,
/// before writing anything; and if it stops before the last record is
/// written, plans again with them and writes it all again.
///
/// # Errors
/// [`RemovalRefused`] if the account keys aren't the remover's account's,
/// the recovery key isn't the account's or the new keys aren't new keys
/// under it, a survivor isn't enrolled in `old` (or its enrolment clashes
/// with another), without the recovery key the remover or a survivor isn't
/// current, the account's keys have been replaced from it already by an
/// authority as high, a vault's epoch can't go higher, a vault a removed device may hold or
/// one `by` holds is neither re-keyed nor written off, a re-keyed vault or
/// member isn't the account's or remaining, a vault to write off may be
/// held by a remaining device, the read names a vault without its epoch
/// record, a new document is the old one or a ticket isn't its document's,
/// there are more survivors than a replacement can name, or sealing fails.
///
/// `written_off`: as for [`super::removal::plan_removal`].
#[allow(clippy::too_many_arguments)]
pub fn plan_lost_or_stolen(
    old: &FleetView,
    accepted_epoch: u64,
    by: &Remover<'_>,
    new_account: &NewAccount<'_>,
    survivors: &[DeviceId],
    new_fleet: &NewFleet<'_>,
    rekeyed: &[RekeyedVault<'_>],
    written_off: &[VaultId],
    read: ReadCompleteness,
    write_document: impl Fn(&[u8]) -> Option<[u8; DOC_ID_BYTES]>,
) -> Result<LostOrStolenPlan, RemovalRefused> {
    let old_identity = by.account.identity_public_key();
    if DeviceEnrolment::open(&by.enrolment.to_bytes(), &old_identity).is_err() {
        return Err(RemovalRefused::NotTheAccount);
    }
    let recovery = by.account.recovery_public_key();
    let signer = signer(old, by, new_account, survivors, new_fleet)?;
    let by_id = by.enrolment.device_id();
    // The epoch comes from what this device accepted, not from the read:
    // the old identity key can sign a successor naming this document at any
    // epoch (or, sharing an honest one's slot, a lower one), so a read's own
    // epoch is the thief's to choose.
    check_new_document(old, new_fleet, &write_document)?;

    let remaining = remaining(old, by.enrolment, survivors)?;
    let survivor_ids: BTreeSet<DeviceId> = remaining.iter().map(|e| e.device_id()).collect();
    let remains = |device: &DeviceId| survivor_ids.contains(device);
    let removed: BTreeSet<DeviceId> = old
        .devices
        .iter()
        .map(|d| d.enrolment.device_id())
        .filter(|device| !remains(device))
        .collect();
    let (rekeyed_ids, written_off) = check_vaults(
        old,
        &removed,
        rekeyed,
        written_off,
        read,
        Counted::OnlyRemaining(&survivor_ids),
    )?;
    // Which vaults this device holds is the caller's to say, not the
    // read's: the old identity key can make the read show it holding
    // nothing (a tombstone of it, or a vault epoch of its own above the one
    // it holds).
    let replaced =
        |vault_id: &VaultId| rekeyed_ids.contains(vault_id) || written_off.contains(vault_id);
    let not_rekeyed: Vec<VaultId> = old
        .vaults
        .iter()
        .filter(|v| v.may_hold(&by_id) && !replaced(&v.vault_id))
        .map(|v| v.vault_id)
        .collect();
    if !not_rekeyed.is_empty() {
        return Err(RemovalRefused::VaultsNotRekeyed(not_rekeyed));
    }

    let epoch = accepted_epoch.checked_add(1).ok_or(RecordError::Invalid)?;
    let replacement = AccountReplacement::sign(
        signer,
        &old_identity,
        &recovery,
        new_account.keys,
        &old.doc_id,
        epoch,
        new_fleet.key,
        &new_fleet.doc_id,
        by.enrolment,
        survivor_ids.iter().copied(),
    )?;
    let successor = replacement.successor();

    // The old document: the new key and ticket for each remaining device,
    // this one included, then the replacement, then the old identity key's
    // tombstones of the devices it removes, last.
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
    old_doc.push(FleetRecord::AccountReplacement(Box::new(
        replacement.clone(),
    )));
    for device in &removed {
        old_doc.push(FleetRecord::Tombstone(Tombstone::sign(by.account, device)?));
    }

    let new_doc = new_document(
        old,
        by,
        new_account.keys,
        &remaining,
        successor,
        &new_fleet.doc_id,
        rekeyed,
        &replaced,
        &written_off,
        &write_document,
    )?;
    Ok(LostOrStolenPlan {
        epoch,
        replacement,
        old_doc,
        new_doc,
    })
}

/// What signs the replacement: the recovery key, or without it the old
/// identity key, which then can't reinstate a removed remover or survivor.
fn signer<'a>(
    old: &FleetView,
    by: &Remover<'a>,
    new_account: &NewAccount<'a>,
    survivors: &[DeviceId],
    new_fleet: &NewFleet<'_>,
) -> Result<ReplacementSigner<'a>, RemovalRefused> {
    let old_identity = by.account.identity_public_key();
    let recovery = by.account.recovery_public_key();
    if new_account
        .recovery
        .is_some_and(|code| code.secret.public_key() != recovery)
        || new_account.keys.recovery_public_key() != recovery
        || new_account.keys.identity_public_key() == old_identity
    {
        return Err(RemovalRefused::NotTheRecoveryKey);
    }
    // A replacement naming this one's document is its own, from a write
    // that stopped part way. The device's backup key may have been set up
    // again since, so signing that replacement's generation again keeps the
    // old document to one replacement rather than two that tie.
    let own = old
        .replacing
        .as_ref()
        .filter(|r| r.successor().names(new_fleet.key, &new_fleet.doc_id));
    let signer = match new_account.recovery {
        Some(code) => ReplacementSigner::Recovery(CodeAuthority {
            generation: own
                .and_then(AccountReplacement::generation)
                .unwrap_or(code.generation),
            ..code
        }),
        None => ReplacementSigner::AccountKey(by.account),
    };
    // A replacement naming this one's document is its own, from a write
    // that stopped part way; any other as high has moved the account on
    // already. One the old identity key signed is outranked by the
    // recovery key's.
    if old.replacing.as_ref().is_some_and(|r| {
        r.authority() >= signer.authority()
            && !r.successor().names(new_fleet.key, &new_fleet.doc_id)
    }) {
        return Err(RemovalRefused::MovedOn);
    }
    let by_id = by.enrolment.device_id();
    let reinstates = signer.authority() == ReplacementAuthority::Recovery;
    // Without the recovery key the remover's secrets count only as a plain
    // successor's do: from a current device.
    if !reinstates && !old.devices.iter().any(|d| d.enrolment.device_id() == by_id) {
        return Err(RemovalRefused::RemoverNotCurrent);
    }
    if let Some(removed) = survivors
        .iter()
        .find(|survivor| !reinstates && old.removed.contains(*survivor))
    {
        return Err(RemovalRefused::SurvivorRemoved(*removed));
    }
    Ok(signer)
}

/// The new document's records: the successor `successor` that names it,
/// every enrolment (but those clashing with another) and a tombstone of
/// each device not remaining, the account's other records signed again by
/// `new_keys` (but the epochs being replaced, and carried members the
/// remaining holders replace), the re-keyed vaults, the remaining holders,
/// the new account keys sealed to each of `remaining`, then what any
/// device may set.
#[allow(clippy::too_many_arguments)]
fn new_document(
    old: &FleetView,
    by: &Remover<'_>,
    new_keys: &AccountKeys,
    remaining: &[&DeviceEnrolment],
    successor: FleetSuccessor,
    new_doc_id: &[u8; DOC_ID_BYTES],
    rekeyed: &[RekeyedVault<'_>],
    replaced: &impl Fn(&VaultId) -> bool,
    written_off: &BTreeSet<VaultId>,
    write_document: &impl Fn(&[u8]) -> Option<[u8; DOC_ID_BYTES]>,
) -> Result<Vec<FleetRecord>, RemovalRefused> {
    let by_id = by.enrolment.device_id();
    let survivor_ids: BTreeSet<DeviceId> = remaining.iter().map(|e| e.device_id()).collect();
    let remains = |device: &DeviceId| survivor_ids.contains(device);
    let mut new_doc = vec![FleetRecord::FleetSuccessor(successor)];
    let not_remaining: BTreeSet<DeviceId> = old
        .enrolled
        .iter()
        .map(DeviceEnrolment::device_id)
        .chain(old.removed.iter().copied())
        .filter(|device| !remains(device))
        .collect();
    // The remover's own enrolment even where the old identity key signed
    // one clashing with it.
    let enrolments = old
        .enrolled
        .iter()
        .filter(|enrolment| enrolment.device_id() != by_id)
        .chain([by.enrolment]);
    let account_records = enrolments
        .map(|enrolment| FleetRecord::Enrolment(enrolment.clone()))
        .chain(
            old.account_records
                .iter()
                .filter(|record| match record {
                    FleetRecord::Enrolment(_)
                    | FleetRecord::Tombstone(_)
                    | FleetRecord::FleetSuccessor(_)
                    | FleetRecord::AccountReplacement(_) => false,
                    FleetRecord::CarriedMembers(carried) => {
                        !replaced(&carried.vault_id()) && ahead_of_index(old, carried)
                    }
                    FleetRecord::VaultEpoch(epoch) => !replaced(&epoch.vault_id()),
                    _ => true,
                })
                .cloned(),
        );
    for record in account_records {
        new_doc.extend(record.signed_again(new_keys)?);
    }
    for device in &not_remaining {
        new_doc.push(FleetRecord::Tombstone(Tombstone::sign(new_keys, device)?));
    }
    for vault in rekeyed {
        new_doc.extend(rekey(
            old,
            new_keys,
            by,
            remaining,
            vault,
            Counted::OnlyRemaining(&survivor_ids),
            write_document,
        )?);
    }
    for vault in old.vaults.iter().filter(|v| !replaced(&v.vault_id)) {
        new_doc.extend(carry_members(new_keys, vault, remains)?);
    }
    for member in remaining {
        new_doc.push(FleetRecord::SealedAccountKeys(SealedAccountKeys::seal(
            new_doc_id,
            new_keys,
            &by.enrolment.device_id(),
            member,
        )?));
    }
    new_doc.extend(settable(old, remains, written_off));
    Ok(new_doc)
}

/// The remaining devices' enrolments: `by`'s, then each survivor's from
/// `old` (any it enrolled that doesn't clash, a tombstoned one included).
fn remaining<'a>(
    old: &'a FleetView,
    by: &'a DeviceEnrolment,
    survivors: &[DeviceId],
) -> Result<Vec<&'a DeviceEnrolment>, RemovalRefused> {
    let by_id = by.device_id();
    let others: BTreeSet<DeviceId> = survivors
        .iter()
        .filter(|survivor| **survivor != by_id)
        .copied()
        .collect();
    let mut remaining = vec![by];
    for survivor in others {
        remaining.push(
            old.enrolled
                .iter()
                .find(|e| e.device_id() == survivor)
                .ok_or(RemovalRefused::SurvivorNotEnrolled(survivor))?,
        );
    }
    Ok(remaining)
}
