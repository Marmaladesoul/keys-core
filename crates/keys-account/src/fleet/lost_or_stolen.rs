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
//! 2. **Every vault the device running it can re-key is re-keyed** under the
//!    new identity key, above any epoch the old one signed. Every other
//!    vault is left out of the new document and named in the plan
//!    ([`LostOrStolenPlan::left_out`]): nothing in the old document can stop
//!    the replacement, and none of a vault the lost device may still read
//!    goes over. It stops syncing on each device as that device follows, its
//!    file stays where it is, and the user adds it to the account again.
//! 3. **The old document gets**, for each remaining device, the new fleet
//!    key and ticket sealed to it, then the recovery-signed replacement
//!    ([`AccountReplacement`]) naming the remaining devices, last, so a
//!    partial write can be run again. Every device enrolled there that it
//!    doesn't name reads there as removed. A recovery-signed replacement
//!    outranks any other, and a device it names follows it even if the old
//!    identity key tombstoned it; one the old identity key signed outranks
//!    any plain successor, but the lost device can race it with one of its
//!    own, and only the recovery code then outranks that.
//! 4. **The new document is the new identity key's**: the successor that
//!    names it, the remaining devices' enrolments and nothing of any other
//!    device, the re-keyed vaults, the new account keys sealed to each
//!    remaining device ([`SealedAccountKeys`]), the People a remaining
//!    device verified, by its own signature, and its links to their
//!    friendships, and what any device may set. Everyone else the account had
//!    verified is left out ([`people_left_out`]), to be verified again. No
//!    retirement goes over. The removal of somebody a remaining device had
//!    verified does, signed again; the old identity key can sign any number,
//!    so no more than an account has room for ([`MAX_PEOPLE_ENTRIES`]).
//!
//! Each remaining device follows to the new document, carries over its own
//! word there ([`super::removal::carry_over`]), and takes up the new account
//! keys once the app is next unlocked on it.
//!
//! **A new recovery code** ([`plan_recovery_change`]) is the same move, with
//! the account's new keys under a new recovery key, which the replacement
//! names. With the old code every other device follows by itself; without it
//! each waits for the user's yes there. Backups start again under the new
//! code: the new document carries the backup key it gives
//! ([`FleetRecord::BackupKey`]), which the devices that follow can't make
//! themselves. The People the account verified are
//! all left out: a device's word on them is signed over the recovery key it
//! was given under.
//!
//! What it can't do: reach a device that already followed a successor the
//! old identity key signed (the thief chose who got that document's key; it
//! pairs again); see the crate's known security limitations.

use std::collections::{BTreeMap, BTreeSet};

use keys_pairing::backup::{BackupKeyBinding, BindingError};
use keys_pairing::keys::RECOVERY_PUBLIC_KEY_BYTES;
use keys_pairing::{AccountKeys, RecoverySecret};

use super::limits::MAX_PEOPLE_ENTRIES;
use super::people::PersonId;
use super::read::{FleetView, PersonState};
use super::record::{DeviceId, FleetRecord, RecordError, VaultId};
use super::removal::{
    Counted, NewFleet, RekeyedVault, RemovalRefused, Remover, can_rekey, check_new_document, rekey,
    removals_kept, settable,
};
use super::replacement::{
    AccountReplacement, ChangeSigner, CodeAuthority, REPLACEMENT_EPOCH, ReplacementRank,
    ReplacementSigner, SealedAccountKeys,
};
use super::successor::{FleetSuccessor, SuccessorSecrets};
use crate::DeviceEnrolment;
use crate::backup::FIRST_GENERATION;
use crate::statement::DOC_ID_BYTES;
use crate::ticket::WriteAccess;

/// The account's new keys, and what authorises them.
pub struct NewAccount<'a> {
    pub keys: &'a AccountKeys,
    /// The recovery key, from the recovery code the user enters, with the
    /// backup generation it raises the account to; `None` for a user
    /// without it, and the identity key being replaced signs
    /// ([`super::ReplacementAuthority::AccountKey`]). A run planned again signs
    /// the generation its first plan signed, whatever this says.
    pub recovery: Option<CodeAuthority<'a>>,
}

/// The account's new keys under a new recovery code.
pub struct NewRecovery<'a> {
    /// New account keys under `new_code`'s recovery key
    /// ([`AccountKeys::replaced_under`]).
    pub keys: &'a AccountKeys,
    pub new_code: &'a RecoverySecret,
    /// The recovery code being replaced; `None` for a user without it, and
    /// the identity key being replaced signs.
    pub old_code: Option<&'a RecoverySecret>,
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
    /// The vaults the new document leaves out, for the user to put back
    /// ([`super::plan_vault_put_back`]).
    pub left_out: Vec<LeftOutVault>,
    /// The People the new document leaves out ([`people_left_out`]).
    pub people_left_out: Vec<PersonId>,
    /// The account's backup key under its new recovery code, as written into
    /// the new document: what this device keeps in place of its own. `None`
    /// where the recovery code stays.
    pub new_backup_key: Option<BackupKeyBinding>,
}

/// What replacing the account's keys writes, run by the device `by` (its
/// account keys the ones being replaced), as read from the old document (`old`, a fresh
/// read by `by`), with the new keys `new_account`, the devices the user
/// chose to remain `survivors` (`by` remains whether named or not), the new
/// fleet document `new_fleet` and the vaults re-keyed for it, `rekeyed`.
/// Every other vault of `old`'s is left out, as is one of `rekeyed` that
/// `old` doesn't let `by` re-key: one it doesn't index, one another
/// remaining device holds past where `by` does, or one whose epoch can't go higher.
/// The old identity key can bring some of those about, so none stops the
/// replacement ([`LostOrStolenPlan::left_out`]).
/// `write_access` reads a ticket: what it gives, if it is a write ticket.
///
/// The plan is the same for the same inputs but for fresh envelopes, and
/// the old document's records are in the order a partial write can be run
/// again from. So a caller keeps the new account keys, the new fleet
/// document's key and ticket, and each re-keyed vault's ticket and factors,
/// before writing anything; and if it stops before the last record is
/// written, plans again with them and writes it all again.
///
/// # Errors
/// [`RemovalRefused`] if the account keys aren't the remover's account's,
/// the recovery key isn't the account's or the new keys aren't new keys
/// under it, a survivor isn't enrolled in `old` (or its enrolment clashes
/// with another), without the recovery key the remover or a survivor isn't
/// current, the account's keys have been replaced from it already by an
/// authority as high, a vault is given twice or a member isn't remaining, a
/// new document is the old one or a ticket isn't its document's, there are
/// more survivors than a replacement can name, or sealing fails.
#[allow(clippy::too_many_arguments)]
pub fn plan_lost_or_stolen(
    old: &FleetView,
    by: &Remover<'_>,
    new_account: &NewAccount<'_>,
    survivors: &[DeviceId],
    new_fleet: &NewFleet<'_>,
    rekeyed: &[RekeyedVault<'_>],
    write_access: impl Fn(&[u8]) -> Option<WriteAccess>,
) -> Result<LostOrStolenPlan, RemovalRefused> {
    let signer = signer(old, by, new_account, new_fleet)?;
    plan_replacement(
        old,
        by,
        new_account.keys,
        signer,
        survivors,
        new_fleet,
        rekeyed,
        write_access,
    )
}

/// As [`plan_lost_or_stolen`], with the account's recovery key changed to
/// `new_recovery`'s too. Planned again with the same inputs it is the same
/// change, but for fresh envelopes and signatures.
///
/// # Errors
/// As [`plan_lost_or_stolen`]; [`RemovalRefused::NotTheRecoveryKey`] if the
/// old code isn't the account's, the new one is, or the new keys aren't new
/// keys under the new one; [`RemovalRefused::MovedOn`] if `old` has a change
/// to `new_recovery`'s code already, to another document or keeping other
/// devices.
#[allow(clippy::too_many_arguments)]
pub fn plan_recovery_change(
    old: &FleetView,
    by: &Remover<'_>,
    new_recovery: &NewRecovery<'_>,
    survivors: &[DeviceId],
    new_fleet: &NewFleet<'_>,
    rekeyed: &[RekeyedVault<'_>],
    write_access: impl Fn(&[u8]) -> Option<WriteAccess>,
) -> Result<LostOrStolenPlan, RemovalRefused> {
    let recovery = by.account.recovery_public_key();
    let new_public = new_recovery.new_code.public_key();
    if new_recovery
        .old_code
        .is_some_and(|code| code.public_key() != recovery)
        || new_public == recovery
        || new_recovery.keys.recovery_public_key() != new_public
        || new_recovery.keys.identity_public_key() == by.account.identity_public_key()
    {
        return Err(RemovalRefused::NotTheRecoveryKey);
    }
    // One code stands for one change, or a yes could be to either, and a
    // device the first kept and the second doesn't would still follow: a
    // change that stopped part way goes on to the document it named, with
    // the devices it named.
    let remain: BTreeSet<DeviceId> = survivors
        .iter()
        .copied()
        .chain([by.enrolment.device_id()])
        .collect();
    if old.changes().any(|change| {
        change.new_recovery() == Some(new_public)
            && !(change.successor().names(new_fleet.key, &new_fleet.doc_id)
                && change.survivors().iter().eq(&remain))
    }) {
        return Err(RemovalRefused::MovedOn);
    }
    let signer = ReplacementSigner::Change {
        by: match new_recovery.old_code {
            Some(code) => ChangeSigner::Recovery(code),
            None => ChangeSigner::AccountKey(by.account),
        },
        new_code: new_recovery.new_code,
    };
    let mut plan = plan_replacement(
        old,
        by,
        new_recovery.keys,
        signer,
        survivors,
        new_fleet,
        rekeyed,
        write_access,
    )?;
    let backup_key = BackupKeyBinding::sign(
        new_recovery.new_code,
        &new_recovery.keys.identity_public_key(),
        &new_public,
        FIRST_GENERATION,
    )
    .map_err(|error| match error {
        BindingError::Random => RemovalRefused::Random,
        BindingError::NotTheRecoveryKey | BindingError::Malformed => {
            RemovalRefused::NotTheRecoveryKey
        }
    })?;
    plan.new_doc
        .push(FleetRecord::BackupKey(Box::new(backup_key.clone())));
    plan.new_backup_key = Some(backup_key);
    Ok(plan)
}

/// The plan of a replacement of the account's keys by `new_keys`, signed by
/// `signer`.
#[allow(clippy::too_many_arguments)]
fn plan_replacement(
    old: &FleetView,
    by: &Remover<'_>,
    new_keys: &AccountKeys,
    signer: ReplacementSigner<'_>,
    survivors: &[DeviceId],
    new_fleet: &NewFleet<'_>,
    rekeyed: &[RekeyedVault<'_>],
    write_access: impl Fn(&[u8]) -> Option<WriteAccess>,
) -> Result<LostOrStolenPlan, RemovalRefused> {
    let old_identity = by.account.identity_public_key();
    if DeviceEnrolment::open(&by.enrolment.to_bytes(), &old_identity).is_err() {
        return Err(RemovalRefused::NotTheAccount);
    }
    let recovery = by.account.recovery_public_key();
    check_standing(old, by, signer.rank(), survivors, new_fleet)?;
    check_new_document(old, new_fleet, &write_access)?;

    let remaining = remaining(old, by.enrolment, survivors)?;
    let survivor_ids: BTreeSet<DeviceId> = remaining.iter().map(|e| e.device_id()).collect();

    let replacement = AccountReplacement::sign(
        signer,
        &old_identity,
        &recovery,
        new_keys,
        &old.doc_id,
        new_fleet.key,
        &new_fleet.doc_id,
        by.enrolment,
        survivor_ids.iter().copied(),
    )?;
    let successor = replacement.successor();

    // The old document: the new key and ticket for each remaining device,
    // this one included, then the replacement, last, which removes every
    // device it doesn't name.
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

    let mut asked = BTreeMap::new();
    for vault in rekeyed {
        if asked
            .insert(vault.vault_id, vault.from.access.doc_id)
            .is_some()
        {
            return Err(RemovalRefused::GivenTwice(vault.vault_id));
        }
    }
    // What the old document says of a vault can stop this device re-keying
    // it, and the old identity key can make it say so: the vault is left
    // out, and the replacement goes ahead.
    let rekeyed: Vec<&RekeyedVault<'_>> = rekeyed
        .iter()
        .filter(|vault| {
            can_rekey(old, &vault.vault_id, &vault.from.access.doc_id, |id| {
                survivor_ids.contains(id)
            })
        })
        .collect();
    let new_doc = new_document(
        old,
        by,
        new_keys,
        &remaining,
        &successor,
        &new_fleet.doc_id,
        &rekeyed,
        &write_access,
    )?;
    Ok(LostOrStolenPlan {
        epoch: REPLACEMENT_EPOCH,
        replacement,
        old_doc,
        new_doc,
        left_out: vaults_left_out(old, &asked, &survivor_ids),
        people_left_out: people_left_out(old, &new_keys.recovery_public_key(), &survivor_ids),
        new_backup_key: None,
    })
}

/// The People of `old` with a pin that a replacement which keeps the devices
/// `kept` leaves out, in ascending order of id: nobody kept has verified
/// them. For a client to name before it starts. `recovery` is the recovery
/// key the account goes on with: under a new one, nobody's word counts.
#[must_use]
pub fn people_left_out(
    old: &FleetView,
    recovery: &[u8; RECOVERY_PUBLIC_KEY_BYTES],
    kept: &BTreeSet<DeviceId>,
) -> Vec<PersonId> {
    let verified = verified_by_kept(old, recovery, kept);
    old.people
        .people
        .iter()
        .filter(|person| {
            matches!(
                person.state,
                PersonState::Connected(_) | PersonState::VerifyAgain(_)
            )
        })
        .map(|person| person.person_id)
        .filter(|person| !verified.contains(person))
        .collect()
}

/// The People of `old` one of the devices `kept` verified: by its own
/// signature, whether or not `old` has it as a current device. (Of one it
/// hasn't, only where no current device has verified them too: a read keeps no
/// other pin beside one that counts.)
fn verified_by_kept(
    old: &FleetView,
    recovery: &[u8; RECOVERY_PUBLIC_KEY_BYTES],
    kept: &BTreeSet<DeviceId>,
) -> BTreeSet<PersonId> {
    kept_words(old, kept)
        .filter_map(|(record, device)| match record {
            FleetRecord::PersonPin(pin) if pin.is_word_of(device, recovery) => {
                Some(pin.person_id())
            }
            _ => None,
        })
        .collect()
}

/// The pins and links of `old` that name one of the devices `kept`, each
/// with that device's enrolment there.
fn kept_words<'a>(
    old: &'a FleetView,
    kept: &'a BTreeSet<DeviceId>,
) -> impl Iterator<Item = (&'a FleetRecord, &'a DeviceEnrolment)> {
    old.account_records.iter().filter_map(|record| {
        let maker = match record {
            FleetRecord::PersonPin(pin) => pin.verified_by(),
            FleetRecord::FriendshipLink(link) => link.linked_by(),
            _ => return None,
        };
        let enrolment = old.enrolled.iter().find(|e| e.device_id() == maker)?;
        kept.contains(&maker).then_some((record, enrolment))
    })
}

/// The pins of `old` that a device of `kept` made, and its links to the
/// friendships of the People those are of, each signed again by the
/// account's new keys `new_keys`.
fn kept_people(
    old: &FleetView,
    new_keys: &AccountKeys,
    kept: &BTreeSet<DeviceId>,
) -> Result<Vec<FleetRecord>, RecordError> {
    let recovery = new_keys.recovery_public_key();
    let verified = verified_by_kept(old, &recovery, kept);
    kept_words(old, kept)
        .filter_map(|(record, device)| match record {
            FleetRecord::PersonPin(pin) if pin.is_word_of(device, &recovery) => Some(
                pin.clone()
                    .signed_again(new_keys)
                    .map(FleetRecord::PersonPin),
            ),
            FleetRecord::FriendshipLink(link)
                if verified.contains(&link.person_id()) && link.is_word_of(device, &recovery) =>
            {
                Some(
                    link.clone()
                        .signed_again(new_keys)
                        .map(FleetRecord::FriendshipLink),
                )
            }
            _ => None,
        })
        .collect()
}

/// A vault a replacement of the account's keys leaves out of the new
/// document ([`vaults_left_out`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeftOutVault {
    pub vault_id: VaultId,
    /// The remaining devices that say themselves they hold it, ascending:
    /// run from one of these, a replacement could keep it. None, if only
    /// devices that go, or nobody, may hold it.
    pub held_by: Vec<DeviceId>,
}

/// The vaults of `old` a replacement leaves out, in ascending order of id,
/// if it is asked to re-key `rekeyed`, each from the document the device
/// running it holds it on, and keeps the devices `kept` (that one among
/// them): for a client to show before it starts, while the user can
/// still run it from another device.
///
/// Whoever holds the old identity key can index vaults of its own, which are
/// listed with nobody holding them: only what a remaining device signed
/// itself counts in [`LeftOutVault::held_by`]. A vault the document names
/// without its epoch record is listed only where a remaining device did.
#[must_use]
pub fn vaults_left_out(
    old: &FleetView,
    rekeyed: &BTreeMap<VaultId, [u8; DOC_ID_BYTES]>,
    kept: &BTreeSet<DeviceId>,
) -> Vec<LeftOutVault> {
    let held_by = |devices: &mut dyn Iterator<Item = DeviceId>| -> Vec<DeviceId> {
        devices
            .filter(|device| kept.contains(device))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    };
    let goes_over = |vault_id: &VaultId| {
        rekeyed
            .get(vault_id)
            .is_some_and(|doc| can_rekey(old, vault_id, doc, |id| kept.contains(id)))
    };
    let indexed = old.vaults.iter().map(|vault| LeftOutVault {
        vault_id: vault.vault_id,
        held_by: held_by(
            &mut vault
                .holdings
                .iter()
                .filter(|(_, holding)| holding.has_secrets)
                .map(|(device, _)| *device),
        ),
    });
    let unindexed = old
        .unindexed
        .iter()
        .map(|vault| LeftOutVault {
            vault_id: vault.vault_id,
            held_by: held_by(&mut vault.written_by.iter().copied()),
        })
        .filter(|vault| !vault.held_by.is_empty());
    let mut left_out: Vec<LeftOutVault> = indexed
        .filter(|vault| !goes_over(&vault.vault_id))
        .chain(unindexed)
        .collect();
    left_out.sort_unstable_by_key(|vault| vault.vault_id);
    left_out
}

/// What signs an ordinary replacement: the recovery key, or without it the
/// old identity key.
fn signer<'a>(
    old: &FleetView,
    by: &Remover<'a>,
    new_account: &NewAccount<'a>,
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
    // The device's backup key may have been set up again since a write that
    // stopped part way, so signing that replacement's generation again keeps
    // the old document to one replacement rather than two that tie.
    Ok(match new_account.recovery {
        Some(code) => ReplacementSigner::Recovery(CodeAuthority {
            generation: own(old, new_fleet)
                .and_then(AccountReplacement::generation)
                .unwrap_or(code.generation),
            ..code
        }),
        None => ReplacementSigner::AccountKey(by.account),
    })
}

/// The replacement `old` shows that names `new_fleet`'s document: this
/// one's own, from a write that stopped part way.
fn own<'a>(old: &'a FleetView, new_fleet: &NewFleet<'_>) -> Option<&'a AccountReplacement> {
    old.replacing
        .as_deref()
        .filter(|r| r.successor().names(new_fleet.key, &new_fleet.doc_id))
}

/// Refuses a replacement of rank `rank` that the account has moved on past,
/// or, without the recovery key, which then can't reinstate anybody, one
/// whose remover or a survivor was removed.
fn check_standing(
    old: &FleetView,
    by: &Remover<'_>,
    rank: ReplacementRank,
    survivors: &[DeviceId],
    new_fleet: &NewFleet<'_>,
) -> Result<(), RemovalRefused> {
    // Any other replacement as high has moved the account on already. One
    // the old identity key signed is outranked by the recovery key's, and a
    // change of the recovery key waiting for a yes by either's ordinary one.
    // Changes that wait have moved nobody on, and the yes tells them apart,
    // so one doesn't stop another.
    let moved_on = |r: &AccountReplacement| {
        r.rank() > rank || (r.rank() == rank && rank != ReplacementRank::NeedsYes)
    };
    if own(old, new_fleet).is_none() && old.replacing.as_deref().is_some_and(moved_on) {
        return Err(RemovalRefused::MovedOn);
    }
    let by_id = by.enrolment.device_id();
    let reinstates = rank == ReplacementRank::Recovery;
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
    Ok(())
}

/// The new document's records, all of them the new account's or this
/// device's: the successor `successor` that names it, the enrolment of each
/// of `remaining`, the vaults of `rekeyed`, the new account keys sealed to
/// each of `remaining`, the People those devices verified, then what any
/// device may set.
#[allow(clippy::too_many_arguments)]
fn new_document(
    old: &FleetView,
    by: &Remover<'_>,
    new_keys: &AccountKeys,
    remaining: &[&DeviceEnrolment],
    successor: &FleetSuccessor,
    new_doc_id: &[u8; DOC_ID_BYTES],
    rekeyed: &[&RekeyedVault<'_>],
    write_access: &impl Fn(&[u8]) -> Option<WriteAccess>,
) -> Result<Vec<FleetRecord>, RemovalRefused> {
    let mut new_doc = vec![FleetRecord::FleetSuccessor(successor.clone())];
    for enrolment in remaining {
        // The device's own request, unchanged, under the new identity key.
        let enrolment = DeviceEnrolment::sign(new_keys, &enrolment.request())
            .map_err(|_| RecordError::Invalid)?;
        new_doc.push(FleetRecord::Enrolment(enrolment));
    }
    for vault in rekeyed {
        new_doc.extend(rekey(
            old,
            new_keys,
            by,
            remaining,
            vault,
            Counted::OnlyRemaining,
            write_access,
        )?);
    }
    for member in remaining {
        new_doc.push(FleetRecord::SealedAccountKeys(Box::new(
            SealedAccountKeys::seal(new_doc_id, new_keys, &by.enrolment.device_id(), member)?,
        )));
    }
    let remains = |device: &DeviceId| remaining.iter().any(|e| e.device_id() == *device);
    let kept: BTreeSet<DeviceId> = remaining.iter().map(|e| e.device_id()).collect();
    let people = kept_people(old, new_keys, &kept)?;
    let room = MAX_PEOPLE_ENTRIES.saturating_sub(people.len());
    new_doc.extend(people);
    let removals = removals_kept(old, new_keys, remaining);
    new_doc.extend(removals.into_iter().take(room));
    let left_out = people_left_out(old, &new_keys.recovery_public_key(), &kept);
    // A removed device's word isn't taken, even where it is the latest.
    new_doc.extend(settable(
        old,
        remains,
        remains,
        |vault_id| rekeyed.iter().any(|vault| vault.vault_id == *vault_id),
        |person| old.people.person(person).is_some() && !left_out.contains(person),
    ));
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
