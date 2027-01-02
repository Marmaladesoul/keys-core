//! The account moving to a new fleet document: a device removed by this
//! one, and a move made by another device, followed here.
//!
//! A removed device holds the fleet key and the document's write ticket,
//! and neither can be taken back, so removing it moves the account to a new
//! document under a new key ([`keys_account::fleet::removal`]).
//!
//! # Removing
//!
//! [`crate::SyncService::remove_device`] plans the removal from the latest
//! read of the fleet document at the epoch this device accepted that missed
//! nothing the move waits for (`RemovalSet::may_miss`),
//! then writes in the order a stopped removal is safe in: the new document
//! whole (made here, under a fresh key), then this device's own word there
//! ([`carry_over`]), then the old document's records (each remaining
//! device's sealed key and ticket, this one's included, then the successor,
//! then the tombstone). Until the tombstone is in, nothing has changed for
//! the client: the call failed, and asking again writes the same old
//! document's records again, unless newer records have overtaken the
//! removal, when it is planned afresh into another document.
//!
//! # Lost or Stolen
//!
//! [`crate::SyncService::lost_or_stolen`] runs the same way, from the same
//! read, but plans with [`keys_account::fleet::plan_lost_or_stolen`]: the
//! user chooses the devices that remain and every other is removed, the
//! account's identity and encryption keys are replaced (under the recovery
//! key from the code the user typed, or without it under the identity key
//! being replaced), and the new document is the new identity's. This
//! device names itself by the enrolment it stored when it paired, not by
//! the read's, which the old identity key can make clash. The move it
//! returns carries the new identity.
//!
//! **A new recovery code** is the same run, signed by the new code too
//! ([`KeysReplacedBy::NewCode`]): the new keys are under the new recovery
//! key, and the move carries it and the backup key that starts again under
//! it. If the old code signed it, the other devices follow it as they follow
//! any replacement the recovery key signed; otherwise each asks its user
//! first (see "Following").
//!
//! # Following
//!
//! A read of the fleet document that names a successor this device opens
//! (sealed to it by a current device, above the epoch it accepted unless it
//! replaces the account's keys, to a key and document the account's check
//! names) joins the new document, reads it
//! until the removal's records are there, and writes this device's own word
//! into it, locked or not: its name and kind, its holdings, the secrets it
//! sealed and the passwords it wrote of the vaults that weren't re-keyed, and
//! its invites.
//!
//! # The client's part
//!
//! Either way the move ends as a [`FleetMove`] in the account's status: the
//! new document, its key, its epoch, and under Lost or Stolen the
//! replacement of the account's keys, with the new identity key. The client
//! first carries its backup key past that replacement and stores it (or
//! stores the move's, under a new recovery code), then
//! names the move ([`crate::SyncService::set_account`]
//! with the new document, key and identity, and the new recovery key if it
//! has one), and only once that returns
//! `Ok` stores them in place of the old ones. Naming the very move is what
//! makes the core take it up, accepting its epoch, and the call returns
//! only once that is on disk. Until the client has stored the move it still
//! names the old document after a crash, whose next read finds the
//! successor again, and with it the same replacement; so a crash at any
//! point costs nothing. A move waiting to be named gives way to a
//! replacement the recovery key signed, which outranks whatever the waiting
//! one follows: the client is handed that one in its place. A move counts as
//! named from the client's call, even if a better one arrived just before it.
//!
//! A new recovery code the old one didn't sign is followed only once this
//! device's user says yes ([`crate::SyncService::follow_new_recovery_code`]).
//! Until then the device stays where it is, publishing nothing, and any
//! other replacement of the account's keys outranks the change, even once it
//! waits to be named.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use keys_account::DeviceEnrolment;
use keys_account::fleet::{
    AccountReplacement, CodeAuthority, DeviceId as FleetDeviceId, FleetRead,
    FleetRecord as AccountRecord, FleetView, FollowedSuccessor, LeftOutVault, LostOrStolenPlan,
    MovedFrom, NewAccount, NewFleet, NewRecovery, RekeyedVault, RemovalRefused, Remover,
    ReplacementAuthority, VaultId as FleetVaultId, carry_over, plan_lost_or_stolen,
    plan_recovery_change, plan_removal,
};
use keys_pairing::backup::BackupKeyBinding;
use keys_pairing::keys::{RECOVERY_PUBLIC_KEY_BYTES, SIGNING_PUBLIC_KEY_BYTES};
use keys_pairing::vault_seal::{KEYFILE_KEY_BYTES, PasswordKey, VaultFactors};
use keys_pairing::{AccountKeys, DeviceSyncKeys, FleetKey, RecoverySecret};
use zeroize::Zeroizing;

use crate::config::{Clock, Tunables};
use crate::fleet::{self, AccountConfig, Fetching, Listing, ReadFailure, ReadInput};
use crate::ids::{AuthorId, DocId};
use crate::keyfile::HeldFactors;
use crate::service::VerbError;
use crate::transport::{Transport, TransportError, WriteAccess};

/// The account moved to a new fleet document, by a removal run on this
/// device or one it followed: what the client names, then stores in place
/// of its fleet key and document.
#[derive(Clone)]
pub struct FleetMove {
    /// The new fleet document.
    pub doc: DocId,
    /// Its fleet key.
    pub fleet_key: Arc<FleetKey>,
    /// Its fleet epoch.
    pub epoch: u64,
    /// The replacement of the account's keys this move is, if Lost or Stolen
    /// made it: the new document is read as its identity key's, the account
    /// keys sealed to this device there hold exactly its keys, and it is
    /// what the client carries its backup key past.
    pub replacement: Option<Arc<AccountReplacement>>,
    /// The account's backup key under its new recovery code, if the move
    /// changes the code: what the client stores in place of its own, which
    /// goes no further than the old code.
    pub new_backup_key: Option<Arc<BackupKeyBinding>>,
}

impl fmt::Debug for FleetMove {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FleetMove")
            .field("doc", &self.doc)
            .field("epoch", &self.epoch)
            .field("replaced", &self.replacement.is_some())
            .finish_non_exhaustive()
    }
}

impl FleetMove {
    /// Whether `config` names this move, waiting for the account `from`: its
    /// document, under its key, as its identity and its recovery key
    /// (`from`'s where the move keeps them).
    pub(crate) fn named_by(&self, config: &AccountConfig, from: &AccountConfig) -> bool {
        // One document has one key: the key's check of the document tells
        // two keys apart without comparing secrets.
        config.doc == self.doc
            && config.fleet_key.successor_check(&self.doc.0)
                == self.fleet_key.successor_check(&self.doc.0)
            && config.identity == self.new_identity().unwrap_or(from.identity)
            && config.recovery == self.new_recovery().unwrap_or(from.recovery)
    }

    /// The account's new identity public key, if Lost or Stolen replaced it.
    #[must_use]
    pub fn new_identity(&self) -> Option<[u8; SIGNING_PUBLIC_KEY_BYTES]> {
        self.replacement.as_ref().map(|keys| keys.identity())
    }

    /// The account's new recovery public key, if the move changes its
    /// recovery code.
    #[must_use]
    pub fn new_recovery(&self) -> Option<[u8; RECOVERY_PUBLIC_KEY_BYTES]> {
        self.replacement.as_ref()?.new_recovery()
    }
}

/// The account as named once it has moved from `from` to the document `doc`
/// under `fleet_key`, by `replacement` if that replaced its keys.
fn moved_config(
    from: &AccountConfig,
    replacement: Option<&AccountReplacement>,
    fleet_key: FleetKey,
    doc: DocId,
) -> AccountConfig {
    AccountConfig {
        identity: replacement.map_or(from.identity, AccountReplacement::identity),
        recovery: replacement
            .and_then(AccountReplacement::new_recovery)
            .unwrap_or(from.recovery),
        fleet_key: Arc::new(fleet_key),
        doc,
    }
}

/// A vault the device removing another re-keys: its id in the account, its
/// new keyfile's key, and the remaining devices the user chose as its
/// members (this device among them). The removal makes the vault's new
/// document and mints the key its password is sealed under there (the
/// password is the one the key provider gives, unless `new_password` changes
/// it, so a vault the user has shut is opened first); each member, this device included, then takes the re-key
/// up ([`crate::rekey`]), changing its own copy of the vault to the new
/// keyfile.
pub struct RekeyedVaultInput {
    pub vault_id: FleetVaultId,
    pub keyfile_key: Zeroizing<[u8; KEYFILE_KEY_BYTES]>,
    pub members: Vec<FleetDeviceId>,
    /// The vault's password from here on, if it changes with the re-key.
    pub new_password: Option<Zeroizing<Vec<u8>>>,
}

/// What removing a device takes: the device, the account's keys (removal
/// is a user-present act, so the app is unlocked), and the vaults it
/// re-keys or writes off. Every other vault
/// this device keeps as a device that follows the move does: the new
/// document carries its members over, and once the move is named,
/// [`crate::SyncService::take_part`] seals it again to this device there.
pub struct RemoveDevice {
    /// The device to remove.
    pub removed: FleetDeviceId,
    pub account: Arc<AccountKeys>,
    /// Every vault the removed device may hold that isn't written off.
    pub rekeyed: Vec<RekeyedVaultInput>,
    /// Vaults only the removed device held, which leave the account: the
    /// user's confirmation of each by name.
    pub written_off: Vec<FleetVaultId>,
}

impl fmt::Debug for RemoveDevice {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RemoveDevice")
            .field("rekeyed", &self.rekeyed.len())
            .field("written_off", &self.written_off.len())
            .finish_non_exhaustive()
    }
}

/// The recovery key from the code the user typed, and the backup generation
/// its replacement raises the account to: one past the generation of the
/// backup key record this device holds
/// (`BackupKeyRecord::code_link_generation`).
pub struct ByCode {
    pub secret: Arc<RecoverySecret>,
    pub generation: u32,
}

impl ByCode {
    fn authority(&self) -> CodeAuthority<'_> {
        CodeAuthority {
            secret: &self.secret,
            generation: self.generation,
        }
    }
}

/// What signs a replacement of the account's keys.
pub enum KeysReplacedBy {
    /// The keys being replaced, for a user without the recovery code.
    AccountKeys,
    /// The recovery code, which stays the account's.
    Code(ByCode),
    /// The recovery code `old`, which the code `new` takes the place of: the
    /// account's new keys are under it. The caller has had `new` typed back.
    /// Without `old` the keys being replaced sign it, and every other device
    /// follows only on its user's yes.
    NewCode {
        old: Option<Arc<RecoverySecret>>,
        new: Arc<RecoverySecret>,
    },
}

impl KeysReplacedBy {
    /// Whether the account's recovery code signs it.
    fn recovery_key(&self) -> bool {
        match self {
            Self::AccountKeys => false,
            Self::Code(_) => true,
            Self::NewCode { old, .. } => old.is_some(),
        }
    }
}

/// What Lost or Stolen and a new recovery code take: the devices the user
/// chose to remain (this one remains whether named or not), the account's
/// keys and their replacement, what signs that, this device's own
/// enrolment as it stored it when it paired (a user-present act, so the app
/// is unlocked), and the vaults it re-keys. Every other vault is left out of
/// the account's new document.
pub struct LostOrStolen {
    pub survivors: Vec<FleetDeviceId>,
    pub account: Arc<AccountKeys>,
    /// The account's new keys (`AccountKeys::replaced`, or those made with a
    /// new recovery code), stored by the
    /// client before calling: asking again with the same keys finishes the
    /// same replacement.
    pub new_account: Arc<AccountKeys>,
    pub by: KeysReplacedBy,
    pub my_enrolment: DeviceEnrolment,
    /// Every vault this device holds and can open. One the old document
    /// doesn't let it re-key is left out like one it doesn't hold.
    pub rekeyed: Vec<RekeyedVaultInput>,
}

impl fmt::Debug for LostOrStolen {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LostOrStolen")
            .field("survivors", &self.survivors.len())
            .field("recovery", &self.by.recovery_key())
            .field("rekeyed", &self.rekeyed.len())
            .finish_non_exhaustive()
    }
}

/// A move this device was asked to make.
#[derive(Debug)]
pub(crate) enum Asked {
    Remove(RemoveDevice),
    LostOrStolen(Box<LostOrStolen>),
}

/// The move a read is for, which decides the entries it may miss
/// ([`Self::may_miss`]).
#[derive(Debug, Clone, Copy)]
pub(crate) enum RemovalSet<'a> {
    /// Removing the device a removal names.
    Device(FleetDeviceId),
    /// Lost or Stolen keeping these devices (the survivors the user
    /// chose), run by the device writing as this author.
    Keeping(&'a [FleetDeviceId], AuthorId),
    /// Following a move run elsewhere.
    Removed,
    /// Nobody: a fleet write that must act on a read missing nothing
    /// (indexing a vault, taking part).
    Nobody,
}

/// Which entries a read to move from may have left unfetched or unlisted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum MayMiss {
    /// None: it listed and fetched every entry.
    Nothing,
    /// Only those these document authors wrote.
    Only(BTreeSet<AuthorId>),
    /// Any but those these document authors wrote.
    AllBut(BTreeSet<AuthorId>),
    /// Any: what it read is enough whatever it missed.
    Anything,
}

impl RemovalSet<'_> {
    /// Which entries a read to move from may miss.
    ///
    /// A removal may miss the removed device's own entries and nobody
    /// else's: what they say, that device could already replace with newer
    /// records of its own (an enrolment, a holding or a seal it made), and
    /// the removal removes it either way, so waiting for them would leave
    /// a lost device holding the account up. It still waits for every
    /// other writer, since the old identity key that whoever has the lost
    /// device holds can enrol a device of its own, which a removal leaves
    /// in place, and a removal doesn't stand against that key (Lost or
    /// Stolen does).
    ///
    /// Lost or Stolen waits only for the survivors the user chose and this
    /// device, which neither a missed entry nor the old identity key can
    /// change: every other entry may go unfetched or unlisted, the lost
    /// device's, any device the old identity key enrolled, and any writer
    /// no enrolment names. A
    /// survivor the read shows removed (the old identity key tombstoned it)
    /// isn't waited for: nothing it signs counts in the read.
    ///
    /// A device following a move misses nothing, unless the successor it
    /// follows is a replacement the recovery key signed: then it may miss
    /// anything. Whoever has a lost device can tombstone an honest one with
    /// the old identity key, or knock its enrolment out with a clashing
    /// one, so missing any entry could otherwise lose a recovery-signed
    /// replacement that outranks the successor being followed; nothing
    /// outranks a recovery-signed one but another that the recovery key
    /// signed, and which devices are current is the old identity key's to
    /// change, so waiting for them would only let it hold the follower.
    pub(crate) fn may_miss(&self, read: &FleetRead) -> MayMiss {
        let authors = |devices: &[FleetDeviceId]| -> BTreeSet<AuthorId> {
            read.view
                .enrolled
                .iter()
                .filter(|enrolment| devices.contains(&enrolment.device_id()))
                .map(|enrolment| AuthorId(enrolment.author_id()))
                .collect()
        };
        match self {
            Self::Device(removed) => MayMiss::Only(authors(&[*removed])),
            Self::Keeping(survivors, me) => {
                // A survivor the old identity key tombstoned has no word in
                // the read to wait for, and no listing of its own either.
                let current: Vec<FleetDeviceId> = survivors
                    .iter()
                    .copied()
                    .filter(|survivor| {
                        read.view
                            .devices
                            .iter()
                            .any(|d| d.enrolment.device_id() == *survivor)
                    })
                    .collect();
                let mut waited_for = authors(&current);
                waited_for.insert(*me);
                MayMiss::AllBut(waited_for)
            }
            Self::Removed if follows_recovery_replacement(read) => MayMiss::Anything,
            Self::Removed | Self::Nobody => MayMiss::Nothing,
        }
    }
}

/// Whether the successor `read` names is a replacement the recovery key
/// signed, which outranks any successor the old identity key can sign.
fn follows_recovery_replacement(read: &FleetRead) -> bool {
    read.view
        .replacing
        .as_ref()
        .is_some_and(|replacement| replacement.authority() == ReplacementAuthority::Recovery)
}

/// Whether `read`, of the document `waiting` leaves, follows another move
/// that outranks it: a replacement the recovery key signed, or any that
/// waits for no yes where `waiting` needed one.
pub(crate) fn outranked(waiting: &FleetMove, read: &FleetRead) -> bool {
    let needed_yes = (waiting.replacement.as_ref()).is_some_and(|change| change.needs_yes());
    let settled = (read.view.replacing.as_ref()).is_some_and(|other| !other.needs_yes());
    (follows_recovery_replacement(read) || (needed_yes && settled))
        && read
            .view
            .successor
            .as_ref()
            .is_some_and(|successor| !successor.names(&waiting.fleet_key, &waiting.doc.0))
}

/// Whether the account moved on, by `read`, without `unfinished`, a move of
/// this device's cut short: for a removal, to any other successor; for a
/// replacement of the account's keys, by another as high
/// ([`FleetView::moved_on_past`]), as when it was planned.
pub(crate) fn overtaken(unfinished: &FleetMove, read: &FleetRead) -> bool {
    let (key, doc) = (&unfinished.fleet_key, &unfinished.doc.0);
    match &unfinished.replacement {
        Some(replacement) => read.view.moved_on_past(replacement.rank(), key, doc),
        None => (read.view.successor.as_ref()).is_some_and(|successor| !successor.names(key, doc)),
    }
}

/// What a cut-short move was planned with, so only asking again for the
/// very same move finishes it: the same devices removed under the same
/// authority, and the same vaults re-keyed (with the same members), kept
/// and written off. Ids and public keys only: the account keys are checked
/// against the account as named before anything is made, and a call that
/// finishes a move writes the records its first call planned, so the
/// secrets it was asked with again (the new account keys, the vault key,
/// the vaults' tickets, keyfile keys and new passwords) aren't used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MoveKey {
    kind: MoveKind,
    rekeyed: BTreeMap<FleetVaultId, BTreeSet<FleetDeviceId>>,
    written_off: BTreeSet<FleetVaultId>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum MoveKind {
    /// Removing this device.
    Remove(FleetDeviceId),
    /// Replacing the account's keys with ones of this identity, keeping
    /// these devices, with the recovery key or without.
    LostOrStolen {
        identity: Box<[u8; SIGNING_PUBLIC_KEY_BYTES]>,
        survivors: BTreeSet<FleetDeviceId>,
        with_recovery: bool,
    },
}

impl Asked {
    pub(crate) fn key(&self) -> MoveKey {
        let kind = match self {
            Self::Remove(request) => MoveKind::Remove(request.removed),
            Self::LostOrStolen(request) => MoveKind::LostOrStolen {
                identity: Box::new(request.new_account.identity_public_key()),
                survivors: request.survivors.iter().copied().collect(),
                with_recovery: request.by.recovery_key(),
            },
        };
        MoveKey {
            kind,
            rekeyed: self
                .rekeyed()
                .iter()
                .map(|vault| (vault.vault_id, vault.members.iter().copied().collect()))
                .collect(),
            written_off: self.written_off().iter().copied().collect(),
        }
    }

    /// The enrolment this device (`me`) runs the move as. A removal takes
    /// it from the read, so the device must be current there. Lost or
    /// Stolen takes it as this device stored it, never from the read: the
    /// old identity key can make the read's clash. It must be this
    /// device's.
    pub(crate) fn mover(
        &self,
        old: &FleetRead,
        me: FleetDeviceId,
    ) -> Result<DeviceEnrolment, RemoveDeviceError> {
        match self {
            Self::Remove(_) => old
                .view
                .devices
                .iter()
                .find(|device| device.enrolment.device_id() == me)
                .map(|device| device.enrolment.clone())
                .ok_or(RemovalRefused::RemoverNotCurrent.into()),
            Self::LostOrStolen(request) if request.my_enrolment.device_id() == me => {
                Ok(request.my_enrolment.clone())
            }
            Self::LostOrStolen(_) => Err(VerbError::NotEnrolled.into()),
        }
    }

    /// The account keys the client gave: the account's as it stands.
    pub(crate) fn account(&self) -> &AccountKeys {
        match self {
            Self::Remove(request) => &request.account,
            Self::LostOrStolen(request) => &request.account,
        }
    }

    fn written_off(&self) -> &[FleetVaultId] {
        match self {
            Self::Remove(request) => &request.written_off,
            Self::LostOrStolen(_) => &[],
        }
    }

    /// The move a read to run this one from is for.
    pub(crate) fn removal_set(&self) -> RemovalSet<'_> {
        match self {
            Self::Remove(request) => RemovalSet::Device(request.removed),
            Self::LostOrStolen(request) => RemovalSet::Keeping(
                &request.survivors,
                AuthorId(request.my_enrolment.author_id()),
            ),
        }
    }

    pub(crate) fn rekeyed(&self) -> &[RekeyedVaultInput] {
        match self {
            Self::Remove(request) => &request.rekeyed,
            Self::LostOrStolen(request) => &request.rekeyed,
        }
    }
}

/// Why a removal didn't finish.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RemoveDeviceError {
    /// The removal can't run as asked; this call wrote nothing to the old
    /// document.
    #[error(transparent)]
    Refused(#[from] RemovalRefused),
    /// This vault would be re-keyed with the password it opens with here,
    /// which isn't known to be the account's current one: open it if it is
    /// shut, then ask [`crate::SyncService::current_password`] and settle
    /// what it says, or give the vault a new password. Nothing was written. Lost or Stolen never waits for this.
    #[error("a vault's password here isn't known to be the account's current one")]
    PasswordDiffers(FleetVaultId),
    /// The verb failed; ask again. Once the new document is written, asking
    /// again to remove the same device writes the same old document's
    /// records again, unless newer records have overtaken the removal.
    #[error(transparent)]
    Verb(#[from] VerbError),
}

/// A move made, to hand the client once the old document has what it
/// needs.
#[derive(Debug, Clone)]
pub(crate) struct Moved {
    pub(crate) moved: FleetMove,
    /// This device's last sequence in the new document.
    pub(crate) last_sequence: Option<u64>,
}

/// A move followed: the move, and the account's tombstones the new
/// document has that the old one lacks (a removal stopped after its
/// successor but before its tombstone), for this device to copy into the
/// old document. An account-signed record counts whoever writes it.
pub(crate) struct Followed {
    pub(crate) moved: Moved,
    pub(crate) tombstones: Vec<AccountRecord>,
}

/// A removal with the new document written: what remains is to write the
/// old document's records.
#[derive(Debug, Clone)]
pub(crate) struct NewDocWritten {
    pub(crate) asked: MoveKey,
    pub(crate) old_doc: Vec<AccountRecord>,
    pub(crate) moved: Moved,
    /// The re-keyed vaults' new documents, which go where the new fleet
    /// document goes: only it names them.
    pub(crate) vault_docs: Vec<DocId>,
    /// What must still stand as the old document's records are written.
    /// None for Lost or Stolen, or once another device may be following.
    pub(crate) planned_from: Option<PlannedFrom>,
    /// Whether writing those records was tried, so that some may have
    /// landed.
    pub(crate) tried: bool,
}

impl NewDocWritten {
    /// The documents only this removal names: its new fleet document and
    /// its re-keyed vaults' new documents.
    pub(crate) fn docs(&self) -> impl Iterator<Item = DocId> + '_ {
        std::iter::once(self.moved.moved.doc).chain(self.vault_docs.iter().copied())
    }
}

/// What a move's writes and reads run with.
pub(crate) struct Ctx<T> {
    pub(crate) transport: Arc<T>,
    pub(crate) device: Arc<DeviceSyncKeys>,
    pub(crate) clock: Arc<dyn Clock>,
    pub(crate) tunables: Tunables,
}

impl<T: Transport> Ctx<T> {
    /// Seals `records` in order as this device's under `config`, at the
    /// sequences after `last`, and writes each: the last sequence used.
    ///
    /// A new document's sequences aren't on disk before they are written:
    /// they come from the clock, and the move hands the last one to the
    /// state file, so a later write there goes on from it.
    async fn write(
        &self,
        config: &AccountConfig,
        records: &[AccountRecord],
        mut last: Option<u64>,
    ) -> Result<Option<u64>, VerbError> {
        for record in records {
            let sequence =
                fleet::next(last, self.clock.now_micros()).ok_or(VerbError::SequenceExhausted)?;
            let sealed = fleet::seal(config, &self.device, sequence, record)?;
            fleet::put(
                Arc::clone(&self.transport),
                config.doc,
                sealed,
                self.tunables.transport_call_timeout,
            )
            .await?;
            last = Some(sequence);
        }
        Ok(last)
    }

    /// Reads `config`'s document, with nothing kept, until a complete read
    /// says it is `ready`, trying again until the follow deadline:
    /// [`VerbError::FleetUnread`] if it never does.
    async fn read_until(
        &self,
        config: &AccountConfig,
        known: &BTreeSet<AuthorId>,
        ready: impl Fn(&FleetRead) -> bool,
    ) -> Result<FleetRead, VerbError> {
        let deadline = tokio::time::Instant::now() + self.tunables.fleet_follow_deadline;
        let mut fetching = Fetching::default();
        let verified = Arc::default();
        loop {
            let input = ReadInput {
                config: config.clone(),
                kept: Vec::new(),
                known: known.clone(),
                knows_roster: true,
                // Every writer this waits for.
                first: known.clone(),
                fetching: std::mem::take(&mut fetching),
                patience: self.tunables.fleet_fetch_patience,
                call_timeout: self.tunables.transport_call_timeout,
                deadline: self.tunables.fleet_read_deadline,
                allowances: fleet::Allowances {
                    writer: self.tunables.fleet_writer_allowance,
                    others: self.tunables.fleet_others_allowance,
                },
                verified: Arc::clone(&verified),
            };
            match fleet::read(Arc::clone(&self.transport), input).await {
                Ok(outcome) => {
                    if !outcome.incomplete() && !outcome.overflowed.any() && ready(&outcome.read) {
                        return Ok(outcome.read);
                    }
                    fetching = outcome.fetching;
                }
                Err(ReadFailure::Transport(TransportError::NodeLost)) => {
                    return Err(VerbError::Transport(TransportError::NodeLost));
                }
                Err(_) => {}
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(VerbError::FleetUnread);
            }
            tokio::time::sleep(self.tunables.fleet_read_interval).await;
        }
    }
}

/// The writers a new document is read under first: the old document's
/// current devices', and this node's.
fn known_writers<T: Transport>(ctx: &Ctx<T>, old: &FleetRead) -> BTreeSet<AuthorId> {
    old.view
        .devices
        .iter()
        .map(|device| AuthorId(device.enrolment.author_id()))
        .chain(std::iter::once(ctx.transport.author_id()))
        .collect()
}

/// The epoch keys-account counts the account's first document as, which no
/// move led to.
const FIRST_DOCUMENT_EPOCH: u64 = 0;

/// The epoch keys-account takes this device to have accepted for the
/// document read as `view`: that of the move it took up to get there or, if
/// it took none up, the document's own. A device paired after a move joined
/// the account at that document, so there is no earlier one to hold it to.
pub(crate) fn epoch_at(view: &FleetView, accepted: Option<u64>) -> u64 {
    accepted.or(view.epoch).unwrap_or(FIRST_DOCUMENT_EPOCH)
}

/// A removal from the old document, as read.
pub(crate) struct Removing {
    /// The latest read of the old document that missed nothing the move
    /// waits for, and the account as named for it.
    pub(crate) old: Arc<FleetRead>,
    pub(crate) old_config: AccountConfig,
    pub(crate) accepted_epoch: Option<u64>,
    /// This device's enrolment: in that read for a removal, as it stored
    /// it under Lost or Stolen.
    pub(crate) me: DeviceEnrolment,
    pub(crate) request: Asked,
    /// Where this device holds each vault it re-keys: what it proves each
    /// move from. Under Lost or Stolen, those of `request`'s it holds.
    pub(crate) rekey_from: Vec<RekeyFrom>,
    /// What has to stand still for it to finish, for a removal.
    pub(crate) planned_from: Option<PlannedFrom>,
}

/// What a removal was planned from. In memory only.
#[derive(Debug, Clone)]
pub(crate) struct PlannedFrom {
    /// The old document, and what the read of it was made from.
    pub(crate) doc: DocId,
    pub(crate) listing: Arc<Listing>,
    /// The writers whose newer entries don't count.
    pub(crate) but: BTreeSet<AuthorId>,
}

impl PlannedFrom {
    /// For a removal of `set` from `doc`, planned from `old`, which was made
    /// from `listing`. A removal re-keys vaults from where the read says
    /// they are, so one that newer records have overtaken would strand
    /// whoever wrote them. Lost or Stolen doesn't list again to find out:
    /// None. (It still waits, [`VerbError::FleetUnread`], on a read that
    /// missed an entry of a device it keeps, as one under way while that
    /// entry is replaced can.)
    pub(crate) fn of(
        set: RemovalSet,
        old: &FleetRead,
        doc: DocId,
        listing: Arc<Listing>,
    ) -> Option<Self> {
        match set.may_miss(old) {
            MayMiss::Only(but) => Some(Self { doc, listing, but }),
            MayMiss::Nothing | MayMiss::AllBut(_) | MayMiss::Anything => None,
        }
    }

    /// Refuses the removal ([`VerbError::FleetUnread`], ask again) if newer
    /// records have overtaken the read. The removed device's own don't
    /// count, so what it writes as itself doesn't put its removal off. What
    /// it writes under an author the account doesn't know still does, as an
    /// entry nobody serves would.
    pub(crate) async fn refuse_overtaken<T: Transport>(
        &self,
        transport: &Arc<T>,
        call_timeout: Duration,
    ) -> Result<(), VerbError> {
        let stands = self
            .listing
            .still_stands(transport, self.doc, &self.but, call_timeout)
            .await
            .map_err(VerbError::Transport)?;
        if stands {
            Ok(())
        } else {
            Err(VerbError::FleetUnread)
        }
    }
}

/// Where this device holds a vault a move re-keys: the access to the
/// document and what the vault opens with there. Its keyfile key proves the
/// move, with the document's secret, to the vault's other holders there, and
/// its password goes with the vault.
pub(crate) struct RekeyFrom {
    pub(crate) vault_id: FleetVaultId,
    pub(crate) access: WriteAccess,
    pub(crate) factors: HeldFactors,
}

/// What a planned move writes: the new document's epoch, and the records
/// for each document.
struct MovePlan {
    epoch: u64,
    /// The replacement of the account's keys, under Lost or Stolen.
    replacement: Option<Arc<AccountReplacement>>,
    old_doc: Vec<AccountRecord>,
    new_doc: Vec<AccountRecord>,
    /// The backup key under a new recovery code.
    new_backup_key: Option<Arc<BackupKeyBinding>>,
    /// The vaults it leaves out, under Lost or Stolen.
    left_out: Vec<LeftOutVault>,
}

impl From<LostOrStolenPlan> for MovePlan {
    fn from(plan: LostOrStolenPlan) -> Self {
        Self {
            epoch: plan.epoch,
            replacement: Some(Arc::new(plan.replacement)),
            old_doc: plan.old_doc,
            new_doc: plan.new_doc,
            new_backup_key: plan.new_backup_key.map(Arc::new),
            left_out: plan.left_out,
        }
    }
}

/// A move planned: the new fleet document, the plan, the new key and the
/// re-keyed vaults' new documents.
struct Planned {
    doc: DocId,
    plan: MovePlan,
    key: FleetKey,
    vault_docs: Vec<DocId>,
}

/// Makes the new fleet document and each re-keyed vault's, and plans the
/// removal into them. A refused plan leaves nothing behind: the new
/// documents go.
async fn plan<T: Transport>(
    ctx: &Ctx<T>,
    removing: &Removing,
) -> Result<Planned, RemoveDeviceError> {
    let Removing {
        request,
        rekey_from,
        ..
    } = removing;
    let timeout = ctx.tunables.transport_call_timeout;
    let new_doc = within(timeout, ctx.transport.create_doc()).await?;
    let rekeying: Vec<(&RekeyedVaultInput, &RekeyFrom)> = rekey_from
        .iter()
        .filter_map(|from| {
            let vault = request
                .rekeyed()
                .iter()
                .find(|vault| vault.vault_id == from.vault_id)?;
            Some((vault, from))
        })
        .collect();
    let mut vault_docs = Vec::with_capacity(rekeying.len());
    let planned = async {
        let ticket = Zeroizing::new(
            within(timeout, ctx.transport.share_ticket(new_doc))
                .await?
                .into_bytes(),
        );
        // Never the old key, which the removed device holds: it is made
        // here, fresh.
        let new_key = FleetKey::generate().map_err(|_| VerbError::Unsealable)?;
        let mut tickets = Vec::with_capacity(rekeying.len());
        for _ in &rekeying {
            let doc = within(timeout, ctx.transport.create_doc()).await?;
            vault_docs.push(doc);
            let ticket = within(timeout, ctx.transport.share_ticket(doc)).await?;
            tickets.push(Zeroizing::new(ticket.into_bytes()));
        }
        let factors = rekeying
            .iter()
            .map(|(vault, _)| {
                Ok(VaultFactors {
                    keyfile_key: vault.keyfile_key.clone(),
                    password_key: PasswordKey::mint().map_err(|_| VerbError::Unsealable)?,
                })
            })
            .collect::<Result<Vec<_>, VerbError>>()?;
        let rekeyed: Vec<RekeyedVault<'_>> = rekeying
            .iter()
            .zip(&factors)
            .zip(&vault_docs)
            .zip(&tickets)
            .map(|((((vault, from), factors), doc), ticket)| RekeyedVault {
                vault_id: vault.vault_id,
                doc_id: doc.0,
                ticket,
                factors,
                password: (vault.new_password.as_ref()).unwrap_or(&from.factors.password),
                members: vault.members.clone(),
                from: MovedFrom {
                    access: &from.access,
                    keyfile_key: &from.factors.keyfile_key,
                },
            })
            .collect();
        let new_fleet = NewFleet {
            key: &new_key,
            doc_id: new_doc.0,
            ticket: &ticket,
        };
        let write_access = |ticket: &[u8]| ctx.transport.write_access(ticket);
        let plan = plan_asked(removing, &new_fleet, &rekeyed, write_access)?;
        within_one_writer(&plan.new_doc)?;
        Ok::<_, RemoveDeviceError>((plan, new_key))
    }
    .await;
    match planned {
        Ok((plan, key)) => {
            // One made for a vault the plan leaves out is named nowhere.
            let left_out = |vault_id| plan.left_out.iter().any(|v| v.vault_id == vault_id);
            let (unused, vault_docs): (Vec<_>, Vec<_>) = rekeying
                .iter()
                .map(|(vault, _)| vault.vault_id)
                .zip(vault_docs)
                .partition(|(vault_id, _)| left_out(*vault_id));
            drop_docs(ctx, unused.into_iter().map(|(_, doc)| doc)).await;
            Ok(Planned {
                doc: new_doc,
                plan,
                key,
                vault_docs: vault_docs.into_iter().map(|(_, doc)| doc).collect(),
            })
        }
        Err(error) => {
            // Nobody has their tickets: they can go.
            drop_docs(ctx, std::iter::once(new_doc).chain(vault_docs)).await;
            Err(error)
        }
    }
}

/// Entries a move leaves free under one writer's cap in its new document,
/// one for each vault an account supports. Once the move is named, the
/// device that ran it takes part in each vault it holds. What it had written
/// of its part comes with the move, so that adds entries only for a vault it
/// had yet to take part in: its holding, its own secrets and the password. A
/// move that filled the cap exactly would overflow it then, and no device
/// would read the account in full again. With its part taken in every vault, the
/// device that writes the most in an account of 16 devices and 50 vaults leaves
/// about 70 entries free. Past removals take none of them: a move carries
/// nothing of a device an earlier one removed.
pub(crate) const MOVE_HEADROOM_ENTRIES: usize = keys_account::fleet::MAX_ACCOUNT_VAULTS;

/// Refuses what this device would write to a move's new document if it
/// leaves less than [`MOVE_HEADROOM_ENTRIES`] free of what a reader takes
/// from one writer ([`fleet::MAX_ENTRIES_PER_KNOWN_WRITER`]): past it no
/// device would read the account in full again, and no later move could
/// run.
fn within_one_writer<'r>(
    records: impl IntoIterator<Item = &'r AccountRecord>,
) -> Result<(), RemovalRefused> {
    let entries: BTreeSet<Vec<u8>> = records.into_iter().map(AccountRecord::slot).collect();
    if entries.len() + MOVE_HEADROOM_ENTRIES > fleet::MAX_ENTRIES_PER_KNOWN_WRITER {
        return Err(RemovalRefused::TooLarge);
    }
    Ok(())
}

/// Plans the move `removing` asks for into the new fleet document
/// `new_fleet`, re-keying `rekeyed`.
fn plan_asked(
    removing: &Removing,
    new_fleet: &NewFleet<'_>,
    rekeyed: &[RekeyedVault<'_>],
    write_access: impl Fn(&[u8]) -> Option<WriteAccess>,
) -> Result<MovePlan, RemovalRefused> {
    let Removing {
        old,
        accepted_epoch,
        me,
        request,
        ..
    } = removing;
    Ok(match request {
        Asked::Remove(request) => {
            let plan = plan_removal(
                &old.view,
                epoch_at(&old.view, *accepted_epoch),
                &request.removed,
                &Remover {
                    account: &request.account,
                    enrolment: me,
                },
                new_fleet,
                rekeyed,
                &request.written_off,
                write_access,
            )?;
            MovePlan {
                epoch: plan.epoch,
                replacement: None,
                old_doc: plan.old_doc,
                new_doc: plan.new_doc,
                new_backup_key: None,
                left_out: Vec::new(),
            }
        }
        Asked::LostOrStolen(request) => {
            let remover = Remover {
                account: &request.account,
                enrolment: me,
            };
            let ordinary = |recovery| NewAccount {
                keys: &request.new_account,
                recovery,
            };
            let replacing = match &request.by {
                KeysReplacedBy::AccountKeys => ordinary(None),
                KeysReplacedBy::Code(code) => ordinary(Some(code.authority())),
                KeysReplacedBy::NewCode { old: old_code, new } => {
                    let plan = plan_recovery_change(
                        &old.view,
                        &remover,
                        &NewRecovery {
                            keys: &request.new_account,
                            new_code: new,
                            old_code: old_code.as_deref(),
                        },
                        &request.survivors,
                        new_fleet,
                        rekeyed,
                        write_access,
                    )?;
                    return Ok(plan.into());
                }
            };
            plan_lost_or_stolen(
                &old.view,
                &remover,
                &replacing,
                &request.survivors,
                new_fleet,
                rekeyed,
                write_access,
            )?
            .into()
        }
    })
}

/// Drops new documents a move made, which nobody else holds the tickets of.
async fn drop_docs<T: Transport>(ctx: &Ctx<T>, docs: impl Iterator<Item = DocId>) {
    let timeout = ctx.tunables.transport_call_timeout;
    for doc in docs {
        let _ = within(timeout, ctx.transport.drop_doc(doc)).await;
    }
}

/// Plans the removal, makes the new document and writes it whole, with
/// this device's own word in it: what remains is the old document's
/// records. A refused plan writes nothing; a removal that fails before
/// returning lets the new document go (nobody else holds its ticket).
pub(crate) async fn write_new_doc<T: Transport>(
    ctx: &Ctx<T>,
    removing: Removing,
) -> Result<NewDocWritten, RemoveDeviceError> {
    let planned = plan(ctx, &removing).await?;
    let (doc, vault_docs) = (planned.doc, planned.vault_docs.clone());
    let written = fill_new_doc(ctx, removing, planned).await;
    if written.is_err() {
        drop_docs(ctx, std::iter::once(doc).chain(vault_docs)).await;
    }
    written
}

/// Writes the planned removal's new document, then this device's own word
/// into it.
async fn fill_new_doc<T: Transport>(
    ctx: &Ctx<T>,
    removing: Removing,
    planned: Planned,
) -> Result<NewDocWritten, RemoveDeviceError> {
    let Removing {
        old,
        old_config,
        me,
        request,
        planned_from,
        ..
    } = removing;
    let Planned {
        doc: new_doc,
        plan,
        key: new_key,
        vault_docs,
    } = planned;
    let config = moved_config(&old_config, plan.replacement.as_deref(), new_key, new_doc);
    let last = ctx.write(&config, &plan.new_doc, None).await?;
    let known = known_writers(ctx, &old);
    let new = ctx
        .read_until(&config, &known, |read| read.view.epoch == Some(plan.epoch))
        .await?;
    let carried = carry_over(&old.view, &new.view, &me);
    // The new document is named nowhere yet, so refused here it is dropped
    // unread.
    within_one_writer(plan.new_doc.iter().chain(&carried))?;
    let last = ctx.write(&config, &carried, last).await?;
    Ok(NewDocWritten {
        asked: request.key(),
        old_doc: plan.old_doc,
        moved: Moved {
            moved: FleetMove {
                doc: new_doc,
                fleet_key: config.fleet_key,
                epoch: plan.epoch,
                replacement: plan.replacement,
                new_backup_key: plan.new_backup_key,
            },
            last_sequence: last,
        },
        vault_docs,
        planned_from: planned_from.clone(),
        tried: false,
    })
}

/// Follows a successor this device opened in `old`, read as `old_config`
/// names the account: joins the new document, reads it until it is at the
/// successor's epoch with this device current there (and the new recovery
/// code's backup key is there, if it follows to one), and writes this
/// device's own word into it (`me`, its enrolment).
pub(crate) async fn follow<T: Transport>(
    ctx: &Ctx<T>,
    old: &FleetRead,
    old_config: &AccountConfig,
    followed: FollowedSuccessor,
    me: &DeviceEnrolment,
) -> Result<Followed, VerbError> {
    let FollowedSuccessor {
        epoch,
        doc_id,
        key,
        ticket,
        replacement,
    } = followed;
    let ticket = String::from_utf8(ticket.to_vec())
        .map_err(|_| VerbError::Transport(TransportError::InvalidTicket))?;
    let doc = within(
        ctx.tunables.transport_call_timeout,
        ctx.transport.join_doc(ticket, Vec::new()),
    )
    .await?;
    if doc.0 != doc_id {
        return Err(VerbError::Transport(TransportError::InvalidTicket));
    }
    let config = moved_config(old_config, replacement.as_deref(), key, doc);
    let new_code = replacement
        .as_ref()
        .is_some_and(|replacement| replacement.new_recovery().is_some());
    let me_id = me.device_id();
    let known = known_writers(ctx, old);
    let new = ctx
        .read_until(&config, &known, |read| {
            read.view.epoch == Some(epoch)
                && read
                    .view
                    .devices
                    .iter()
                    .any(|device| device.enrolment.device_id() == me_id)
                && (!new_code || read.view.backup_key().is_some())
        })
        .await?;
    let new_backup_key = new
        .view
        .backup_key()
        .filter(|_| new_code)
        .map(|key| Arc::new(key.clone()));
    // Of this device's word, only what is newer than its own copy here is
    // carried (see `carry_over`), so following again never buries what it
    // has said here since. Its writes here go above what it has written
    // here already.
    let floor = new.last_sequences.get(&me_id).copied();
    let carried = carry_over(&old.view, &new.view, me);
    let last = ctx.write(&config, &carried, floor).await?;
    // Under a new identity key the new document's tombstones don't count in
    // the old one, which the old key anchors.
    let tombstones = if replacement.is_some() {
        Vec::new()
    } else {
        new.view
            .account_records
            .iter()
            .filter(|record| {
                matches!(record, AccountRecord::Tombstone(tombstone)
                    if !old.view.is_removed(&tombstone.device_id()))
            })
            .cloned()
            .collect()
    };
    Ok(Followed {
        moved: Moved {
            moved: FleetMove {
                doc,
                fleet_key: config.fleet_key,
                epoch,
                replacement: replacement.map(Arc::from),
                new_backup_key,
            },
            last_sequence: last,
        },
        tombstones,
    })
}

/// A transport call, bounded.
async fn within<R>(
    timeout: std::time::Duration,
    call: impl Future<Output = Result<R, TransportError>>,
) -> Result<R, VerbError> {
    tokio::time::timeout(timeout, call)
        .await
        .unwrap_or(Err(TransportError::Failed))
        .map_err(VerbError::Transport)
}

#[cfg(test)]
mod headroom_tests {
    use keys_account::fleet::Setting;

    use super::*;

    /// `count` records, each in a slot of its own.
    fn records(count: usize) -> Vec<AccountRecord> {
        (0..count)
            .map(|n| {
                AccountRecord::Setting(Setting {
                    name: format!("s{n}"),
                    value: Vec::new(),
                })
            })
            .collect()
    }

    /// A move may fill one writer's cap only up to the room it keeps for
    /// taking part after; records sharing a slot count once.
    #[test]
    fn a_move_keeps_its_headroom_under_one_writer_s_cap() {
        let most = fleet::MAX_ENTRIES_PER_KNOWN_WRITER - MOVE_HEADROOM_ENTRIES;
        assert_eq!(within_one_writer(&records(most)), Ok(()));
        assert_eq!(
            within_one_writer(&records(most + 1)),
            Err(RemovalRefused::TooLarge)
        );
        let mut twice = records(most);
        twice.extend(records(most));
        assert_eq!(within_one_writer(&twice), Ok(()));
    }
}
