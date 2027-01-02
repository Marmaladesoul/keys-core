//! Reading the fleet document: from its entries to what the account looks
//! like.
//!
//! A reader passes [`read_fleet`] every entry it fetched, and apart from
//! them the entries it kept from its last read ([`FleetRead::kept`]), and stores what
//! comes back as kept for next time. Keeping them is what stops the document
//! going back: an entry overwritten with an older one, or a vault's epoch
//! record overwritten with an older epoch's, changes nothing for a reader
//! that already has the newer.
//!
//! An entry counts when all of these hold:
//! - it opens under the fleet key, for this document and its own entry key;
//! - inside is a fleet record statement, signed for this document and entry
//!   key, and a record in its canonical form, in its own slot;
//! - if the account identity key makes it (an enrolment, a tombstone, a
//!   vault epoch), that signature verifies; it then counts whoever wrote it,
//!   since the account's signature is what makes it, and a device can copy
//!   it;
//! - otherwise, its signer is a current device (enrolled, not removed) and
//!   the entry sits under that device's own author.
//!
//! Then the rules:
//! - **A tombstone outranks** every enrolment of its device: a removed
//!   device is not in the roster, and nothing it signs counts.
//! - **Enrolments that clash** (two different current devices' sharing a
//!   device, endpoint or author id; a removed device's takes no part) are
//!   both refused, so an author
//!   always names one device and the roster never has to guess; unless the
//!   reader kept one of them from its last read, which then stays and only
//!   the other is refused, so the first enrolment of an id a reader accepted
//!   is the one it keeps, however the copies it read are overwritten.
//! - **Per signer and slot, the newest statement** (highest sequence) is the
//!   one that counts. The account's own records are the exception: any copy
//!   of one carries the same record, so a reader keeps one per slot,
//!   however many signers have copied it.
//! - **An enrolment is never re-made.** Enrolments carry no sequence, so a
//!   second enrolment of a device, endpoint or author id clashes with the
//!   first while both devices are current: a reader that kept the first
//!   refuses the second, and anyone with the fleet key can put the first
//!   back for one that didn't. A removed device's enrolment takes no part in
//!   clashes. Two enrolments of one device id that nothing kept settles go
//!   to the least entry, as the slot's kept copy (both carry keys the device
//!   itself signed). To enrol a device again, remove it and enrol it with a
//!   new signing key, endpoint and author.
//! - **Epochs only go up:** a vault is at the highest epoch any valid record
//!   gives it, and the entry carrying it is always kept. Two records at the
//!   same epoch and document that differ only in their move proof are told
//!   apart by entry alone, so a proofless twin of a re-key's epoch can leave
//!   members refusing the move as unproven; only the account identity key
//!   signs either, and it can already stall a take-up with a higher epoch.
//! - **The latest wins** where any device may set a record: a device's
//!   name, a vault's look, a setting, whether a device should sync a vault. Latest is the highest sequence, ties
//!   going to the higher signer id, so every reader agrees.
//! - What a device says about itself (when it was last seen, what it holds,
//!   the invites it issued or opened) counts only from that device. An
//!   issued invite also names that device's own endpoint, since that is
//!   where its knock is heard.
//!
//! And a vault's members' ([`super::secrets`]):
//! - **A member is a device with secrets at the vault's epoch**: a current
//!   device that some current device has written the vault's secrets for,
//!   at the highest epoch the vault has. Every writer's secrets for it are
//!   listed, so one writer's damaged envelope can't hide another's.
//! - **Secrets made moot aren't kept:** those at an epoch below the vault's,
//!   which can't open its current document, and those for a removed device.
//! - **A vault's password is the highest version that opens**
//!   ([`super::password`]), of those current devices wrote at the vault's
//!   epoch; those below it aren't kept.
//!
//! And the fleet document's successors' ([`super::successor`]):
//! - **A document's own epoch** is the epoch of the account's successor
//!   record that names it under its own fleet key; the account's first
//!   document, which none names, is epoch 0.
//! - **The successor** is the highest (by epoch, then check) of the
//!   account's successor records leaving this document, the same one on
//!   every reader that has them all; a device follows it only to a key and
//!   document it names, and
//!   only above every fleet epoch it has accepted, or if it replaces the
//!   account's keys
//!   ([`FleetView::open_successor`]).
//! - **A removed device's successor secrets aren't kept.**
//!
//! And the People index's ([`super::people`]):
//! - **A Person's state follows from their records**, in this order: a
//!   removal ends them for good; otherwise a pin that counts makes them
//!   connected, whatever else there is; otherwise a pin that doesn't makes
//!   them someone to verify again; otherwise a retirement ends them; otherwise an
//!   issued invite makes them awaiting verification if any endpoint opened
//!   one, invited if not; otherwise a received invite is "they invited". A
//!   name alone is no Person.
//! - **A pin and a link count while the device that made them is a current
//!   one.** Each such device's is kept, in a slot of its own; of those that
//!   don't count, a Person's latest pin and highest link are, while none
//!   that counts is there.
//! - **What a Person's state has made moot isn't kept:** a settled
//!   (pinned or retired) Person's invites, and the invite each pin came of.
//!   The pin and the retirement
//!   are, so the state can't go back. The name given with a settled invite
//!   goes with it: a pin's Person has an id, and so a name, of their own. An issued
//!   invite made moot this way is listed in [`PeopleIndex::spent_invites`],
//!   for its issuing device to retire from its invite book. Nothing of a
//!   removed Person is kept but the removal: their pin, name and invites
//!   go, and the link to the friendship's document with its key.
//! - **An end stays with the account for as long as it is needed.** A move to
//!   a new document takes the retirement of a Person along only while another
//!   device has an entry of its own about them here, and the removal of one
//!   while a device whose word it ends is in the account.
//! - **Of several links that count to a Person's friendship, the highest
//!   epoch does** ([`super::friendship_link`]).

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};

use keys_pairing::FleetKey;
use keys_pairing::backup::BackupKeyBinding;
use keys_pairing::fleet_key::ENTRY_KEY_BYTES;
use keys_pairing::hybrid::{KeyId, KeyRole};
use keys_pairing::keys::{
    PUBLIC_KEY_BYTES, RECOVERY_PUBLIC_KEY_BYTES, SIGNING_PUBLIC_KEY_BYTES, ed25519_half,
};

use keys_pairing::invite::{InviteId, InviteRecord};

use super::MAX_SEALED_BYTES;
use super::friendship_link::FriendshipLink;
use super::intent::DeviceSwitch;
use super::limits::ENTRIES_PER_PERSON;
use super::people::{IssuedInvite, PersonId, PersonPin, PersonRemoved, PersonSalt, ReceivedInvite};
use super::record::{
    DeviceId, DeviceInfo, FleetRecord, Holding, LeftDocument, RecordError, RekeyProof, VaultEpoch,
    VaultId, VaultLook,
};
use keys_pairing::vault_seal::{KEYFILE_KEY_BYTES, MoveKey, PasswordKey, VaultFactors};
use keys_pairing::{AccountPublicKeys, DeviceSyncKeys, DeviceVaultKey};
use zeroize::Zeroizing;

use super::password::{PasswordSlot, PasswordVersion, VaultPassword};
use super::replacement::{
    AccountReplacement, RecoveryChangeCharacters, RecoveryChangeId, ReplacementRank,
    SealedAccountKeys,
};
use super::secrets::{EpochBinding, EpochChecks, VaultSecrets};
use super::successor::{FleetSuccessor, SuccessorSecrets};
use crate::enrolment::DeviceEnrolment;
use crate::statement::{
    DOC_ID_BYTES, FleetKind, Placement, Statement, StatementError, StatementKind,
    UncheckedStatement,
};
use crate::ticket::WriteAccess;
use crate::vault_head::Roster;
use keys_pairing::fleet_key::SUCCESSOR_CHECK_BYTES;

/// An entry of the fleet document, as the document layer gives it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct FleetEntry {
    pub author: [u8; PUBLIC_KEY_BYTES],
    pub key: Vec<u8>,
    pub value: Vec<u8>,
}

/// Why an entry doesn't count.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum FleetRefused {
    /// Longer than any fleet value.
    #[error("too large to be a fleet record")]
    TooLarge,
    /// Doesn't open under the fleet key for this document and entry key: a
    /// stranger's, damaged, or moved from elsewhere.
    #[error("not sealed for this entry")]
    NotSealed,
    /// Opens, but isn't a device statement signed for this entry.
    #[error(transparent)]
    Statement(#[from] StatementError),
    /// A device statement, but not a fleet record.
    #[error("not a fleet record")]
    NotAFleetRecord,
    #[error(transparent)]
    Record(#[from] RecordError),
    /// A record under an entry key that isn't its slot's.
    #[error("not in its own slot")]
    Misplaced,
    /// An enrolment that clashes with another: both are refused, unless the
    /// reader kept the other, which then stays.
    #[error("clashes with another enrolment")]
    Clashing,
    /// An enrolment of a removed device, or a statement a removed device
    /// signed.
    #[error("the device was removed")]
    Removed,
    /// A device's word, not signed by a current device of the account under
    /// its own author.
    #[error("not written by a device of this account under its own author")]
    Unbound,
    /// A holding statement that lists its own signer as a peer.
    #[error("lists itself as a peer")]
    SelfPeer,
    /// An issued invite whose address isn't its writer's own endpoint: that
    /// device's invite book isn't where its knock goes.
    #[error("an invite issued from another endpoint")]
    ForeignInvite,
    /// A Person's pin or a friendship's link that the current device it
    /// names didn't make.
    #[error("not made by the device it names")]
    NotItsMaker,
    /// A replacement of the account's keys that neither its recovery key
    /// nor its identity key signed.
    #[error("a replacement the account didn't authorise")]
    ReplacementNotAuthorised,
}

/// An entry that doesn't count, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    pub author: [u8; PUBLIC_KEY_BYTES],
    pub key: Vec<u8>,
    pub reason: FleetRefused,
}

/// A device of the account as the fleet document has it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FleetDevice {
    pub enrolment: DeviceEnrolment,
    /// Its name, if any device has set one.
    pub name: Option<String>,
    /// What it last said about itself.
    pub info: Option<DeviceInfo>,
}

/// A vault in the account's index.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FleetVault {
    pub vault_id: VaultId,
    pub epoch: u64,
    /// The document the vault syncs through at that epoch.
    pub doc_id: [u8; DOC_ID_BYTES],
    /// What the epoch's keys must match, as the account signed it.
    pub checks: EpochChecks,
    /// The proofs of the move to that document from each of the last ones it
    /// left, the latest first, as the epoch carries them; none for the
    /// vault's first epoch.
    pub moved_from: Vec<RekeyProof>,
    pub look: Option<VaultLook>,
    /// What each current device says it holds, in ascending order of
    /// device id: its claim, so its epoch (number or document) may differ
    /// from the vault's (a device behind, or ahead of what this reader has
    /// seen). Its peers are
    /// only current devices; a peer that isn't one is left out.
    pub holdings: Vec<(DeviceId, Holding)>,
    /// The vault's members, in ascending order of device id.
    pub members: Vec<VaultMember>,
    /// Current devices some current device sealed the vault's secrets for
    /// above its epoch, and their sealers, each with the epoch (and its
    /// document) it was sealed
    /// at, in ascending order of device: the record of that epoch may not
    /// have reached this reader, so they may hold it.
    pub sealed_ahead: Vec<(DeviceId, EpochBinding)>,
    /// Current devices the account's carried members name for the vault's
    /// epoch, or above it, in ascending order: devices that were members
    /// before the account last moved to a new fleet document, and may not
    /// have sealed themselves the vault here yet.
    pub carried: Vec<DeviceId>,
    /// Whether each current device should sync the vault, for those any
    /// current device has said ([`super::SwitchIntent`]): the latest intent for
    /// it, with its writer, in ascending order of device id.
    pub switches: Vec<DeviceSwitch>,
    /// The vault's password at its current epoch, as current devices wrote
    /// it, each with its writer, in ascending order of device id. Any device
    /// can write one that doesn't open: [`Self::open_password`] picks.
    pub passwords: Vec<(DeviceId, VaultPassword)>,
}

/// A vault a read's entries name without its epoch record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnindexedVault {
    pub vault_id: VaultId,
    /// The devices that wrote those entries, ascending.
    pub written_by: Vec<DeviceId>,
    /// The current devices the entries say may hold it (sealed it, were
    /// sealed it, are carried for it, or say they hold its secrets),
    /// ascending.
    pub names: Vec<DeviceId>,
}

/// A vault's secrets for one device at its current epoch, opened from one
/// record ([`FleetVault::open_secrets`]). No `Debug`: all of it is secret.
pub struct OpenedSecrets {
    /// The vault document's ticket, giving write access to the epoch's
    /// document.
    pub ticket: Zeroizing<Vec<u8>>,
    /// The vault's keyfile key, and the key its password is sealed under.
    pub factors: VaultFactors,
}

/// A vault's current password, opened from its record
/// ([`FleetVault::open_password`]). No `Debug`: it is secret.
pub struct OpenedPassword {
    pub password: Zeroizing<Vec<u8>>,
    pub version: PasswordVersion,
}

/// Why a vault's keyfile key isn't taken for a device.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum KeyfileKeyRefused {
    /// Nothing sealed for the device at the vault's current epoch opens.
    #[error("no keyfile key sealed for this device opens")]
    NothingOpens,
}

impl FleetVault {
    /// Whether the account says the vault moved off `doc` to its epoch's
    /// document: the epoch names `doc` among those it left. Needs no key,
    /// so proves nothing about who moved it; enough only to stop publishing
    /// or sharing `doc`, which fails safe.
    #[must_use]
    pub fn claims_moved_from(&self, doc: &[u8; DOC_ID_BYTES]) -> bool {
        self.moved_from.iter().any(|proof| proof.claims_from(doc))
    }

    /// Whether the vault moved to its epoch's document from `held`, the
    /// document whose write access is given and whose epoch's keyfile key is
    /// `held_key`, on the word of somebody a holder there gave its move key:
    /// the epoch's proof from that document is made under that move key
    /// ([`RekeyProof::proves`]). What a device syncing on `held`, its copy
    /// under `held_key`, must see before acting on a move.
    ///
    /// Both belong to one document, so a device that has already changed its
    /// copy to a re-key's keyfile, but not joined that re-key's document yet,
    /// proves a later move with the keyfile it changed from, which its client
    /// keeps until the document is joined.
    #[must_use]
    pub fn move_proven_from(&self, held: &WriteAccess, held_key: &[u8; KEYFILE_KEY_BYTES]) -> bool {
        let move_key = MoveKey::of(held_key, &held.secret);
        self.moved_from
            .iter()
            .any(|proof| proof.claims_from(&held.doc_id) && self.proven_by(proof, &move_key))
    }

    /// Whether `proof` proves the vault's move to its epoch's document under
    /// `move_key`.
    fn proven_by(&self, proof: &RekeyProof, move_key: &MoveKey) -> bool {
        proof.proves(move_key, &self.binding(), &self.checks)
    }

    /// The vault's current password: of the records that open under the
    /// epoch's password key, `key`, the one of the highest version. `None` if
    /// none opens: they may not have reached this reader yet.
    #[must_use]
    pub fn open_password(&self, key: &PasswordKey) -> Option<OpenedPassword> {
        self.passwords
            .iter()
            .filter_map(|(writer, record)| {
                Some(OpenedPassword {
                    password: record.open(writer, key)?,
                    version: record.version(),
                })
            })
            .max_by_key(|opened| opened.version)
    }

    /// The devices whose own word has `current` too, its version and the
    /// password (a member can copy a version's number and id onto another
    /// password), under the epoch's password key, `key`, in ascending order
    /// of id.
    pub(super) fn has_password(
        &self,
        key: &PasswordKey,
        current: &OpenedPassword,
    ) -> Vec<DeviceId> {
        self.passwords
            .iter()
            .filter(|(by, record)| {
                let has = |password: Zeroizing<Vec<u8>>| *password == *current.password;
                record.version() == current.version && record.open(by, key).is_some_and(has)
            })
            .map(|(by, _)| *by)
            .collect()
    }

    /// The slot `writer`'s password record at the vault's epoch is in, if it
    /// has one there.
    pub(super) fn password_slot_of(&self, writer: &DeviceId) -> Option<PasswordSlot> {
        self.passwords
            .iter()
            .find(|(by, _)| by == writer)
            .map(|(_, record)| record.slot())
    }

    /// The secrets `device` sealed itself at the vault's epoch, if it did.
    #[must_use]
    pub fn sealed_by_itself(&self, device: &DeviceId) -> Option<&VaultSecrets> {
        let member = self.members.iter().find(|m| m.device_id == *device)?;
        let own = member.sealed.iter().find(|(sealer, _)| sealer == device);
        own.map(|(_, secrets)| secrets)
    }

    /// The documents the vault left, the latest first, each with the move
    /// key that proves the vault's next move to a device still on it, as
    /// sealed for this device, `me` with vault key `my_key`, at the current
    /// epoch by one of `devices`, the current devices. None if nothing
    /// sealed for it holds them (a vault never re-keyed, or a seal made by a
    /// device without them): the next re-key then proves its move from the
    /// vault's present document alone. Each key counts only as the one that
    /// made the epoch's own proof from its document, so one a device made up
    /// is dropped, with the rest of its record's.
    #[must_use]
    pub fn left_documents(
        &self,
        devices: &[FleetDevice],
        me: &DeviceId,
        my_key: &DeviceVaultKey,
    ) -> Vec<LeftDocument> {
        let binding = self.binding();
        self.sealed_for(devices, *me)
            .filter_map(|(sealer, secrets)| secrets.open_move_keys(me, my_key, sealer, &binding))
            .find(|keys| {
                keys.len() == self.moved_from.len()
                    && self
                        .moved_from
                        .iter()
                        .zip(keys)
                        .all(|(proof, key)| self.proven_by(proof, key))
            })
            .into_iter()
            .flatten()
            .zip(&self.moved_from)
            .map(|(move_key, proof)| LeftDocument {
                doc_id: proof.from_doc,
                move_key,
            })
            .collect()
    }

    /// Whether `keyfile_key` is the one the account committed to for the
    /// vault's current epoch.
    #[must_use]
    pub fn commits_to(&self, keyfile_key: &[u8; KEYFILE_KEY_BYTES]) -> bool {
        self.binding().commits_to(keyfile_key, &self.checks)
    }

    /// Whether `device` may hold this vault's secrets: it is one of the
    /// [`holders`](Self::holders) at the vault's epoch, or was sealed them
    /// above it. What removing it re-keys.
    #[must_use]
    pub fn may_hold(&self, device: &DeviceId) -> bool {
        self.holders().contains(device)
            || self.sealed_ahead.iter().any(|(ahead, _)| ahead == device)
    }

    /// The current devices that may hold this vault's secrets at its epoch:
    /// its members, the devices that sealed them theirs (a sealer knows what
    /// it sealed), the devices that say they hold the secrets, and the
    /// account's carried members.
    ///
    /// Each of those rests on a record its own device could replace, so a
    /// device that means to keep a vault can drop out of this set before it
    /// is removed; see the crate's known security limitations.
    #[must_use]
    pub fn holders(&self) -> BTreeSet<DeviceId> {
        let mut holders = self.held_by(|_| true);
        holders.extend(self.carried.iter().copied());
        holders
    }

    /// The current devices that may hold this vault's secrets at its epoch
    /// by devices' own records alone: its members sealed them by a device
    /// `counts`, those sealers, and the devices that say they hold the
    /// secrets. The account's carried members, which only the account
    /// identity key signs, aren't among them.
    #[must_use]
    pub fn held_by(&self, counts: impl Fn(&DeviceId) -> bool) -> BTreeSet<DeviceId> {
        let mut holders = BTreeSet::new();
        for member in &self.members {
            let sealers: Vec<DeviceId> = member
                .sealed
                .iter()
                .map(|(sealer, _)| *sealer)
                .filter(|sealer| counts(sealer))
                .collect();
            if !sealers.is_empty() {
                holders.insert(member.device_id);
            }
            holders.extend(sealers);
        }
        holders.extend(
            self.holdings
                .iter()
                .filter(|(_, holding)| {
                    holding.has_secrets
                        && holding.epoch == self.epoch
                        && holding.doc_id == self.doc_id
                })
                .map(|(holder, _)| *holder),
        );
        holders
    }

    /// Where `device` stands as a member, from what it says it holds, or
    /// `None` if it isn't a member.
    #[must_use]
    pub fn member_state(&self, device: &DeviceId) -> Option<MemberState> {
        self.members
            .iter()
            .find(|member| member.device_id == *device)
            .map(|member| self.state_of(member))
    }

    /// What this vault's secrets bind it to at its current epoch.
    #[must_use]
    pub fn binding(&self) -> EpochBinding {
        EpochBinding {
            vault_id: self.vault_id,
            doc_id: self.doc_id,
            epoch: self.epoch,
        }
    }

    /// The vault document's ticket for this device, `me`, at the vault's
    /// current epoch: the first that opens, from any of its sealers (in
    /// `devices`, the current devices), and gives write access to the
    /// epoch's document, as `write_access` reads a ticket (the document it
    /// gives write access to, if any). Any current device can seal a ticket
    /// that opens, so only one for the document the account signed for this
    /// epoch is taken; two sealers' tickets for it may differ in the peers
    /// they name. `None` if this device isn't a member or no such ticket
    /// opens.
    #[must_use]
    pub fn open_ticket(
        &self,
        devices: &[FleetDevice],
        me: &DeviceSyncKeys,
        write_access: impl Fn(&[u8]) -> Option<WriteAccess>,
    ) -> Option<Zeroizing<Vec<u8>>> {
        let binding = self.binding();
        self.sealed_for(devices, me.device_id())
            .filter_map(|(sealer, secrets)| secrets.open_ticket(me, sealer, &binding))
            .find(|ticket| self.access(ticket, &write_access).is_some())
    }

    /// The vault's keyfile key for this device, `me` with vault key
    /// `my_key`, at the vault's current epoch, from its sealers (in
    /// `devices`, the current devices). Only a key the account committed to
    /// for the epoch counts: one that doesn't match is dropped before any
    /// comparison, so a key planted by a device whose sync keys leaked is
    /// never taken. Every key that counts is the one the commitment names,
    /// so any of them is the vault's.
    ///
    /// # Errors
    ///
    /// [`KeyfileKeyRefused::NothingOpens`] if this device isn't a member or
    /// nothing opens.
    pub fn open_keyfile_key(
        &self,
        devices: &[FleetDevice],
        me: &DeviceId,
        my_key: &DeviceVaultKey,
    ) -> Result<Zeroizing<[u8; KEYFILE_KEY_BYTES]>, KeyfileKeyRefused> {
        let binding = self.binding();
        self.sealed_for(devices, *me)
            .find_map(|(sealer, secrets)| {
                secrets.open_keyfile_key(me, my_key, sealer, &binding, &self.checks)
            })
            .ok_or(KeyfileKeyRefused::NothingOpens)
    }

    /// The vault document's ticket and the vault's factors for this device,
    /// `me` with vault key `my_key`, at the vault's current epoch, all opened
    /// from one record. Only a record whose ticket gives write access to the
    /// epoch's document (as `write_access` reads a ticket) and whose factors
    /// are the ones a holder of the vault made the epoch with counts
    /// ([`EpochBinding::made_with`]); any other is dropped, its keyfile key
    /// with it.
    ///
    /// # Errors
    ///
    /// [`KeyfileKeyRefused::NothingOpens`] if this device isn't a member or
    /// no record's ticket and key both open.
    pub fn open_secrets(
        &self,
        devices: &[FleetDevice],
        me: &DeviceSyncKeys,
        my_key: &DeviceVaultKey,
        write_access: impl Fn(&[u8]) -> Option<WriteAccess>,
    ) -> Result<OpenedSecrets, KeyfileKeyRefused> {
        self.opened_by_sealer(devices, me, my_key, write_access)
            .next()
            .map(|(_, opened)| opened)
            .ok_or(KeyfileKeyRefused::NothingOpens)
    }

    /// Each current device whose record for this device opens as
    /// [`Self::open_secrets`] says, with what it opens to.
    ///
    /// This device's own record, from when it last held the vault, comes
    /// last: its ticket names only this device, so a join by it reaches
    /// another device only by dialling the vault's other holders as well.
    pub fn opened_by_sealer<'a>(
        &'a self,
        devices: &'a [FleetDevice],
        me: &'a DeviceSyncKeys,
        my_key: &'a DeviceVaultKey,
        write_access: impl Fn(&[u8]) -> Option<WriteAccess> + 'a,
    ) -> impl Iterator<Item = (DeviceId, OpenedSecrets)> + 'a {
        let binding = self.binding();
        let me_id = me.device_id();
        let (mine, others): (Vec<_>, Vec<_>) = self
            .sealed_for(devices, me_id)
            .partition(|(sealer, _)| **sealer == me_id);
        others
            .into_iter()
            .chain(mine)
            .filter_map(move |(sealer, secrets)| {
                let ticket = secrets.open_ticket(me, sealer, &binding)?;
                let access = self.access(&ticket, &write_access)?;
                let factors = secrets.open_factors(
                    &me_id,
                    my_key,
                    sealer,
                    &binding,
                    &self.checks,
                    &access.secret,
                )?;
                Some((*sealer, OpenedSecrets { ticket, factors }))
            })
    }

    /// The factors sealed for this device, `me` with vault key `my_key`, by
    /// each of `devices` whose record opens to the ones the epoch was made
    /// with, as a device that holds the vault (`access`, to its document)
    /// opens them.
    pub(super) fn factors_by_sealer<'a>(
        &'a self,
        devices: &'a [FleetDevice],
        me: DeviceId,
        my_key: &'a DeviceVaultKey,
        access: &'a WriteAccess,
    ) -> impl Iterator<Item = (DeviceId, VaultFactors)> + 'a {
        let binding = self.binding();
        self.sealed_for(devices, me)
            .filter_map(move |(sealer, secrets)| {
                let factors = secrets.open_factors(
                    &me,
                    my_key,
                    sealer,
                    &binding,
                    &self.checks,
                    &access.secret,
                )?;
                Some((*sealer, factors))
            })
    }

    /// What `ticket` gives, as `write_access` reads it, if it writes to the
    /// epoch's document.
    pub(super) fn access(
        &self,
        ticket: &[u8],
        write_access: &impl Fn(&[u8]) -> Option<WriteAccess>,
    ) -> Option<WriteAccess> {
        write_access(ticket).filter(|access| access.doc_id == self.doc_id)
    }

    /// Each current sealer and its record for `member`.
    fn sealed_for<'a>(
        &'a self,
        devices: &'a [FleetDevice],
        member: DeviceId,
    ) -> impl Iterator<Item = (&'a DeviceId, &'a VaultSecrets)> {
        self.members
            .iter()
            .filter(move |m| m.device_id == member)
            .flat_map(|m| m.sealed.iter())
            .filter_map(|(sealer, secrets)| {
                devices
                    .iter()
                    .any(|device| device.enrolment.device_id() == *sealer)
                    .then_some((sealer, secrets))
            })
    }

    /// Where one of the vault's members stands, from what it says it holds
    /// at the vault's current epoch.
    #[must_use]
    pub fn state_of(&self, member: &VaultMember) -> MemberState {
        self.current_holding(&member.device_id)
            .map_or(MemberState::WaitingToSync, held_state)
    }

    /// Whether a device that `remains` may hold this vault at its epoch:
    /// counted by its own holding there or by a seal from a device that
    /// remains (a removed device's seal says nothing of what a remaining
    /// one took up), and not one that says it has let the vault go.
    pub(super) fn held_at_epoch_by(&self, remains: impl Fn(&DeviceId) -> bool) -> bool {
        self.held_by(&remains)
            .iter()
            .any(|id| remains(id) && !self.current_holding(id).is_some_and(|h| h.released))
    }

    /// What `device` says it holds of the vault at its current epoch (number
    /// and document), if it says anything.
    pub(super) fn current_holding(&self, device: &DeviceId) -> Option<&Holding> {
        self.holdings
            .iter()
            .find(|(holder, holding)| {
                holder == device && holding.epoch == self.epoch && holding.doc_id == self.doc_id
            })
            .map(|(_, holding)| holding)
    }

    /// Whether `device` syncs the vault: a holding of it at any epoch that
    /// isn't released, with a copy or still awaiting one.
    #[must_use]
    pub fn syncs(&self, device: &DeviceId) -> bool {
        self.holdings
            .iter()
            .any(|(holder, holding)| holder == device && !holding.released)
    }

    /// Whether `device` has ever had the vault, by its own word: it says it
    /// holds it, or let it go, at any epoch, or sealed itself its secrets at
    /// the current one. What others sealed it says nothing of that. Its
    /// holding is in a new fleet document because the device carries it over
    /// as it follows ([`super::carry_over`]).
    #[must_use]
    pub fn had_by(&self, device: &DeviceId) -> bool {
        self.sealed_by_itself(device).is_some()
            || self.holdings.iter().any(|(holder, _)| holder == device)
    }
}

/// The vaults `kept` entries name (a device's secrets for one, carried
/// members of one, a holding of its secrets) that no epoch record in
/// `epochs` does, ascending, each with who wrote those entries and the
/// current devices they name.
fn unindexed(
    kept: &[Opened],
    epochs: &BTreeMap<VaultId, VaultEpoch>,
    roster: &BTreeMap<DeviceId, DeviceEnrolment>,
) -> Vec<UnindexedVault> {
    let mut vaults: BTreeMap<VaultId, (BTreeSet<DeviceId>, BTreeSet<DeviceId>)> = BTreeMap::new();
    for o in kept {
        let (vault, named_here): (VaultId, Vec<DeviceId>) = match &o.record {
            FleetRecord::VaultSecrets(secrets) => {
                (secrets.vault_id(), vec![secrets.member(), o.signer])
            }
            FleetRecord::CarriedMembers(carried) => {
                (carried.vault_id(), carried.members().to_vec())
            }
            FleetRecord::Holding(holding) if holding.has_secrets && !holding.released => {
                (holding.vault_id, vec![o.signer])
            }
            _ => continue,
        };
        if epochs.contains_key(&vault) {
            continue;
        }
        let (written_by, named) = vaults.entry(vault).or_default();
        written_by.insert(o.signer);
        named.extend(
            named_here
                .into_iter()
                .filter(|device| roster.contains_key(device)),
        );
    }
    vaults
        .into_iter()
        .map(|(vault_id, (written_by, names))| UnindexedVault {
            vault_id,
            written_by: written_by.into_iter().collect(),
            names: names.into_iter().collect(),
        })
        .collect()
}

/// Where a member stands, from its holding at the vault's current epoch.
pub(super) fn held_state(holding: &Holding) -> MemberState {
    if holding.released {
        MemberState::Released
    } else if holding.has_secrets {
        MemberState::Ready
    } else {
        MemberState::NeedsUnlock
    }
}

/// A member of a vault: a device that has been written the vault's secrets
/// at its current epoch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultMember {
    pub device_id: DeviceId,
    /// Each current device's secrets for it at that epoch, in ascending
    /// order of the device that sealed them, which is the sender its
    /// envelopes open as.
    pub sealed: Vec<(DeviceId, VaultSecrets)>,
}

/// Where a member stands with a vault, from its holding statement: the
/// member device's own claim. An honest device's state is true, but a
/// current device can list itself and claim any of them, so a state is
/// never a reason to seal to a device or to trust it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemberState {
    /// It says nothing about the vault's current epoch yet: it hasn't
    /// synced it since it was switched on, or since the vault was re-keyed.
    WaitingToSync,
    /// It says it holds the current epoch's copy but not its keyfile: it
    /// relays the vault, and can open it once the app is next unlocked
    /// there.
    NeedsUnlock,
    /// It says it holds the current epoch and can open it.
    Ready,
    /// It says it has let the vault go (its sync switched off there) and
    /// holds no copy.
    Released,
}

/// One of the account's settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FleetSetting {
    pub name: String,
    pub value: Vec<u8>,
}

/// One device's word on something any device may set: a device's name, a
/// vault's look, a setting or a Person's name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceWord {
    pub by: DeviceId,
    pub sequence: u64,
    pub record: FleetRecord,
}

/// One of the account's People, and where the connection stands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FleetPerson {
    pub person_id: PersonId,
    /// The account's name for them, if any device has set one.
    pub name: Option<String>,
    pub state: PersonState,
    /// The document the account shares with them, once they are connected
    /// and a current device has linked one.
    pub friendship: Option<FriendshipLink>,
    /// With no such link, the one a device no longer in the account left. It
    /// doesn't count: only a device that has the friendship there already
    /// takes it up, by a link of its own.
    pub left_link: Option<FriendshipLink>,
}

/// Where a connection with a Person stands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PersonState {
    /// Verified, by the latest pin of a current device. Every device's has
    /// the same keys.
    Connected(Box<PersonPin>),
    /// Verified before, only by devices no longer in the account: nothing is
    /// shared with them, or read of theirs, until a device verifies them
    /// again. The latest of those pins.
    VerifyAgain(Box<PersonPin>),
    /// Invited, and some endpoint has opened an invite: any of the
    /// account's devices can call the opener and verify. Each current
    /// device's invite to them, in ascending order of device id.
    AwaitingVerification(Vec<(DeviceId, IssuedInvite)>),
    /// Invited, and no invite opened yet; only each invite's issuing device
    /// hears its knock. Each current device's invite to them, ascending by
    /// device.
    Invited(Vec<(DeviceId, IssuedInvite)>),
    /// They invited the account: each current device that opened their
    /// invite, ascending by device. The inviter calls the endpoint that
    /// knocked, so the verification runs on that device. Nothing in it is
    /// verified.
    TheyInvited(Vec<(DeviceId, ReceivedInvite)>),
}

/// An invite a Person's state has made moot (they are verified, retired
/// or removed): its issuing device retires it from its invite book.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct SpentInvite {
    pub issued_by: DeviceId,
    pub invite_id: InviteId,
}

/// What the account looks like.
#[derive(Debug, Clone)]
pub struct FleetView {
    /// The document read.
    pub doc_id: [u8; DOC_ID_BYTES],
    /// The account identity key it was read under: what a document says
    /// under one is nothing under another.
    pub(super) identity: KeyId,
    /// This document's fleet epoch, from the account's successor record that
    /// names it; `None` if no such record is here: the account's first
    /// document, which none names (its epoch is 0), or a document whose
    /// record hasn't reached this reader. Only the device knows which: it
    /// holds the epoch it accepted.
    pub epoch: Option<u64>,
    /// The document the account moved here from, as the successor record
    /// that gives this document its epoch names it; `None` with no epoch.
    /// Devices that moved keep serving it to those that haven't yet.
    pub previous: Option<[u8; DOC_ID_BYTES]>,
    /// Where the account went next, if it has moved on from this document:
    /// the successor of [`Self::replacing`] if there is one, which outranks
    /// any other; otherwise, of the identity key's successors to this
    /// document, the highest by epoch, then check. Boxed, as
    /// [`Self::replacing`] is.
    pub successor: Option<Box<FleetSuccessor>>,
    /// The secrets for that successor, by the device that sealed them,
    /// ascending by sealer then member: each current device's, or for a
    /// replacement, its remover's for the devices it names. Where that
    /// replacement needs the user's yes, every waiting change's remover's.
    pub successor_secrets: Vec<(DeviceId, SuccessorSecrets)>,
    /// The account's keys replaced from this document, if they have been:
    /// the highest-ranked authorised replacement, recovery-signed before
    /// old-key-signed. A device a recovery-signed one names follows it even
    /// if the old identity key has tombstoned it; an old-key one reinstates
    /// nobody. One that needs the user's yes
    /// ([`AccountReplacement::needs_yes`]) is only offered: it removes
    /// nobody either.
    ///
    /// Boxed so that `None` is a null pointer: held inline, the unwritten
    /// space a `None` leaves would be copied from the stack, with whatever
    /// secret an earlier call left there, whenever a read is moved to the
    /// heap.
    pub replacing: Option<Box<AccountReplacement>>,
    /// Every enrolment that doesn't clash with another ([`FleetRefused::Clashing`]),
    /// removed devices' included (of a removed device's several, the least
    /// entry, as [`FleetRead::kept`] keeps), in ascending order of device id:
    /// the devices a replacement can name as remaining.
    pub enrolled: Vec<DeviceEnrolment>,
    /// Every record the account made that a reader keeps
    /// ([`FleetRecord::is_the_accounts`]), a
    /// removed device's enrolment included: what a device replacing the
    /// document copies into the new one.
    pub account_records: Vec<FleetRecord>,
    /// Current devices, in ascending order of device id.
    pub devices: Vec<FleetDevice>,
    /// Removed devices' ids, ascending: those with a tombstone, and, with
    /// [`Self::replacing`] (but not one that waits for a yes), every device
    /// enrolled here that it doesn't name.
    /// A device it names under the recovery key isn't removed, tombstone or
    /// not.
    pub removed: Vec<DeviceId>,
    /// Vaults with an epoch, in ascending order of vault id.
    pub vaults: Vec<FleetVault>,
    /// Vaults no epoch record here names that a kept entry does (a device's
    /// secrets for one, the account's carried members of one, or a holding
    /// of its secrets), ascending: the vault's epoch record hasn't reached
    /// this reader, or (from a device that means to hold a removal up)
    /// there is no such vault. A removal run from such a read would leave
    /// the vault behind, so it is refused unless the vault is written off.
    pub unindexed: Vec<UnindexedVault>,
    /// Settings, in ascending order of name.
    pub settings: Vec<FleetSetting>,
    /// Each current device's newest word on each thing any device may set,
    /// of which the view gives the latest: what a move carries is the latest
    /// by the devices whose word it takes.
    pub any_device_words: Vec<DeviceWord>,
    /// The People index.
    pub people: PeopleIndex,
    /// The current devices as a roster, for checking vault documents.
    pub roster: Roster,
    /// Replacement account keys sealed by current devices, by the device
    /// that sealed them, ascending by sealer then member. A device takes up
    /// its own only from a document whose account they are
    /// ([`SealedAccountKeys::open`]).
    pub sealed_account_keys: Vec<(DeviceId, SealedAccountKeys)>,
    /// The sequence of each statement kept, by signer and slot: which of
    /// two copies of a device's word is the newer, across documents too,
    /// since a device signs from one clock ([`Self::sequence_of`]).
    sequences: BTreeMap<(DeviceId, Vec<u8>), u64>,
}

/// The account's People, and the invites its devices hold for them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PeopleIndex {
    /// In ascending order of id: everyone with a pin or an invite that
    /// counts, and neither retired nor removed.
    pub people: Vec<FleetPerson>,
    /// Current devices' issued invites that a Person's state has made moot,
    /// ascending.
    pub spent_invites: Vec<SpentInvite>,
    /// The removals of everyone the account has removed, in ascending order
    /// of id. Two devices that removed somebody at once may each have named
    /// other devices, and then both are here.
    pub removed: Vec<RemovedPerson>,
    /// The retired and removed People whom a device could bring back, each
    /// with the device, ascending ([`MootPeople::still_named`]).
    still_named: BTreeSet<(PersonId, DeviceId)>,
    /// The entries a device writes for these People, and for those the
    /// account has retired or removed, when it moves the account
    /// ([`people_entries`]).
    pub(super) entries: usize,
}

/// A Person the account has removed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemovedPerson {
    /// The removal, which any current device can write again as it is.
    pub removal: PersonRemoved,
    /// The current devices whose own entry this reader has the removal
    /// from. Someone who holds one device's store can suppress that
    /// device's entries, but not another's.
    pub written_by: BTreeSet<DeviceId>,
}

/// Why a device doesn't follow the account's successor.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum SuccessorRefused {
    /// The document names no successor above its own epoch.
    #[error("the account hasn't moved on from this document")]
    NoSuccessor,
    /// The successor's epoch isn't above the highest fleet epoch the device
    /// has accepted: an older move, shown again.
    #[error("the successor's epoch {epoch} isn't above the accepted {accepted}")]
    Stale { epoch: u64, accepted: u64 },
    /// Nothing sealed for the device opens to the key and document the
    /// successor names.
    #[error("nothing sealed for this device opens to the successor")]
    NothingOpens,
    /// The successor changes the account's recovery key, which only
    /// [`FleetView::open_move`] follows.
    #[error("the account's recovery key was changed")]
    ChangesRecoveryKey,
    /// Only the account's own keys signed the change of its recovery key,
    /// and no yes to it was given on this device.
    #[error("the change of the account's recovery key waits for the user's yes")]
    NeedsYes,
}

/// The account's new fleet document, as a device follows it: its epoch, its
/// id, its fleet key and its write ticket, and the replacement of the
/// account's keys, if it is one: its identity key is the one the new
/// document is read as, the account keys sealed to this device there must
/// hold its encryption key ([`SealedAccountKeys::open`]), and a backup key
/// record is carried past it.
pub struct FollowedSuccessor {
    pub epoch: u64,
    pub doc_id: [u8; DOC_ID_BYTES],
    pub key: FleetKey,
    pub ticket: Zeroizing<Vec<u8>>,
    pub replacement: Option<Box<AccountReplacement>>,
}

/// The write ticket gives write access to the document, so it isn't shown.
impl std::fmt::Debug for FollowedSuccessor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FollowedSuccessor")
            .field("epoch", &self.epoch)
            .field("doc_id", &self.doc_id)
            .field("key", &self.key)
            .field("replacement", &self.replacement)
            .finish_non_exhaustive()
    }
}

/// A change of the recovery key asking this device's user for a yes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecoveryChangeAsks {
    /// The change asked about: of several waiting, the highest-ranked. What
    /// the user's yes names.
    pub change: RecoveryChangeId,
    /// What they compare with the device they made it on.
    pub characters: RecoveryChangeCharacters,
    /// Whether it keeps this device.
    pub keeps_me: bool,
}

impl FleetView {
    /// The current devices that have said nothing of themselves in this
    /// document, ascending. Each says what it is as it follows the account
    /// into a new one, so in a document a move made, these haven't followed
    /// yet, or were added since and haven't written, as far as this read
    /// shows.
    #[must_use]
    pub fn yet_to_follow(&self) -> Vec<DeviceId> {
        self.devices
            .iter()
            .filter(|device| device.info.is_none())
            .map(|device| device.enrolment.device_id())
            .collect()
    }

    /// The sequence `signer` signed `record`'s slot at here, if this view
    /// keeps a statement of its in that slot.
    #[must_use]
    pub fn sequence_of(&self, signer: &DeviceId, record: &FleetRecord) -> Option<u64> {
        self.sequences.get(&(*signer, record.slot())).copied()
    }

    /// The devices whose word on `person` the account has, for a removal of
    /// them to name ([`PersonRemoved::sign`]): those that verified them or
    /// linked the friendship.
    #[must_use]
    pub fn word_on(&self, person: &PersonId) -> BTreeSet<DeviceId> {
        let standing = (self.account_records.iter())
            .filter_map(word_on_person)
            .filter_map(|(named, device)| (named == *person).then_some(device));
        let mut devices = self.people.ended_word().remove(person).unwrap_or_default();
        devices.extend(standing);
        devices
    }

    /// Whether `device` has been removed from the account.
    #[must_use]
    pub fn is_removed(&self, device: &DeviceId) -> bool {
        self.removed.contains(device)
    }

    /// The removed devices Lost or Stolen, run with the recovery code, can
    /// keep ([`super::plan_lost_or_stolen`]), ascending: those this document
    /// still enrols. One an earlier removal left behind isn't among them, as a
    /// removal's new document has its tombstone and not its enrolment; it
    /// pairs again. It still lists devices once a replacement has left this
    /// document ([`Self::replacing`]): one the recovery key signed is final,
    /// so none can be kept from here then, but past one the old identity key
    /// signed they still can.
    #[must_use]
    pub fn can_bring_back_with_code(&self) -> Vec<DeviceId> {
        self.enrolled
            .iter()
            .map(DeviceEnrolment::device_id)
            .filter(|device| self.is_removed(device))
            .collect()
    }

    /// As [`Self::open_move`], for a caller that keeps to the recovery key it
    /// knows.
    ///
    /// # Errors
    /// [`SuccessorRefused::ChangesRecoveryKey`] for a change of the recovery
    /// key, so such a caller holds where it is; otherwise as
    /// [`Self::open_move`].
    pub fn open_successor(
        &self,
        accepted_epoch: u64,
        me: &DeviceSyncKeys,
        write_access: impl Fn(&[u8]) -> Option<WriteAccess>,
    ) -> Result<FollowedSuccessor, SuccessorRefused> {
        if self
            .replacing
            .as_ref()
            .is_some_and(|replacement| replacement.new_recovery().is_some())
        {
            return Err(SuccessorRefused::ChangesRecoveryKey);
        }
        self.open_move(accepted_epoch, me, None, write_access)
    }

    /// The account's new fleet document for this device, `me`, which has
    /// accepted fleet epochs up to `accepted_epoch`: from the first of its
    /// successor secrets (from current devices) that opens to a key and a
    /// write ticket, as `write_access` reads a ticket (the document it
    /// gives write access to, if any), that the successor names together.
    ///
    /// Where the successor is a change of the recovery key that waits for
    /// the user's word, `yes` picks the change it is to, whichever of those
    /// waiting ranks highest: the account's keys can put any number there.
    /// Anything that outranks a waiting change is followed without one.
    ///
    /// # Errors
    /// [`SuccessorRefused::NeedsYes`] if the successor waits for a yes and
    /// `yes` is to none of those waiting,
    /// [`SuccessorRefused::NoSuccessor`] if there is none,
    /// [`SuccessorRefused::Stale`] if it is no replacement and its epoch
    /// isn't above `accepted_epoch`, [`SuccessorRefused::NothingOpens`] if nothing
    /// sealed for `me` opens to what it names.
    pub fn open_move(
        &self,
        accepted_epoch: u64,
        me: &DeviceSyncKeys,
        yes: Option<&RecoveryChangeId>,
        write_access: impl Fn(&[u8]) -> Option<WriteAccess>,
    ) -> Result<FollowedSuccessor, SuccessorRefused> {
        let replacing = match self.replacing.as_deref() {
            Some(waiting) if waiting.needs_yes() => {
                let said_yes = self
                    .waiting_changes()
                    .filter(|change| change.change_id().as_ref() == yes);
                Some(highest_replacement(said_yes).ok_or(SuccessorRefused::NeedsYes)?)
            }
            replacing => replacing.cloned(),
        };
        let successor = match &replacing {
            Some(replacement) => replacement.successor(),
            None => self
                .successor
                .as_deref()
                .cloned()
                .ok_or(SuccessorRefused::NoSuccessor)?,
        };
        // A replacement starts the epochs again, whatever was accepted.
        if replacing.is_none() && successor.epoch() <= accepted_epoch {
            return Err(SuccessorRefused::Stale {
                epoch: successor.epoch(),
                accepted: accepted_epoch,
            });
        }
        self.successor_secrets
            .iter()
            .find_map(|(sealer, secrets)| {
                // A replacement's secrets are the remover's; others, a
                // current device's.
                let sealer = match &replacing {
                    Some(replacement) => replacement
                        .sealed_by_remover(sealer, secrets)
                        .then_some(*sealer)?,
                    None => self
                        .devices
                        .iter()
                        .any(|device| device.enrolment.device_id() == *sealer)
                        .then_some(*sealer)?,
                };
                let (key, ticket) = secrets.open(&self.doc_id, &successor, me, &sealer)?;
                let doc_id = write_access(&ticket)?.doc_id;
                successor.names(&key, &doc_id).then_some(FollowedSuccessor {
                    epoch: successor.epoch(),
                    doc_id,
                    key,
                    ticket,
                    replacement: replacing.clone().map(Box::new),
                })
            })
            .ok_or(SuccessorRefused::NothingOpens)
    }

    /// The account's backup key under the recovery code it changed to on its
    /// way to this document, if the record is here: what a device that
    /// followed that change keeps in place of its own.
    #[must_use]
    pub fn backup_key(&self) -> Option<&BackupKeyBinding> {
        self.account_records.iter().find_map(|record| match record {
            FleetRecord::BackupKey(binding) => Some(&**binding),
            _ => None,
        })
    }

    /// The question this document has for the user of the device `me`: a
    /// change of the recovery key that waits for a yes, and nothing that
    /// outranks it.
    #[must_use]
    pub fn recovery_change_asks(&self, me: &DeviceId) -> Option<RecoveryChangeAsks> {
        let asked = (self.replacing.as_ref()).filter(|change| change.needs_yes())?;
        let change = asked.change_id()?;
        Some(RecoveryChangeAsks {
            change,
            characters: change.characters(&self.doc_id),
            keeps_me: asked.names(me),
        })
    }

    /// The characters of the change that brought the account into this
    /// document under its recovery key `recovery`: what the device that made
    /// it shows beside those asked about it
    /// ([`RecoveryChangeAsks::characters`]). `None` in a document no move
    /// made. This doesn't tell a change of the recovery key from another
    /// move.
    #[must_use]
    pub fn recovery_change_characters(
        &self,
        recovery: [u8; RECOVERY_PUBLIC_KEY_BYTES],
    ) -> Option<RecoveryChangeCharacters> {
        (self.previous.as_ref()).map(|left| RecoveryChangeId::of(recovery).characters(left))
    }

    /// Whether `yes`, said on the device `me`, answers the question
    /// ([`Self::recovery_change_asks`]): it is to a change waiting here that
    /// keeps this device, the one asked about or one asked about before a
    /// higher-ranked one came.
    #[must_use]
    pub fn is_answered(&self, me: &DeviceId, yes: &RecoveryChangeId) -> bool {
        self.recovery_change_asks(me).is_some()
            && self
                .waiting_changes()
                .any(|change| change.change_id().as_ref() == Some(yes) && change.names(me))
    }

    /// Whether a replacement of rank `rank`, to the document `doc_id` under
    /// `key`, comes too late: another that ranks as high or higher has moved
    /// the account on already. One the old identity key signed is outranked
    /// by the recovery key's, and a change of the recovery key waiting for a
    /// yes by either's ordinary one. Changes that wait have moved nobody on,
    /// and the yes tells them apart, so one doesn't stop another.
    #[must_use]
    pub fn moved_on_past(
        &self,
        rank: ReplacementRank,
        key: &FleetKey,
        doc_id: &[u8; DOC_ID_BYTES],
    ) -> bool {
        self.replacing.as_deref().is_some_and(|other| {
            !other.successor().names(key, doc_id)
                && (other.rank() > rank
                    || (other.rank() == rank && rank != ReplacementRank::NeedsYes))
        })
    }

    /// The changes of the recovery key leaving this document that wait for
    /// the user's yes, in no particular order.
    fn waiting_changes(&self) -> impl Iterator<Item = &AccountReplacement> {
        self.changes().filter(|change| change.needs_yes())
    }

    /// Every change of the recovery key leaving this document, in no
    /// particular order.
    pub(super) fn changes(&self) -> impl Iterator<Item = &AccountReplacement> {
        self.account_records
            .iter()
            .filter_map(|record| match record {
                FleetRecord::AccountReplacement(change)
                    if change.new_recovery().is_some()
                        && change.successor().leaves(&self.doc_id) =>
                {
                    Some(&**change)
                }
                _ => None,
            })
    }
}

impl PeopleIndex {
    /// Whether one of the devices `by` picks has an entry of its own here
    /// about `person`, whom the account has retired. A device brings its own
    /// word into a new document, and may not have read the end of theirs by
    /// then, so a removal takes that end over too. Nothing that is moot goes
    /// over, so the new document has no such entry, and the removal after
    /// leaves the end behind.
    #[must_use]
    pub(super) fn may_come_back(&self, person: &PersonId, by: impl Fn(&DeviceId) -> bool) -> bool {
        self.still_named
            .iter()
            .any(|(named, device)| named == person && by(device))
    }

    /// The removed People, each with the devices whose word on them it ends.
    pub(super) fn ended_word(&self) -> BTreeMap<PersonId, BTreeSet<DeviceId>> {
        let removed = self.removed.iter().map(|gone| gone.removal.person_id());
        let mut ended: BTreeMap<_, BTreeSet<_>> =
            removed.map(|person| (person, BTreeSet::new())).collect();
        for (person, device) in &self.still_named {
            if let Some(devices) = ended.get_mut(person) {
                devices.insert(*device);
            }
        }
        ended
    }

    /// Whether the account has removed `person`.
    #[must_use]
    pub fn is_removed(&self, person: &PersonId) -> bool {
        self.removed
            .iter()
            .any(|removed| removed.removal.person_id() == *person)
    }

    /// The invites `device` issued that are still live, for it to hand its
    /// invite book at launch (an expired one the book leaves out).
    ///
    /// The index doesn't expire invites: it reads no clock. An invite's
    /// `expires_at` is in its record, and a Person whose invites have all
    /// run out stays invited until the account retires them, so a client
    /// shows that and offers to invite again or to cancel.
    #[must_use]
    pub fn invites_to_restore(&self, device: &DeviceId) -> Vec<InviteRecord> {
        self.people
            .iter()
            .filter_map(|person| match &person.state {
                PersonState::Invited(invites) | PersonState::AwaitingVerification(invites) => {
                    Some(invites)
                }
                PersonState::Connected(_)
                | PersonState::VerifyAgain(_)
                | PersonState::TheyInvited(_) => None,
            })
            .flatten()
            .filter(|(issuer, _)| issuer == device)
            .map(|(_, issued)| issued.book_record())
            .collect()
    }

    /// The invites `device` issued that it should retire from its invite
    /// book: their Person is connected, retired or removed. Retiring one
    /// already gone does nothing. Only a current device's invites are listed: a
    /// device that finds itself removed retires every invite in its book.
    #[must_use]
    pub fn invites_to_retire(&self, device: &DeviceId) -> Vec<InviteId> {
        self.spent_invites
            .iter()
            .filter(|spent| &spent.issued_by == device)
            .map(|spent| spent.invite_id)
            .collect()
    }

    /// The Person `device`'s live invite `invite_id` is to: who to record
    /// an opening against.
    #[must_use]
    pub fn issued_invite(
        &self,
        device: &DeviceId,
        invite_id: &InviteId,
    ) -> Option<(&FleetPerson, &IssuedInvite)> {
        self.people.iter().find_map(|person| match &person.state {
            PersonState::Invited(invites) | PersonState::AwaitingVerification(invites) => invites
                .iter()
                .find(|(issuer, issued)| issuer == device && &issued.invite.invite_id == invite_id)
                .map(|(_, issued)| (person, issued)),
            PersonState::Connected(_)
            | PersonState::VerifyAgain(_)
            | PersonState::TheyInvited(_) => None,
        })
    }

    /// The salt to pin the account public keys `keys` with, just verified:
    /// that of the Person who has them, if they have been verified before and
    /// not removed since, so that they stay one Person; `None` for a new one.
    /// Given whom the user meant to verify `again`, it is theirs.
    ///
    /// # Errors
    /// [`NotThatPerson`] if `keys` aren't those of `again`.
    pub fn salt_for(
        &self,
        keys: &AccountPublicKeys,
        again: Option<&PersonId>,
    ) -> Result<Option<&PersonSalt>, NotThatPerson> {
        let mut same = (self.people.iter())
            .filter(|person| again.is_none_or(|again| *again == person.person_id))
            .filter_map(|person| match &person.state {
                PersonState::Connected(pin) | PersonState::VerifyAgain(pin) => Some(pin),
                _ => None,
            })
            .filter(|pin| pin.keys() == keys);
        match same.next() {
            Some(pin) => Ok(Some(pin.salt())),
            None if again.is_some() => Err(NotThatPerson),
            None => Ok(None),
        }
    }

    /// The Person with this id, if they are one of the account's.
    #[must_use]
    pub fn person(&self, person_id: &PersonId) -> Option<&FleetPerson> {
        self.people
            .iter()
            .find(|person| &person.person_id == person_id)
    }
}

/// The keys verified aren't those of the Person meant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the keys verified aren't that Person's")]
pub struct NotThatPerson;

/// The result of a read.
#[derive(Debug, Clone)]
pub struct FleetRead {
    pub view: FleetView,
    /// The entries to keep and pass back in next time: for a device's word,
    /// the newest per signer and slot; one entry per enrolment and tombstone
    /// however many copies there are, a removed device's enrolment included
    /// (it counts for nothing, but its key checks what its device wrapped
    /// before it was removed), and so is one in a
    /// clash between current devices that nothing settles (it counts for
    /// nothing either, but its key checks what its device wrapped); and the
    /// one carrying each vault's highest epoch. Keep the entries themselves, not where they sat in the
    /// document: what makes them hold is that their bytes come back, even
    /// once the document's copy is overwritten.
    pub kept: Vec<FleetEntry>,
    /// Entries that don't count, and why.
    pub refused: Vec<Refusal>,
    /// The highest sequence each signer signed among the entries that
    /// opened, counting or not: the floor for its next write here.
    pub last_sequences: BTreeMap<DeviceId, u64>,
}

/// An entry that opened: its statement and record.
#[derive(Clone)]
struct Opened {
    entry: FleetEntry,
    signer: DeviceId,
    sequence: u64,
    record: FleetRecord,
}

/// The account a fleet document is read as: its identity key, which makes
/// its records, and its recovery key, which can replace the identity key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AccountAnchor {
    pub identity: [u8; SIGNING_PUBLIC_KEY_BYTES],
    pub recovery: [u8; RECOVERY_PUBLIC_KEY_BYTES],
}

/// Reads the fleet document `doc_id` of the account `account`, from what
/// was kept last time (`kept`, the last read's [`FleetRead::kept`]) and
/// what was fetched this time (`fetched`). An enrolment that was kept pins
/// its ids: one fetched later that clashes with it is refused, and the kept
/// one still counts, unless it was itself in a clash nothing settled (see
/// [`FleetRead::kept`]).
#[must_use]
pub fn read_fleet(
    account: &AccountAnchor,
    fleet_key: &FleetKey,
    doc_id: &[u8; DOC_ID_BYTES],
    kept: impl IntoIterator<Item = FleetEntry>,
    fetched: impl IntoIterator<Item = FleetEntry>,
) -> FleetRead {
    let kept: BTreeSet<FleetEntry> = kept.into_iter().collect();
    let (opened, mut refused) = open_all(
        account,
        fleet_key,
        doc_id,
        kept.iter().cloned().chain(fetched),
    );
    let mut last_sequences: BTreeMap<DeviceId, u64> = BTreeMap::new();
    for o in &opened {
        let last = last_sequences.entry(o.signer).or_insert(o.sequence);
        *last = (*last).max(o.sequence);
    }

    let Settled {
        removed,
        roster_devices,
        enrolled,
        replacing,
        counting,
        removed_enrolments,
        unsettled,
    } = settle(opened, &kept, doc_id, &account.recovery, &mut refused);
    let spent = least_per_slot(removed_enrolments);

    let moot = Moot::of(&counting, &removed, &roster_devices);
    let spent_invites = moot.people.spent_invites(&counting);
    let removed_people = MootPeople::removals(&counting);
    let still_named = moot.people.still_named(&counting);
    let kept_opened: Vec<Opened> = kept_entries(counting, &roster_devices)
        .into_iter()
        .filter(|o| !moot.makes_moot(&o.record))
        .collect();
    let mut account_records: Vec<FleetRecord> = kept_opened
        .iter()
        .chain(spent.values())
        .filter(|o| o.record.is_the_accounts())
        .map(|o| o.record.clone())
        .collect();
    account_records.sort_by_cached_key(FleetRecord::slot);
    let people_index = PeopleIndex {
        entries: people_entries(&kept_opened),
        people: people(&kept_opened, &roster_devices),
        spent_invites,
        removed: removed_people,
        still_named,
    };
    let view = view(
        &kept_opened,
        roster_devices,
        removed,
        people_index,
        Successors {
            doc_id: *doc_id,
            identity: KeyId::of_signing_key(KeyRole::AccountIdentity, &account.identity),
            own_check: fleet_key.successor_check(doc_id),
            account_records,
            replacing,
            enrolled: enrolled.into_values().collect(),
        },
    );
    let mut kept: Vec<FleetEntry> = kept_opened
        .into_iter()
        .chain(spent.into_values())
        .chain(least_per_slot(unsettled).into_values())
        .map(|o| o.entry)
        .collect();
    kept.sort();
    FleetRead {
        view,
        kept,
        refused,
        last_sequences,
    }
}

/// What the opened entries settle to: the roster and the entries that count,
/// once every enrolment, tombstone and replacement no counting key signed
/// for has been refused (into `refused`) and the roster worked out again
/// without it.
struct Settled {
    removed: BTreeSet<DeviceId>,
    roster_devices: BTreeMap<DeviceId, DeviceEnrolment>,
    enrolled: BTreeMap<DeviceId, DeviceEnrolment>,
    replacing: Option<AccountReplacement>,
    counting: Vec<Opened>,
    removed_enrolments: Vec<Opened>,
    /// Enrolments in a clash no pinned enrolment wins: kept, never carried.
    unsettled: Vec<Opened>,
}

/// The enrolments among `opened` that `which` picks.
fn enrolments_where(opened: &[Opened], which: impl Fn(&DeviceEnrolment) -> bool) -> Vec<Opened> {
    opened
        .iter()
        .filter(|o| matches!(&o.record, FleetRecord::Enrolment(enrolment) if which(enrolment)))
        .cloned()
        .collect()
}

/// Of `entries`, the least entry per slot: any copy carries the same record.
fn least_per_slot(entries: Vec<Opened>) -> BTreeMap<Vec<u8>, Opened> {
    let mut least: BTreeMap<Vec<u8>, Opened> = BTreeMap::new();
    for o in entries {
        if least
            .get(&o.entry.key)
            .is_none_or(|kept| o.entry < kept.entry)
        {
            least.insert(o.entry.key.clone(), o);
        }
    }
    least
}

fn settle(
    mut opened: Vec<Opened>,
    kept: &BTreeSet<FleetEntry>,
    doc_id: &[u8; DOC_ID_BYTES],
    recovery: &[u8; RECOVERY_PUBLIC_KEY_BYTES],
    refused: &mut Vec<Refusal>,
) -> Settled {
    loop {
        // Removed: whoever has a tombstone, and, once the account's keys are
        // replaced from here, every device enrolled that the replacement
        // doesn't name. One it does name under the recovery key isn't,
        // whatever tombstone the old identity key signed. One that waits for
        // the user's yes says nothing of who remains: whoever holds the old
        // identity key could otherwise remove the device it is refused on.
        let replacing = replacing(&opened, doc_id);
        let settled = replacing.as_ref().filter(|r| !r.needs_yes());
        let removed: BTreeSet<DeviceId> = opened
            .iter()
            .filter_map(|o| match &o.record {
                FleetRecord::Tombstone(tombstone) => Some(tombstone.device_id())
                    .filter(|device| !settled.is_some_and(|r| r.reinstates_device(device))),
                FleetRecord::Enrolment(enrolment) => Some(enrolment.device_id())
                    .filter(|device| settled.is_some_and(|r| !r.names(device))),
                _ => None,
            })
            .collect();
        let Clashes { clashing, beaten } =
            settled_clashes(&opened, &pinned(&opened, kept), &removed);
        // A removed device's enrolment counts for nothing, but is kept (one per
        // slot, the least entry) so its key still checks the account's records
        // it wrapped before it was removed, even once the document's copy is
        // gone: the removed device could delete that itself.
        let mut removed_enrolments =
            enrolments_where(&opened, |e| removed.contains(&e.device_id()));
        // An enrolment in a clash between current devices that nothing
        // settles counts for nothing either, but its key is its device's (the
        // device id is the key's hash), so it is kept to check what that
        // device wraps: a key holder's clash mustn't take the account's
        // records the device carries with it. Kept, it clashes again on the
        // next read, as `settled_clashes` already pinned it. One beaten isn't
        // kept: kept, it would be pinned beside the winner and knock it out.
        let mut unsettled = enrolments_where(&opened, |e| {
            clashing.contains(e) && !beaten.contains(e) && !removed.contains(&e.device_id())
        });
        let roster_devices: BTreeMap<DeviceId, DeviceEnrolment> = opened
            .iter()
            .filter_map(|o| match &o.record {
                FleetRecord::Enrolment(enrolment)
                    if !removed.contains(&enrolment.device_id())
                        && !clashing.contains(enrolment) =>
                {
                    Some((enrolment.device_id(), enrolment.clone()))
                }
                _ => None,
            })
            .collect();

        // Every enrolment that doesn't clash, a removed device's included.
        let enrolled = least_enrolments(&opened, &clashing);

        // Which opened entries count.
        let mut counting = Vec::new();
        let mut round_refused = Vec::new();
        for o in &opened {
            let counted = counts(o, &roster_devices, &removed, &clashing, settled)
                .and_then(|()| made_by_its_device(&o.record, &roster_devices, recovery));
            match counted {
                Ok(()) => counting.push(o.clone()),
                Err(reason) => round_refused.push(refusal(&o.entry, reason)),
            }
        }
        let considered: BTreeSet<FleetEntry> = counting
            .iter()
            .chain(&removed_enrolments)
            .chain(&unsettled)
            .map(|o| o.entry.clone())
            .collect();
        signed_within(
            &mut [&mut counting, &mut removed_enrolments, &mut unsettled],
            &mut round_refused,
        );
        let still: BTreeSet<&FleetEntry> = counting
            .iter()
            .chain(&removed_enrolments)
            .chain(&unsettled)
            .map(|o| &o.entry)
            .collect();
        // An enrolment, tombstone or replacement whose signer's key nothing
        // counting gives shapes nothing: it goes, and the roster is worked out
        // again without it, so what is kept reads back as what was read.
        let unanchored: BTreeSet<FleetEntry> = opened
            .iter()
            .filter(|o| shapes_the_roster(&o.record))
            .filter(|o| considered.contains(&o.entry) && !still.contains(&o.entry))
            .map(|o| o.entry.clone())
            .collect();
        if unanchored.is_empty() {
            refused.extend(round_refused);
            return Settled {
                removed,
                roster_devices,
                enrolled,
                replacing,
                counting,
                removed_enrolments,
                unsettled,
            };
        }
        for entry in &unanchored {
            refused.push(refusal(
                entry,
                FleetRefused::Statement(StatementError::UnknownSigner),
            ));
        }
        opened.retain(|o| !unanchored.contains(&o.entry));
    }
}

/// Every entry opened, or refused and why.
///
/// A statement names its signer by id, so it is checked against the
/// signer's key from an enrolment: every entry is unsealed and parsed
/// first, the keys are taken from every enrolment among them (and the
/// remover's, in a replacement of the account's keys), and only then is
/// each statement checked. One whose signer no enrolment here gives a key
/// for is undecided ([`StatementError::UnknownSigner`]): refused for this
/// read, and read again with the next.
fn open_all(
    account: &AccountAnchor,
    fleet_key: &FleetKey,
    doc_id: &[u8; DOC_ID_BYTES],
    entries: impl IntoIterator<Item = FleetEntry>,
) -> (Vec<Opened>, Vec<Refusal>) {
    let mut refused = Vec::new();
    let mut opened = Vec::new();
    // The same entry passed in twice (kept, and fetched again) is one entry.
    let entries: BTreeSet<FleetEntry> = entries.into_iter().collect();
    let mut read = Vec::new();
    for entry in entries {
        match unseal(fleet_key, doc_id, &entry) {
            Ok(unchecked) => read.push((entry, unchecked)),
            Err(reason) => refused.push(refusal(&entry, reason)),
        }
    }
    let keys = signing_keys(&account.identity, &read);
    for (entry, unchecked) in read {
        match open(&account.identity, fleet_key, &keys, &entry, unchecked) {
            Ok((_, FleetRecord::AccountReplacement(replacement)))
                if !replacement.is_authorised(&account.identity, &account.recovery) =>
            {
                refused.push(refusal(&entry, FleetRefused::ReplacementNotAuthorised));
            }
            Ok((_, FleetRecord::BackupKey(binding)))
                if !binding.is_signed_by(&account.recovery) =>
            {
                refused.push(refusal(&entry, RecordError::NotAccountSigned.into()));
            }
            Ok((statement, record)) => opened.push(Opened {
                entry,
                signer: statement.signer(),
                sequence: statement.sequence(),
                record,
            }),
            Err(reason) => refused.push(refusal(&entry, reason)),
        }
    }
    (opened, refused)
}

fn refusal(entry: &FleetEntry, reason: FleetRefused) -> Refusal {
    Refusal {
        author: entry.author,
        key: entry.key.clone(),
        reason,
    }
}

/// Unseals an entry and parses its statement, checking nothing a key is
/// needed for.
fn unseal(
    fleet_key: &FleetKey,
    doc_id: &[u8; DOC_ID_BYTES],
    entry: &FleetEntry,
) -> Result<UncheckedStatement, FleetRefused> {
    if entry.value.len() > MAX_SEALED_BYTES {
        return Err(FleetRefused::TooLarge);
    }
    if entry.key.len() != ENTRY_KEY_BYTES {
        return Err(FleetRefused::Misplaced);
    }
    let plaintext = fleet_key
        .open(&[doc_id, &entry.key], &entry.value)
        .ok_or(FleetRefused::NotSealed)?;
    Ok(Statement::read(
        &plaintext,
        Placement {
            doc_id,
            entry_key: &entry.key,
        },
    )?)
}

/// The device signing keys the enrolments among `read` give, by device id:
/// each enrolment's own, and a replacement's remover's. An enrolment counts
/// on the account's signature whoever copied it, so its statement needn't
/// be checked first; and any key is the right one for the id it hashes to,
/// so a key from an enrolment that doesn't count in the end (a clashing or
/// a removed device's) still checks only its own device's statements.
fn signing_keys(
    identity: &[u8; SIGNING_PUBLIC_KEY_BYTES],
    read: &[(FleetEntry, UncheckedStatement)],
) -> BTreeMap<DeviceId, [u8; SIGNING_PUBLIC_KEY_BYTES]> {
    read.iter()
        .filter_map(|(_, unchecked)| match unchecked.kind() {
            StatementKind::Fleet(kind @ (FleetKind::Enrolment | FleetKind::AccountReplacement)) => {
                match FleetRecord::decode(kind, unchecked.claimed_payload(), identity) {
                    Ok(FleetRecord::Enrolment(enrolment)) => Some(enrolment),
                    Ok(FleetRecord::AccountReplacement(replacement)) => {
                        Some(replacement.remover().clone())
                    }
                    _ => None,
                }
            }
            _ => None,
        })
        .map(|enrolment| (enrolment.device_id(), enrolment.signing_key()))
        .collect()
}

/// Opens an entry: checks its statement against its signer's key from
/// `keys`, reads its record and checks its slot.
fn open(
    identity: &[u8; SIGNING_PUBLIC_KEY_BYTES],
    fleet_key: &FleetKey,
    keys: &BTreeMap<DeviceId, [u8; SIGNING_PUBLIC_KEY_BYTES]>,
    entry: &FleetEntry,
    unchecked: UncheckedStatement,
) -> Result<(Statement, FleetRecord), FleetRefused> {
    let key = keys
        .get(&unchecked.signer())
        .ok_or(StatementError::UnknownSigner)?;
    let statement = unchecked.check(key)?;
    let StatementKind::Fleet(kind) = statement.kind() else {
        return Err(FleetRefused::NotAFleetRecord);
    };
    let record = FleetRecord::decode(kind, statement.payload(), identity)?;
    if fleet_key.entry_key(&record.slot()) != entry.key.as_slice() {
        return Err(FleetRefused::Misplaced);
    }
    Ok((statement, record))
}

/// The enrolments among `opened` that the last read kept.
fn pinned(opened: &[Opened], kept: &BTreeSet<FleetEntry>) -> BTreeSet<DeviceEnrolment> {
    opened
        .iter()
        .filter(|o| kept.contains(&o.entry))
        .filter_map(|o| match &o.record {
            FleetRecord::Enrolment(enrolment) => Some(enrolment.clone()),
            _ => None,
        })
        .collect()
}

/// Current devices' enrolments that share a device, endpoint or author id
/// with a different one. A removed device's enrolment takes no part: it
/// counts for nothing already, and one the account identity key signs for
/// a throwaway device on a current device's ids, then tombstones, mustn't
/// knock the current one out. So an id a removed device used can be a
/// current device's: the removed device's own records still don't count
/// (they are signed by its removed id), and enrolling a device on its ids
/// takes the account identity key, which can enrol any device.
///
/// Of enrolments sharing an id, one the last read kept (`pinned`) is the
/// first this reader settled on, so only the others clash: an enrolment's
/// device signs only its own keys, so whoever holds the account identity
/// key could otherwise enrol a device of its own on a current device's
/// endpoint or author id, overwrite the copies of the honest one it can
/// reach, and once the clash had dropped both, have the current device
/// read as gone (or its own read in its place). Where no single one was
/// kept, all of them clash.
fn clashing_enrolments(
    opened: &[Opened],
    pinned: &BTreeSet<DeviceEnrolment>,
    removed: &BTreeSet<DeviceId>,
) -> Clashes {
    let enrolments: BTreeSet<DeviceEnrolment> = opened
        .iter()
        .filter_map(|o| match &o.record {
            FleetRecord::Enrolment(enrolment) if !removed.contains(&enrolment.device_id()) => {
                Some(enrolment.clone())
            }
            _ => None,
        })
        .collect();
    let mut by_key: BTreeMap<[u8; PUBLIC_KEY_BYTES], Vec<DeviceEnrolment>> = BTreeMap::new();
    for enrolment in &enrolments {
        // No key serves two devices or two purposes: a device's signing key
        // (its Ed25519 half) is never another's endpoint or author key, and a
        // device id (a hash) never any key, so one map serves all four.
        for key in [
            *enrolment.device_id().as_bytes(),
            ed25519_half(&enrolment.signing_key()),
            enrolment.endpoint_id(),
            enrolment.author_id(),
        ] {
            by_key.entry(key).or_default().push(enrolment.clone());
        }
    }
    let mut clashes = Clashes::default();
    for sharing in by_key.into_values().filter(|sharing| sharing.len() > 1) {
        let kept: Vec<&DeviceEnrolment> = sharing.iter().filter(|e| pinned.contains(*e)).collect();
        let winner = match kept.as_slice() {
            [first] => Some(*first),
            _ => None,
        };
        for enrolment in &sharing {
            match winner {
                Some(first) if first == enrolment => {}
                Some(_) => {
                    clashes.beaten.insert(enrolment.clone());
                    clashes.clashing.insert(enrolment.clone());
                }
                None => {
                    clashes.clashing.insert(enrolment.clone());
                }
            }
        }
    }
    clashes
}

/// Each device's enrolment among `opened` that doesn't clash: of a removed
/// device's several (removed ones don't clash), the least entry, as is kept.
fn least_enrolments(
    opened: &[Opened],
    clashing: &BTreeSet<DeviceEnrolment>,
) -> BTreeMap<DeviceId, DeviceEnrolment> {
    let mut least: BTreeMap<DeviceId, &Opened> = BTreeMap::new();
    for o in opened {
        if let FleetRecord::Enrolment(enrolment) = &o.record
            && !clashing.contains(enrolment)
            && least
                .get(&enrolment.device_id())
                .is_none_or(|kept| o.entry < kept.entry)
        {
            least.insert(enrolment.device_id(), o);
        }
    }
    least
        .into_iter()
        .filter_map(|(id, o)| match &o.record {
            FleetRecord::Enrolment(enrolment) => Some((id, enrolment.clone())),
            _ => None,
        })
        .collect()
}

/// The clashes among `opened` as the next read of what this one keeps will
/// find them, so a read is its own fixed point: the enrolments this one
/// keeps (every one not beaten, the least entry per slot, as each kind is
/// kept) are pinned beside `pinned` for a second pass. One more pass is
/// enough: an enrolment pinned for it is never beaten in it (a clash it is
/// in has it and any other winner pinned, so no single winner), so the
/// second pass beats only enrolments this read doesn't keep.
fn settled_clashes(
    opened: &[Opened],
    pinned: &BTreeSet<DeviceEnrolment>,
    removed: &BTreeSet<DeviceId>,
) -> Clashes {
    let first = clashing_enrolments(opened, pinned, removed);
    let mut least: BTreeMap<&[u8], &Opened> = BTreeMap::new();
    for o in opened {
        if let FleetRecord::Enrolment(enrolment) = &o.record
            && !first.beaten.contains(enrolment)
            && least
                .get(o.entry.key.as_slice())
                .is_none_or(|kept| o.entry < kept.entry)
        {
            least.insert(&o.entry.key, o);
        }
    }
    let mut kept = pinned.clone();
    kept.extend(least.values().filter_map(|o| match &o.record {
        FleetRecord::Enrolment(enrolment) => Some(enrolment.clone()),
        _ => None,
    }));
    clashing_enrolments(opened, &kept, removed)
}

/// The enrolments that clash, and of those, the ones a winner beat (in any
/// of their clashes).
#[derive(Default)]
struct Clashes {
    clashing: BTreeSet<DeviceEnrolment>,
    beaten: BTreeSet<DeviceEnrolment>,
}

/// Whether an opened entry counts.
fn counts(
    o: &Opened,
    roster: &BTreeMap<DeviceId, DeviceEnrolment>,
    removed: &BTreeSet<DeviceId>,
    clashing: &BTreeSet<DeviceEnrolment>,
    replacing: Option<&AccountReplacement>,
) -> Result<(), FleetRefused> {
    match &o.record {
        // The replacement's remover seals the new fleet key for the devices
        // it names, which count even where the read doesn't have the remover as a
        // current device: the replacement carries its enrolment, and under
        // the recovery key that is enough.
        FleetRecord::SuccessorSecrets(secrets)
            if replacing.is_some_and(|r| {
                r.reinstates(&o.signer, secrets) && r.remover().author_id() == o.entry.author
            }) =>
        {
            Ok(())
        }
        FleetRecord::Enrolment(enrolment) if removed.contains(&enrolment.device_id()) => {
            Err(FleetRefused::Removed)
        }
        FleetRecord::Enrolment(enrolment) if clashing.contains(enrolment) => {
            Err(FleetRefused::Clashing)
        }
        record if record.is_the_accounts() => Ok(()),
        record => {
            if removed.contains(&o.signer) {
                return Err(FleetRefused::Removed);
            }
            let bound = roster
                .get(&o.signer)
                .is_some_and(|device| device.author_id() == o.entry.author);
            if !bound {
                return Err(FleetRefused::Unbound);
            }
            if let FleetRecord::Holding(holding) = record
                && holding.peer_heads.iter().any(|(peer, _)| *peer == o.signer)
            {
                return Err(FleetRefused::SelfPeer);
            }
            if let FleetRecord::IssuedInvite(issued) = record
                && roster
                    .get(&o.signer)
                    .is_none_or(|device| device.endpoint_id() != *issued.invite.address.endpoint())
            {
                return Err(FleetRefused::ForeignInvite);
            }
            Ok(())
        }
    }
}

/// Refuses a Person's pin or a friendship's link that names a current device
/// which didn't make it. One that names no current device can't be told, and
/// doesn't count for its Person ([`kept_entries`]).
fn made_by_its_device(
    record: &FleetRecord,
    roster: &BTreeMap<DeviceId, DeviceEnrolment>,
    recovery: &[u8; RECOVERY_PUBLIC_KEY_BYTES],
) -> Result<(), FleetRefused> {
    let is_word = match record {
        FleetRecord::PersonPin(pin) => roster
            .get(&pin.verified_by())
            .is_none_or(|device| pin.is_word_of(device, recovery)),
        FleetRecord::FriendshipLink(link) => roster
            .get(&link.linked_by())
            .is_none_or(|device| link.is_word_of(device, recovery)),
        _ => true,
    };
    if is_word {
        Ok(())
    } else {
        Err(FleetRefused::NotItsMaker)
    }
}

/// Whether `record` decides who is on the roster: an enrolment, a
/// tombstone or an account replacement.
fn shapes_the_roster(record: &FleetRecord) -> bool {
    matches!(
        record,
        FleetRecord::Enrolment(_) | FleetRecord::Tombstone(_) | FleetRecord::AccountReplacement(_)
    )
}

/// Leaves in `lists` (the counting entries and the enrolments kept without
/// counting) only the entries whose signer's key one of them gives (an
/// enrolment, or a replacement's remover), refusing the rest as
/// [`StatementError::UnknownSigner`]. What a reader keeps is chosen from
/// these, so it reads back on its own: a statement checks only against its
/// signer's key, and a key from an entry that isn't kept (an enrolment
/// beaten by a pinned one) isn't there to check it with. Repeated
/// until nothing more goes, since a signer's own enrolment may be wrapped by
/// a signer that went.
fn signed_within(lists: &mut [&mut Vec<Opened>], refused: &mut Vec<Refusal>) {
    loop {
        let keys: BTreeSet<DeviceId> = lists
            .iter()
            .flat_map(|list| list.iter())
            .filter_map(|o| match &o.record {
                FleetRecord::Enrolment(enrolment) => Some(enrolment.device_id()),
                FleetRecord::AccountReplacement(replacement) => {
                    Some(replacement.remover().device_id())
                }
                _ => None,
            })
            .collect();
        let before = refused.len();
        for entries in lists.iter_mut() {
            entries.retain(|o| {
                let signed = keys.contains(&o.signer);
                if !signed {
                    refused.push(refusal(
                        &o.entry,
                        FleetRefused::Statement(StatementError::UnknownSigner),
                    ));
                }
                signed
            });
        }
        if refused.len() == before {
            return;
        }
    }
}

/// Keeps `o`, whose record comes `order` in its kind's own order (a time, an
/// epoch), if it outranks what `highest` has at `key`: by that
/// order, then one byte form over another, so every reader agrees, then the
/// least entry of copies of one record.
fn keep_highest<K: Ord>(highest: &mut BTreeMap<K, (u64, Opened)>, key: K, order: u64, o: Opened) {
    let bytes = |o: &Opened| Zeroizing::new(o.record.encode().expect("a decoded record encodes"));
    let outranks = |(best_order, best): &(u64, Opened)| {
        order
            .cmp(best_order)
            .then_with(|| bytes(&o).as_slice().cmp(bytes(best).as_slice()))
            .then_with(|| best.entry.cmp(&o.entry))
            .is_gt()
    };
    if highest.get(&key).is_none_or(outranks) {
        highest.insert(key, (order, o));
    }
}

/// What a reader keeps: for a device's word, the newest statement per
/// signer and slot (highest sequence, then the greater entry, so every
/// reader keeps the same one); for an enrolment, a tombstone or a
/// retirement, one entry per slot whoever signed its statement (the least,
/// likewise), since any copy carries the same record and a copier mustn't
/// be able to make a reader keep more; for each vault, the one entry
/// carrying its highest epoch wherever it sits; and for each Person, by each
/// device in `roster`, the one entry carrying its latest pin of them, and the
/// one carrying its highest epoch's link to their friendship, and one of each
/// for all the devices that aren't there.
fn kept_entries(
    counting: Vec<Opened>,
    roster: &BTreeMap<DeviceId, DeviceEnrolment>,
) -> Vec<Opened> {
    type CarrierRank = (u64, [u8; DOC_ID_BYTES], Reverse<FleetEntry>);
    let mut newest: BTreeMap<(DeviceId, Vec<u8>), Opened> = BTreeMap::new();
    // By Person and the current device that made it, if one did.
    let mut pins: BTreeMap<(PersonId, Option<DeviceId>), (u64, Opened)> = BTreeMap::new();
    let mut links: BTreeMap<(PersonId, Option<DeviceId>), (u64, Opened)> = BTreeMap::new();
    let current = |device: DeviceId| roster.contains_key(&device).then_some(device);
    let mut accounts: BTreeMap<Vec<u8>, Opened> = BTreeMap::new();
    let mut carriers: BTreeMap<VaultId, (CarrierRank, Opened)> = BTreeMap::new();
    for o in counting {
        match &o.record {
            FleetRecord::VaultEpoch(epoch) => {
                let rank = (epoch.epoch(), epoch.doc_id(), Reverse(o.entry.clone()));
                match carriers.get(&epoch.vault_id()) {
                    Some((best, _)) if *best >= rank => {}
                    _ => {
                        carriers.insert(epoch.vault_id(), (rank, o));
                    }
                }
            }
            FleetRecord::PersonPin(pin) => {
                let key = (pin.person_id(), current(pin.verified_by()));
                let order = pin.verified_at();
                keep_highest(&mut pins, key, order, o);
            }
            FleetRecord::FriendshipLink(link) => {
                let key = (link.person_id(), current(link.linked_by()));
                let order = link.place().epoch;
                keep_highest(&mut links, key, order, o);
            }
            record if record.is_the_accounts() => match accounts.get(&o.entry.key) {
                Some(current) if current.entry <= o.entry => {}
                _ => {
                    accounts.insert(o.entry.key.clone(), o);
                }
            },
            _ => {
                let slot = (o.signer, o.entry.key.clone());
                match newest.get(&slot) {
                    Some(current)
                        if (current.sequence, &current.entry) >= (o.sequence, &o.entry) => {}
                    _ => {
                        newest.insert(slot, o);
                    }
                }
            }
        }
    }
    let mut kept: Vec<Opened> = newest
        .into_values()
        .chain(accounts.into_values())
        .chain(carriers.into_values().map(|(_, carrier)| carrier))
        .chain(pins.into_values().map(|(_, latest)| latest))
        .chain(links.into_values().map(|(_, highest)| highest))
        .collect();
    kept.sort_by(|a, b| a.entry.cmp(&b.entry));
    kept
}

/// Whether each current device should sync `vault`, as the latest switch
/// intent for it says, with its writer, in ascending order of device id.
fn switches(
    kept: &[Opened],
    roster_devices: &BTreeMap<DeviceId, DeviceEnrolment>,
    vault: &VaultId,
) -> Vec<DeviceSwitch> {
    roster_devices
        .keys()
        .filter_map(|device| {
            latest(kept.iter().filter_map(|o| match &o.record {
                FleetRecord::SwitchIntent(intent)
                    if intent.vault_id == *vault && intent.device_id == *device =>
                {
                    Some((o, (intent.on, o.signer)))
                }
                _ => None,
            }))
            .map(|(on, by)| DeviceSwitch {
                device_id: *device,
                on,
                by,
            })
        })
        .collect()
}

/// The latest of several records any device may set: highest sequence, then
/// higher signer.
fn latest<'a, T>(candidates: impl Iterator<Item = (&'a Opened, T)>) -> Option<T> {
    candidates
        .max_by(|(a, _), (b, _)| (a.sequence, a.signer).cmp(&(b.sequence, b.signer)))
        .map(|(_, record)| record)
}

/// What the view needs to say where the account went.
struct Successors {
    doc_id: [u8; DOC_ID_BYTES],
    identity: KeyId,
    /// The check that names the document read under the key it was read
    /// with.
    own_check: [u8; SUCCESSOR_CHECK_BYTES],
    account_records: Vec<FleetRecord>,
    replacing: Option<AccountReplacement>,
    enrolled: Vec<DeviceEnrolment>,
}

/// The account's keys replaced from document `doc_id`, if they have been:
/// the highest of the authorised replacements leaving it, by rank
/// ([`AccountReplacement::rank`]), then by check, then subject
/// (so a twin, the same successor signed again, can't flap). Its
/// remover's enrolment travels in it, so it counts for following the
/// replacement even if the old identity key signed an enrolment clashing
/// with it, and, under the recovery key, even if that key tombstoned the
/// remover.
fn replacing(opened: &[Opened], doc_id: &[u8; DOC_ID_BYTES]) -> Option<AccountReplacement> {
    highest_replacement(opened.iter().filter_map(|o| match &o.record {
        FleetRecord::AccountReplacement(replacement) if replacement.successor().leaves(doc_id) => {
            Some(&**replacement)
        }
        _ => None,
    }))
}

/// The highest of `replacements`, as [`replacing`] ranks them. Two that
/// differ only in their authority's signature (the recovery key's is
/// hedged) tie, and the later one comes back: the same replacement by
/// [`AccountReplacement::is_same_as`], and since [`replacing`] passes the
/// entries in their sorted order, the same one for every reader of one set
/// of entries.
pub(super) fn highest_replacement<'a>(
    replacements: impl Iterator<Item = &'a AccountReplacement>,
) -> Option<AccountReplacement> {
    replacements
        .max_by_key(|replacement| {
            (
                replacement.rank(),
                replacement.successor().check(),
                replacement.subject(),
            )
        })
        .cloned()
}

/// Each vault's highest epoch statement among what was kept, the later
/// document breaking a tie.
fn highest_epochs(kept: &[Opened]) -> BTreeMap<VaultId, VaultEpoch> {
    let mut epochs: BTreeMap<VaultId, VaultEpoch> = BTreeMap::new();
    for o in kept {
        if let FleetRecord::VaultEpoch(epoch) = &o.record {
            let highest = epochs
                .entry(epoch.vault_id())
                .or_insert_with(|| epoch.clone());
            if (epoch.epoch(), epoch.doc_id()) > (highest.epoch(), highest.doc_id()) {
                highest.clone_from(epoch);
            }
        }
    }
    epochs
}

/// Each signer's newest sequence in each record slot, among what was kept.
fn newest_sequences(kept: &[Opened]) -> BTreeMap<(DeviceId, Vec<u8>), u64> {
    let mut sequences = BTreeMap::new();
    for o in kept {
        let sequence = sequences
            .entry((o.signer, o.record.slot()))
            .or_insert(o.sequence);
        *sequence = (*sequence).max(o.sequence);
    }
    sequences
}

/// This document's epoch and the document it moved here from, its
/// successor and that successor's secrets from current devices, from what
/// is kept. A successor counts only in the document it leaves: one copied
/// into any other (a later document's, put back into an earlier one) is no
/// successor there.
#[allow(clippy::type_complexity)] // one private helper's parts, named at its call
fn successor_view(
    kept: &[Opened],
    roster_devices: &BTreeMap<DeviceId, DeviceEnrolment>,
    doc_id: &[u8; DOC_ID_BYTES],
    own_check: &[u8; SUCCESSOR_CHECK_BYTES],
    replacing: Option<&AccountReplacement>,
) -> (
    Option<u64>,
    Option<[u8; DOC_ID_BYTES]>,
    Option<FleetSuccessor>,
    Vec<(DeviceId, SuccessorSecrets)>,
) {
    let all_successors = || {
        kept.iter().filter_map(|o| match &o.record {
            FleetRecord::FleetSuccessor(successor) => Some(successor.clone()),
            _ => None,
        })
    };
    let own = all_successors()
        .filter(|successor| successor.check() == *own_check)
        .max_by_key(|own| (own.epoch(), own.previous()));
    let epoch = own.as_ref().map(FleetSuccessor::epoch);
    let previous = own.as_ref().map(FleetSuccessor::previous);
    // A replacement outranks any plain successor, and only its remover's
    // secrets count for it: from a current remover, or under the recovery
    // key from one the read doesn't have as current (its enrolment is
    // missing here, or clashes).
    let successor = replacing.map(AccountReplacement::successor).or_else(|| {
        all_successors()
            .filter(|successor| successor.leaves(doc_id))
            .max_by_key(|successor| (successor.epoch(), successor.check()))
    });
    // Of changes that wait for a yes, which one the user means isn't known
    // here: every one's are shown.
    let sealed_for_a_waiting_change = |sealer: &DeviceId, secrets: &SuccessorSecrets| {
        kept.iter().any(|o| {
            matches!(&o.record, FleetRecord::AccountReplacement(change)
                if change.needs_yes()
                    && change.successor().leaves(doc_id)
                    && change.sealed_by_remover(sealer, secrets))
        })
    };
    let counts_for =
        |sealer: &DeviceId, secrets: &SuccessorSecrets, successor: &FleetSuccessor| match replacing
        {
            Some(r) if r.needs_yes() => {
                sealed_for_a_waiting_change(sealer, secrets) && roster_devices.contains_key(sealer)
            }
            Some(r) => {
                r.reinstates(sealer, secrets)
                    || (r.sealed_by_remover(sealer, secrets) && roster_devices.contains_key(sealer))
            }
            None => secrets.is_for(successor) && roster_devices.contains_key(sealer),
        };
    let mut successor_secrets: Vec<(DeviceId, SuccessorSecrets)> = successor
        .as_ref()
        .map(|successor| {
            kept.iter()
                .filter_map(|o| match &o.record {
                    FleetRecord::SuccessorSecrets(secrets)
                        if counts_for(&o.signer, secrets, successor) =>
                    {
                        Some((o.signer, secrets.clone()))
                    }
                    _ => None,
                })
                .collect()
        })
        .unwrap_or_default();
    successor_secrets.sort_by_key(|(sealer, secrets)| (*sealer, secrets.member()));
    (epoch, previous, successor, successor_secrets)
}

fn view(
    kept: &[Opened],
    roster_devices: BTreeMap<DeviceId, DeviceEnrolment>,
    removed: BTreeSet<DeviceId>,
    people: PeopleIndex,
    successors: Successors,
) -> FleetView {
    let (epoch, previous, successor, successor_secrets) = successor_view(
        kept,
        &roster_devices,
        &successors.doc_id,
        &successors.own_check,
        successors.replacing.as_ref(),
    );

    let devices = roster_devices
        .values()
        .map(|enrolment| {
            let id = enrolment.device_id();
            FleetDevice {
                enrolment: enrolment.clone(),
                name: latest(kept.iter().filter_map(|o| match &o.record {
                    FleetRecord::DeviceName(name) if name.device_id == id => {
                        Some((o, name.name.clone()))
                    }
                    _ => None,
                })),
                info: latest(kept.iter().filter_map(|o| match &o.record {
                    FleetRecord::DeviceInfo(info) if o.signer == id => Some((o, info.clone())),
                    _ => None,
                })),
            }
        })
        .collect();

    let epochs = highest_epochs(kept);
    let unindexed = unindexed(kept, &epochs, &roster_devices);
    let vaults = epochs
        .into_values()
        .map(|epoch| {
            let id = epoch.vault_id();
            let members = members(kept, &roster_devices, &epoch);
            let holdings = roster_devices
                .keys()
                .filter_map(|device| {
                    latest(kept.iter().filter_map(|o| match &o.record {
                        FleetRecord::Holding(holding)
                            if o.signer == *device && holding.vault_id == id =>
                        {
                            Some((o, holding.clone()))
                        }
                        _ => None,
                    }))
                    .map(|mut holding| {
                        // A peer is a claim about a device; only current
                        // devices' copies are anyone's to count.
                        holding
                            .peer_heads
                            .retain(|(peer, _)| roster_devices.contains_key(peer));
                        (*device, holding)
                    })
                })
                .collect();
            FleetVault {
                vault_id: id,
                epoch: epoch.epoch(),
                doc_id: epoch.doc_id(),
                checks: epoch.checks(),
                moved_from: epoch.moved_from().to_vec(),
                look: latest(kept.iter().filter_map(|o| match &o.record {
                    FleetRecord::VaultLook(look) if look.vault_id == id => Some((o, look.clone())),
                    _ => None,
                })),
                holdings,
                members,
                sealed_ahead: sealed_ahead(kept, &roster_devices, &id, epoch.epoch()),
                carried: carried(kept, &roster_devices, &EpochBinding::from(&epoch)),
                switches: switches(kept, &roster_devices, &id),
                passwords: passwords(kept, &epoch.binding()),
            }
        })
        .collect();

    let settings = settings(kept);
    let any_device_words = any_device_words(kept);

    let sealed_account_keys = sealed_account_keys(kept, &roster_devices);
    let roster = Roster::from_checked(roster_devices.into_values().collect())
        .expect("clashing enrolments are left out of the roster");
    FleetView {
        doc_id: successors.doc_id,
        identity: successors.identity,
        epoch,
        previous,
        successor: successor.map(Box::new),
        successor_secrets,
        account_records: successors.account_records,
        devices,
        removed: removed.into_iter().collect(),
        vaults,
        unindexed,
        settings,
        any_device_words,
        people,
        roster,
        sealed_account_keys,
        replacing: successors.replacing.map(Box::new),
        enrolled: successors.enrolled,
        sequences: newest_sequences(kept),
    }
}

/// The replacement account keys current devices sealed, by sealer then
/// member.
fn sealed_account_keys(
    kept: &[Opened],
    roster_devices: &BTreeMap<DeviceId, DeviceEnrolment>,
) -> Vec<(DeviceId, SealedAccountKeys)> {
    let mut sealed_account_keys: Vec<(DeviceId, SealedAccountKeys)> = kept
        .iter()
        .filter_map(|o| match &o.record {
            FleetRecord::SealedAccountKeys(sealed) if roster_devices.contains_key(&o.signer) => {
                Some((o.signer, SealedAccountKeys::clone(sealed)))
            }
            _ => None,
        })
        .collect();
    sealed_account_keys.sort_by_key(|(sealer, sealed)| (*sealer, sealed.member()));
    sealed_account_keys
}

/// The settings, each the latest set, in ascending order of name.
fn settings(kept: &[Opened]) -> Vec<FleetSetting> {
    let names: BTreeSet<&str> = kept
        .iter()
        .filter_map(|o| match &o.record {
            FleetRecord::Setting(setting) => Some(setting.name.as_str()),
            _ => None,
        })
        .collect();
    names
        .into_iter()
        .filter_map(|name| {
            latest(kept.iter().filter_map(|o| match &o.record {
                FleetRecord::Setting(setting) if setting.name == name => Some((o, setting)),
                _ => None,
            }))
            .map(|setting| FleetSetting {
                name: setting.name.clone(),
                value: setting.value.clone(),
            })
        })
        .collect()
}

/// What each device last said of each thing any device may set.
fn any_device_words(kept: &[Opened]) -> Vec<DeviceWord> {
    kept.iter()
        .filter(|o| {
            matches!(
                o.record,
                FleetRecord::DeviceName(_)
                    | FleetRecord::VaultLook(_)
                    | FleetRecord::Setting(_)
                    | FleetRecord::PersonName(_)
            )
        })
        .map(|o| DeviceWord {
            by: o.signer,
            sequence: o.sequence,
            record: o.record.clone(),
        })
        .collect()
}

/// What the entries that count make moot, so a reader doesn't keep it.
struct Moot {
    people: MootPeople,
    removed: BTreeSet<DeviceId>,
    /// Each vault's highest epoch.
    epochs: BTreeMap<VaultId, u64>,
}

impl Moot {
    fn of(
        counting: &[Opened],
        removed: &BTreeSet<DeviceId>,
        roster: &BTreeMap<DeviceId, DeviceEnrolment>,
    ) -> Self {
        let mut epochs: BTreeMap<VaultId, u64> = BTreeMap::new();
        for o in counting {
            if let FleetRecord::VaultEpoch(epoch) = &o.record {
                let highest = epochs.entry(epoch.vault_id()).or_insert(epoch.epoch());
                *highest = (*highest).max(epoch.epoch());
            }
        }
        Self {
            people: MootPeople::of(counting, roster),
            removed: removed.clone(),
            epochs,
        }
    }

    /// Whether a record is moot: a settled Person's invite, or anything of a
    /// removed one (see [`MootPeople::makes_moot`]), a vault's secrets below its epoch or for
    /// a removed device, a vault's password below its epoch, a removed device's successor secrets or sealed account keys, or a vault's carried members below
    /// its epoch. Secrets, passwords and carried members above
    /// the epoch this reader has are kept: the epoch's record may not have
    /// reached it yet.
    fn makes_moot(&self, record: &FleetRecord) -> bool {
        match record {
            FleetRecord::VaultSecrets(secrets) => {
                self.removed.contains(&secrets.member())
                    || self
                        .epochs
                        .get(&secrets.vault_id())
                        .is_some_and(|epoch| secrets.epoch() < *epoch)
            }
            FleetRecord::VaultPassword(password) => self
                .epochs
                .get(&password.vault_id())
                .is_some_and(|epoch| password.epoch() < *epoch),
            FleetRecord::SuccessorSecrets(secrets) => self.removed.contains(&secrets.member()),
            FleetRecord::SealedAccountKeys(sealed) => self.removed.contains(&sealed.member()),
            FleetRecord::CarriedMembers(carried) => self
                .epochs
                .get(&carried.vault_id())
                .is_some_and(|epoch| carried.epoch() < *epoch),
            record => self.people.makes_moot(record),
        }
    }
}

/// A vault's members at `epoch`, from what is kept: each current device
/// some current device wrote the vault's secrets for at that epoch, with
/// every such writer's.
fn members(
    kept: &[Opened],
    roster: &BTreeMap<DeviceId, DeviceEnrolment>,
    epoch: &VaultEpoch,
) -> Vec<VaultMember> {
    let mut members: BTreeMap<DeviceId, Vec<(DeviceId, VaultSecrets)>> = BTreeMap::new();
    for o in kept {
        if let FleetRecord::VaultSecrets(secrets) = &o.record
            && secrets.is_at(&epoch.into())
            && roster.contains_key(&secrets.member())
        {
            members
                .entry(secrets.member())
                .or_default()
                .push((o.signer, secrets.clone()));
        }
    }
    members
        .into_iter()
        .map(|(device_id, mut sealed)| {
            // Kept holds one per writer and slot, so sealers are distinct.
            sealed.sort_by_key(|(sealer, _)| *sealer);
            VaultMember { device_id, sealed }
        })
        .collect()
}

/// The password records of the vault at `epoch`, from what is kept (each a
/// current device's own), by writer. A writer has two at most, one a slot.
fn passwords(kept: &[Opened], epoch: &EpochBinding) -> Vec<(DeviceId, VaultPassword)> {
    let mut passwords: Vec<_> = kept
        .iter()
        .filter_map(|o| match &o.record {
            FleetRecord::VaultPassword(password) if password.is_at(epoch) => {
                Some((o.signer, (**password).clone()))
            }
            _ => None,
        })
        .collect();
    passwords.sort_by_key(|(writer, _)| *writer);
    passwords
}

/// The current devices some current device sealed vault `vault_id`'s
/// secrets for above epoch `epoch`, and the devices that sealed them, from
/// what is kept, each with the epoch
/// it was sealed at, in ascending order of device, then epoch and document.
fn sealed_ahead(
    kept: &[Opened],
    roster: &BTreeMap<DeviceId, DeviceEnrolment>,
    vault_id: &VaultId,
    epoch: u64,
) -> Vec<(DeviceId, EpochBinding)> {
    kept.iter()
        .filter_map(|o| match &o.record {
            FleetRecord::VaultSecrets(secrets)
                if secrets.vault_id() == *vault_id && secrets.epoch() > epoch =>
            {
                Some((o.signer, secrets))
            }
            _ => None,
        })
        // The member it was sealed for, and its sealer, who knows what it sealed.
        .flat_map(|(sealer, secrets)| {
            [secrets.member(), sealer].map(|device| (device, secrets.epoch(), secrets.doc_id()))
        })
        .filter(|(device, _, _)| roster.contains_key(device))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .map(|(member, epoch, doc_id)| {
            (
                member,
                EpochBinding {
                    vault_id: *vault_id,
                    doc_id,
                    epoch,
                },
            )
        })
        .collect()
}

/// The current devices the account's carried members name for the vault at
/// `binding`, from what is kept, in ascending order.
fn carried(
    kept: &[Opened],
    roster: &BTreeMap<DeviceId, DeviceEnrolment>,
    binding: &EpochBinding,
) -> Vec<DeviceId> {
    kept.iter()
        .filter_map(|o| match &o.record {
            FleetRecord::CarriedMembers(carried) if carried.counts_at(binding) => {
                Some(carried.members())
            }
            _ => None,
        })
        .flatten()
        .filter(|member| roster.contains_key(*member))
        .copied()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

/// Which People a pin, a retirement or a removal settles, from the entries
/// that count: what else is about them is moot.
struct MootPeople {
    removed: BTreeSet<PersonId>,
    /// Those with a pin, whichever device made it.
    pinned: BTreeSet<PersonId>,
    /// The ids of the invites those pins came of.
    accepted: BTreeSet<PersonId>,
    retired: BTreeSet<PersonId>,
    /// Those with a current device's pin, and with a current device's link.
    verified: BTreeSet<PersonId>,
    linked: BTreeSet<PersonId>,
    current: BTreeSet<DeviceId>,
}

impl MootPeople {
    fn of(counting: &[Opened], roster: &BTreeMap<DeviceId, DeviceEnrolment>) -> Self {
        let mut removed = BTreeSet::new();
        let mut pinned = BTreeSet::new();
        let mut accepted = BTreeSet::new();
        let mut retired = BTreeSet::new();
        let mut verified = BTreeSet::new();
        let mut linked = BTreeSet::new();
        for o in counting {
            match &o.record {
                FleetRecord::PersonRemoved(person) => {
                    removed.insert(person.person_id());
                }
                FleetRecord::PersonPin(pin) => {
                    pinned.insert(pin.person_id());
                    accepted.insert(pin.invited_as());
                    if roster.contains_key(&pin.verified_by()) {
                        verified.insert(pin.person_id());
                    }
                }
                FleetRecord::FriendshipLink(link) if roster.contains_key(&link.linked_by()) => {
                    linked.insert(link.person_id());
                }
                FleetRecord::PersonRetired(person) => {
                    retired.insert(person.person_id());
                }
                _ => {}
            }
        }
        Self {
            removed,
            pinned,
            accepted,
            retired,
            verified,
            linked,
            current: roster.keys().copied().collect(),
        }
    }

    fn is_settled(&self, person: &PersonId) -> bool {
        [&self.removed, &self.pinned, &self.accepted, &self.retired]
            .iter()
            .any(|settled| settled.contains(person))
    }

    /// Whether a record is moot: any settled Person's invite, and the name
    /// given with one, which a pin's Person has under an id of their own. A
    /// removal is final, so everything else of a removed Person is. So is a
    /// pin or a link of a device no longer in the account beside one that
    /// counts.
    fn makes_moot(&self, record: &FleetRecord) -> bool {
        match record {
            FleetRecord::PersonPin(pin) => {
                let person = pin.person_id();
                self.removed.contains(&person)
                    || (self.verified.contains(&person)
                        && !self.current.contains(&pin.verified_by()))
            }
            FleetRecord::PersonRetired(person) => self.removed.contains(&person.person_id()),
            FleetRecord::PersonName(name) => {
                let person = &name.person_id;
                self.removed.contains(person)
                    || (self.is_settled(person) && !self.pinned.contains(person))
            }
            FleetRecord::FriendshipLink(link) => {
                let person = link.person_id();
                self.removed.contains(&person)
                    || (self.linked.contains(&person) && !self.current.contains(&link.linked_by()))
            }
            FleetRecord::IssuedInvite(issued) => self.is_settled(&issued.person_id),
            FleetRecord::ReceivedInvite(received) => self.is_settled(&received.person_id),
            _ => false,
        }
    }

    /// The removals, each with the devices that wrote it, by Person.
    fn removals(counting: &[Opened]) -> Vec<RemovedPerson> {
        let mut removals: BTreeMap<Vec<u8>, RemovedPerson> = BTreeMap::new();
        for o in counting {
            if let FleetRecord::PersonRemoved(removal) = &o.record {
                removals
                    .entry(removal.subject())
                    .or_insert_with(|| RemovedPerson {
                        removal: removal.clone(),
                        written_by: BTreeSet::new(),
                    })
                    .written_by
                    .insert(o.signer);
            }
        }
        removals.into_values().collect()
    }

    /// The retired and removed People whom a device's own word names, each
    /// with that device: whoever wrote it here, it is the device that made a
    /// pin or a link that would bring it to another document. A removal names
    /// those whose word it ends too, which this document may never have had.
    fn still_named(&self, counting: &[Opened]) -> BTreeSet<(PersonId, DeviceId)> {
        let mut named = BTreeSet::new();
        for o in counting {
            match &o.record {
                FleetRecord::IssuedInvite(issued) => {
                    named.insert((issued.person_id, o.signer));
                }
                FleetRecord::ReceivedInvite(received) => {
                    named.insert((received.person_id, o.signer));
                }
                FleetRecord::PersonRemoved(removal) => {
                    let person = removal.person_id();
                    named.extend(removal.word_of().iter().map(|device| (person, *device)));
                }
                record => named.extend(word_on_person(record)),
            }
        }
        named.retain(|(person, _)| self.removed.contains(person) || self.retired.contains(person));
        named
    }

    /// Issued invites to settled People, by issuing device.
    fn spent_invites(&self, counting: &[Opened]) -> Vec<SpentInvite> {
        let spent: BTreeSet<SpentInvite> = counting
            .iter()
            .filter_map(|o| match &o.record {
                FleetRecord::IssuedInvite(issued) if self.is_settled(&issued.person_id) => {
                    Some(SpentInvite {
                        issued_by: o.signer,
                        invite_id: issued.invite.invite_id,
                    })
                }
                _ => None,
            })
            .collect();
        spent.into_iter().collect()
    }
}

/// Whom a pin or a link is about, and the device whose word it is, whoever
/// wrote it.
fn word_on_person(record: &FleetRecord) -> Option<(PersonId, DeviceId)> {
    match record {
        FleetRecord::PersonPin(pin) => Some((pin.person_id(), pin.verified_by())),
        FleetRecord::FriendshipLink(link) => Some((link.person_id(), link.linked_by())),
        _ => None,
    }
}

/// How many of `kept` one device writes about People when it moves the
/// account: one a slot, whoever wrote it here. Each Person not retired nor
/// removed counts as [`ENTRIES_PER_PERSON`] at least, so whoever was let in
/// as an invite has room to be verified, named and linked.
fn people_entries(kept: &[Opened]) -> usize {
    let mut slots: BTreeMap<PersonId, BTreeSet<Vec<u8>>> = BTreeMap::new();
    let mut ended: BTreeSet<PersonId> = BTreeSet::new();
    for o in kept {
        let person = match &o.record {
            FleetRecord::PersonPin(pin) => pin.person_id(),
            FleetRecord::FriendshipLink(link) => link.person_id(),
            FleetRecord::PersonName(name) => name.person_id,
            FleetRecord::IssuedInvite(invite) => invite.person_id,
            FleetRecord::ReceivedInvite(invite) => invite.person_id,
            FleetRecord::PersonRetired(end) => {
                ended.insert(end.person_id());
                end.person_id()
            }
            FleetRecord::PersonRemoved(end) => {
                ended.insert(end.person_id());
                end.person_id()
            }
            _ => continue,
        };
        slots.entry(person).or_default().insert(o.record.slot());
    }
    slots
        .into_iter()
        .map(|(person, slots)| {
            let least = if ended.contains(&person) {
                0
            } else {
                ENTRIES_PER_PERSON
            };
            slots.len().max(least)
        })
        .sum()
}

/// The People index, from what is kept (in which moot records are gone).
fn people(kept: &[Opened], roster: &BTreeMap<DeviceId, DeviceEnrolment>) -> Vec<FleetPerson> {
    let mut ids: BTreeSet<PersonId> = BTreeSet::new();
    let mut retired: BTreeSet<PersonId> = BTreeSet::new();
    let mut pins: BTreeMap<PersonId, Vec<&PersonPin>> = BTreeMap::new();
    let mut links: BTreeMap<PersonId, Vec<&FriendshipLink>> = BTreeMap::new();
    let mut issued: BTreeMap<PersonId, Vec<(DeviceId, IssuedInvite)>> = BTreeMap::new();
    let mut received: BTreeMap<PersonId, Vec<(DeviceId, ReceivedInvite)>> = BTreeMap::new();
    for o in kept {
        match &o.record {
            // Kept holds each current device's, or, where none has one, one
            // that doesn't count.
            FleetRecord::FriendshipLink(link) => {
                links.entry(link.person_id()).or_default().push(link);
            }
            FleetRecord::PersonPin(pin) => {
                ids.insert(pin.person_id());
                pins.entry(pin.person_id()).or_default().push(pin);
            }
            FleetRecord::PersonRetired(person) => {
                retired.insert(person.person_id());
            }
            FleetRecord::IssuedInvite(invite) => {
                ids.insert(invite.person_id);
                issued
                    .entry(invite.person_id)
                    .or_default()
                    .push((o.signer, invite.clone()));
            }
            FleetRecord::ReceivedInvite(invite) => {
                ids.insert(invite.person_id);
                received
                    .entry(invite.person_id)
                    .or_default()
                    .push((o.signer, invite.clone()));
            }
            _ => {}
        }
    }
    ids.into_iter()
        .filter_map(|id| {
            let mut friendship = None;
            let mut left_link = None;
            let pin = pins.remove(&id).and_then(|pins| {
                pins.into_iter()
                    .max_by_key(|pin| (pin.verified_at(), pin.verified_by()))
            });
            let state = if let Some(pin) = pin.filter(|p| roster.contains_key(&p.verified_by())) {
                let link = links.remove(&id).and_then(|links| {
                    links
                        .into_iter()
                        .max_by_key(|link| (link.place().epoch, link.linked_by()))
                });
                match link {
                    Some(link) if roster.contains_key(&link.linked_by()) => {
                        friendship = Some(link.clone());
                    }
                    left => left_link = left.cloned(),
                }
                PersonState::Connected(Box::new(pin.clone()))
            } else if let Some(pin) = pin {
                PersonState::VerifyAgain(Box::new(pin.clone()))
            } else if retired.contains(&id) {
                return None;
            } else if let Some(mut invites) = issued.remove(&id) {
                invites.sort_by_key(|(device, invite)| (*device, invite.invite.invite_id));
                if invites.iter().any(|(_, invite)| invite.opened_by.is_some()) {
                    PersonState::AwaitingVerification(invites)
                } else {
                    PersonState::Invited(invites)
                }
            } else {
                let mut invites = received.remove(&id)?;
                invites.sort_by_key(|(device, invite)| (*device, invite.invite.invite_id));
                PersonState::TheyInvited(invites)
            };
            Some(FleetPerson {
                person_id: id,
                name: latest(kept.iter().filter_map(|o| match &o.record {
                    FleetRecord::PersonName(name) if name.person_id == id => {
                        Some((o, name.name.clone()))
                    }
                    _ => None,
                })),
                state,
                friendship,
                left_link,
            })
        })
        .collect()
}
