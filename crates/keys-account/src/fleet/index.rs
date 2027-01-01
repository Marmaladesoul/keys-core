//! Putting a vault into the account's vault index, and a device taking its
//! part in an indexed vault it holds.
//!
//! **Indexing** ([`plan_index`]) is the account's word that a vault syncs
//! through a document: the account identity key signs the vault's first
//! epoch ([`VaultEpoch`]) naming the document the vault already syncs
//! through, and the device indexing it, which holds the vault, seals itself
//! the vault's secrets there and says what it holds. From then on the vault
//! is the account's: a removal of the indexing device re-keys it, a device
//! switching it off says so with a released holding, and the document has
//! standing (a device may publish to it before merging another's copy).
//! Removing another device that syncs the vault re-keys it only once that
//! device has taken its part: until then nothing in the fleet ties it to
//! the vault, so a removal neither re-keys the vault nor refuses for it.
//!
//! **Taking part** ([`plan_take_part`]) is what every other device that
//! holds an indexed vault does for itself: it seals itself the vault's
//! secrets at the current epoch and says what it holds, so it is a member
//! that a removal of it re-keys. A device seals only to itself here, which
//! gives it nothing it didn't have: it already holds the document's ticket
//! and the vault's keyfile, and it takes the password key from a seal some
//! member made for it. One that holds the vault with no such seal says only
//! that it holds it (enough for a removal of it to re-key the vault), until
//! a member switches the vault on for it. Sealing to another device is the
//! user's choice of that device, and isn't done here.
//!
//! **The vault's password** ([`super::password`]) goes in with the vault:
//! indexing mints the password key and writes the first version. Taking
//! part writes this device's own copy of the current version, once this
//! device's password is that one.
//!
//! Both are pure: they plan records for the device to write, in order, from
//! the read it is given, and never read the member list or another device's
//! word as a reason to seal to anyone.

use std::collections::BTreeMap;

use keys_pairing::vault_seal::{KEYFILE_KEY_BYTES, PasswordKey, VaultFactors, VaultSealError};
use keys_pairing::{AccountKeys, DeviceVaultKey};
use zeroize::Zeroizing;

use super::intent::SwitchIntent;
use super::limits::AccountFull;
use super::password::{PasswordSlot, PasswordVersion, VaultPassword};
use super::password_change::own_password;
use super::read::{FleetVault, FleetView};
use super::record::{
    DeviceId, FleetRecord, HeadHash, Holding, MAX_PEER_HEADS, VaultEpoch, VaultId, move_keys,
};
use super::secrets::{EpochBinding, HeldSecrets, SealSecretsError, VaultSecrets};
use crate::DeviceEnrolment;
use crate::statement::DOC_ID_BYTES;
use crate::ticket::WriteAccess;

/// The epoch a vault is indexed at: the first. A re-key moves it on from
/// here, one at a time.
pub const FIRST_VAULT_EPOCH: u64 = 1;

/// A vault this device holds, as it keeps it: its id in the account, the
/// write ticket of the document it syncs through, the keyfile's key and the
/// master password.
pub struct HeldVault<'a> {
    pub vault_id: VaultId,
    pub ticket: &'a [u8],
    pub keyfile_key: &'a [u8; KEYFILE_KEY_BYTES],
    pub password: &'a [u8],
}

/// What a device has of a vault's copies, for the holding it writes: the
/// head of its own copy, once it has published one, and the latest head it
/// has merged from each peer.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Heads {
    pub own: Option<HeadHash>,
    pub peers: Vec<(DeviceId, HeadHash)>,
    /// What the device said before that it had merged may be gone from its
    /// copy since: only `own` and `peers` are said.
    pub claims_void: bool,
}

/// Why a vault can't be indexed as asked.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum IndexRefused {
    /// The account keys given aren't the ones that enrolled this device.
    #[error("the account keys aren't the ones that enrolled this device")]
    NotTheAccount,
    /// This device isn't a current device of the account.
    #[error("this device isn't a current device of the account")]
    NotCurrent,
    /// The ticket isn't the write ticket of the vault's document.
    #[error("the ticket isn't the write ticket of the vault's document")]
    TicketNotForDocument,
    /// The account already indexes the document as another vault, and
    /// doesn't index this vault id at all.
    #[error("the document is already another vault's")]
    DocIndexedAsAnother(VaultId),
    /// The account indexes the vault on another document: a re-key moved it
    /// on (this device takes up the new epoch instead), or the vault id is
    /// another vault's.
    #[error("the vault is indexed on another document")]
    IndexedElsewhere,
    /// A re-key moved the vault with this id off the document, as its
    /// current epoch proves: the document is abandoned, not a new vault.
    /// Given only for a vault id the index doesn't hold: name the vault by
    /// this id and take its re-key up, or pair it again. The caller asks
    /// only for a vault named by no id or by an id it handed out, never by
    /// one that left the account.
    #[error("a re-key moved a vault off the document")]
    DocMovedOff(VaultId),
    /// The keyfile key the vault opens with here isn't the one the account
    /// committed to for the vault's current epoch: the vault's keyfile
    /// changed without a re-key (which is how a vault's keyfile changes for
    /// its members), or this device hasn't taken up the keyfile a re-key
    /// sealed it.
    #[error("the vault's keyfile key isn't the one the account committed to")]
    KeyfileDiffers,
    /// The vault isn't indexed, and the account indexes the most vaults it
    /// may ([`super::MAX_ACCOUNT_VAULTS`]): a vault already indexed is
    /// still finished or taken part in.
    #[error(transparent)]
    Full(#[from] AccountFull),
    /// The master password the vault opens with here isn't the vault's
    /// current one in the account.
    #[error("the vault's password isn't the account's current one")]
    PasswordDiffers,
    #[error(transparent)]
    Seal(#[from] SealSecretsError),
}

impl From<VaultSealError> for IndexRefused {
    fn from(error: VaultSealError) -> Self {
        Self::Seal(error.into())
    }
}

/// The records that put `vault` into the account's index on `doc_id`, the
/// document it syncs through, written by this device (`me`), as read in
/// `view`, in the order to write them: this device's secrets for it, sealed to
/// itself with its vault key, and its password, both under a password key
/// minted here; then the account's first epoch of the vault, signed by
/// `account`, which is what indexes it; and this device's holding, with
/// `heads`. `write_access` reads a ticket: what it gives, if it is a write
/// ticket.
///
/// The epoch comes after what only this device has, as the password key is
/// nowhere but in its seal: cut short before the epoch, nothing is indexed,
/// and asking again mints another and writes them all again. Cut short after
/// it, asking again plans only what the read doesn't show yet.
///
/// # Errors
/// [`IndexRefused`].
#[allow(clippy::too_many_arguments)]
pub fn plan_index(
    view: &FleetView,
    account: &AccountKeys,
    me: &DeviceEnrolment,
    vault_key: &DeviceVaultKey,
    vault: &HeldVault<'_>,
    doc_id: &[u8; DOC_ID_BYTES],
    heads: Heads,
    write_access: impl Fn(&[u8]) -> Option<WriteAccess>,
) -> Result<Vec<FleetRecord>, IndexRefused> {
    if DeviceEnrolment::open(&me.to_bytes(), &account.identity_public_key()).is_err() {
        return Err(IndexRefused::NotTheAccount);
    }
    check_current(view, me)?;
    let access = write_access(vault.ticket)
        .filter(|access| access.doc_id == *doc_id)
        .ok_or(IndexRefused::TicketNotForDocument)?;
    // The vault's own entry first: a vault the index holds is finished
    // where it is indexed, or refused naming nothing, whatever other vault
    // the index puts on its document. Only a vault the index doesn't hold
    // is told another vault's id there (the caller gates out an id that
    // left the account); the old identity key can sign any vault onto any
    // document, and a client renaming an indexed vault to that id would
    // publish under it.
    if let Some(current) = view.vaults.iter().find(|v| v.vault_id == vault.vault_id) {
        if current.doc_id != *doc_id {
            return Err(IndexRefused::IndexedElsewhere);
        }
        let part = part_in(view, current, me, vault_key, vault, &access, heads)?;
        return if part.password == HeldPassword::Differs {
            Err(IndexRefused::PasswordDiffers)
        } else {
            Ok(part.records)
        };
    }
    if let Some(other) = view.vaults.iter().find(|v| v.doc_id == *doc_id) {
        return Err(IndexRefused::DocIndexedAsAnother(other.vault_id));
    }
    // On the account's claim alone: a device whose copy opens with
    // another keyfile than the epoch moved from couldn't check the
    // proof, and refusing fails safe.
    if let Some(moved) = moved_off(view, doc_id) {
        return Err(IndexRefused::DocMovedOff(moved));
    }
    view.room_for_vault()?;
    let me_id = me.device_id();
    let factors = VaultFactors {
        keyfile_key: Zeroizing::new(*vault.keyfile_key),
        password_key: PasswordKey::mint()?,
    };
    let epoch = VaultEpoch::sign(
        account,
        &vault.vault_id,
        &access,
        FIRST_VAULT_EPOCH,
        &factors,
        &[],
    );
    let binding = epoch.binding();
    let password = VaultPassword::seal(
        &me_id,
        &binding,
        PasswordSlot::A,
        PasswordVersion::first()?,
        &factors.password_key,
        vault.password,
    )?;
    let secrets = VaultSecrets::seal(
        &me_id,
        &binding,
        &epoch.checks(),
        me,
        &HeldSecrets {
            ticket: vault.ticket,
            doc_secret: &access.secret,
            factors: &factors,
            move_keys: &[],
        },
    )?;
    let mut records = vec![
        FleetRecord::VaultSecrets(secrets),
        FleetRecord::VaultPassword(Box::new(password)),
        FleetRecord::VaultEpoch(epoch),
    ];
    records.extend(holding(None, &binding, &me_id, heads));
    Ok(records)
}

/// The vault the account says a re-key moved off `doc`, if it says one
/// did: its current epoch claims a move from `doc`
/// ([`FleetVault::claims_moved_from`]). Needs no key, so a locked or
/// relay-only device can ask it too, and proves nothing about who moved
/// it: enough only to stop publishing or sharing `doc`, which fails safe.
/// Only the last few documents a vault left are known, as only the current
/// epoch's proofs are kept ([`super::MAX_MOVE_PROOFS`]).
#[must_use]
pub fn moved_off(view: &FleetView, doc: &[u8; DOC_ID_BYTES]) -> Option<VaultId> {
    view.vaults
        .iter()
        .find(|vault| vault.doc_id != *doc && vault.claims_moved_from(doc))
        .map(|vault| vault.vault_id)
}

/// The records by which this device (`me`) takes its part in each indexed
/// vault it holds (`held`, each with the heads this device has of it), as read
/// in `view`, in the order to write them: its secrets for the vault at the
/// current epoch, sealed to itself with its vault key, unless it already
/// sealed itself them there or no member has sealed it the password key; the
/// vault's current password in its own word, if that is the one it holds and
/// it isn't there already; its holding, unless it already says the
/// same; and, where the latest switch intent for this device is its own
/// switch-off (a release that failed, or a vault the user added back
/// here), its switch-on of itself, as it holds the vault again. A
/// switch-off another device wrote stands: acting on it is
/// [`FleetVault::switched_off_copies`]'s, and a client adding the vault
/// back writes this device's switch-on first. Each held vault is planned
/// on its own, and one left out is
/// listed by why: the read doesn't index it, or indexes it on a document
/// its ticket isn't for (a re-key this device hasn't taken up); its keyfile
/// key differs from one sealed to this device there
/// ([`IndexRefused::KeyfileDiffers`]); or its ticket can't be sealed.
/// `write_access` reads a ticket.
///
/// # Errors
/// [`IndexRefused::NotCurrent`], or [`IndexRefused::Seal`] if sealing
/// fails other than for one vault's ticket.
pub fn plan_take_part(
    view: &FleetView,
    me: &DeviceEnrolment,
    vault_key: &DeviceVaultKey,
    held: &[(HeldVault<'_>, Heads)],
    write_access: impl Fn(&[u8]) -> Option<WriteAccess>,
) -> Result<TakenPart, IndexRefused> {
    check_current(view, me)?;
    let mut taken = TakenPart::default();
    for (vault, heads) in held {
        let current = view
            .vaults
            .iter()
            .find(|v| v.vault_id == vault.vault_id)
            .and_then(|v| Some((v, v.access(vault.ticket, &write_access)?)));
        let Some((current, access)) = current else {
            taken.skipped.push(vault.vault_id);
            continue;
        };
        let part = part_in(view, current, me, vault_key, vault, &access, heads.clone());
        match part {
            Ok(part) => {
                taken.records.extend(part.records);
                match part.password {
                    HeldPassword::Current => {}
                    HeldPassword::NoKey => taken.without_password_key.push(vault.vault_id),
                    HeldPassword::Differs => taken.password_differs.push(vault.vault_id),
                }
                let me_id = me.device_id();
                if current
                    .switch_of(&me_id)
                    .is_some_and(|switch| !switch.on && switch.by == me_id)
                {
                    taken.records.push(FleetRecord::SwitchIntent(SwitchIntent {
                        vault_id: current.vault_id,
                        device_id: me_id,
                        on: true,
                    }));
                }
            }
            Err(IndexRefused::KeyfileDiffers) => taken.keyfile_differs.push(vault.vault_id),
            Err(IndexRefused::Seal(SealSecretsError::Ticket)) => {
                taken.ticket_unsealable.push(vault.vault_id);
            }
            Err(refused) => return Err(refused),
        }
    }
    Ok(taken)
}

/// What [`plan_take_part`] plans.
#[derive(Debug, Clone, Default)]
pub struct TakenPart {
    /// This device's own word, to write in order under its own author.
    pub records: Vec<FleetRecord>,
    /// Held vaults the read doesn't index on the document their ticket is
    /// for; as given.
    pub skipped: Vec<VaultId>,
    /// Held vaults whose keyfile key differs from one sealed to this device
    /// there ([`IndexRefused::KeyfileDiffers`]); as given.
    pub keyfile_differs: Vec<VaultId>,
    /// Held vaults whose ticket can't be sealed
    /// ([`SealSecretsError::Ticket`]); as given.
    pub ticket_unsealable: Vec<VaultId>,
    /// Held vaults no member has sealed this device the password key of; as
    /// given. Its holding of each is planned, but not its secrets, so it is no
    /// member until one switches the vault on for it.
    pub without_password_key: Vec<VaultId>,
    /// Held vaults whose password here isn't the account's current one; as
    /// given. This device takes its part in them, but writes no password.
    pub password_differs: Vec<VaultId>,
}

/// Refused unless `me` is a current device, as enrolled.
fn check_current(view: &FleetView, me: &DeviceEnrolment) -> Result<(), IndexRefused> {
    if is_current(view, me) {
        Ok(())
    } else {
        Err(IndexRefused::NotCurrent)
    }
}

/// Whether `me` is a current device in `view`, as enrolled: by its request,
/// so a twin of its enrolment (the same request signed again) counts too
/// ([`DeviceEnrolment::has_request_of`]).
pub(super) fn is_current(view: &FleetView, me: &DeviceEnrolment) -> bool {
    let me_id = me.device_id();
    view.devices
        .iter()
        .find(|d| d.enrolment.device_id() == me_id)
        .is_some_and(|d| d.enrolment.has_request_of(me))
}

/// How the password this device holds for a vault stands against the
/// account's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HeldPassword {
    /// It is the vault's current one, or none has reached this device yet.
    Current,
    /// It isn't the vault's current one.
    Differs,
    /// Nobody sealed this device the key the password is sealed under.
    NoKey,
}

/// What this device writes to take its part in one vault.
struct Part {
    records: Vec<FleetRecord>,
    password: HeldPassword,
}

/// This device's part in `vault`, which it holds as `held` (`access`, to its
/// document): its secrets sealed to itself, unless its own seal there opens
/// already, with the factors another member sealed it; the vault's current
/// password in its own word, if that is the one it holds and it isn't there
/// already; and its holding ([`holding`]).
fn part_in(
    view: &FleetView,
    vault: &FleetVault,
    me: &DeviceEnrolment,
    vault_key: &DeviceVaultKey,
    held: &HeldVault<'_>,
    access: &WriteAccess,
    heads: Heads,
) -> Result<Part, IndexRefused> {
    let me_id = me.device_id();
    let binding = vault.binding();
    // A holder whose key isn't the one the account committed to for the
    // epoch refuses: it never seals, or adopts, another key within an
    // epoch. Only a proven move changes the key.
    if !vault.commits_to(held.keyfile_key) {
        return Err(IndexRefused::KeyfileDiffers);
    }
    let mut records = Vec::new();
    // Its own seal of the epoch's factors, if one opens, stands; one that
    // doesn't is sealed over.
    let mut sealed: Vec<(DeviceId, VaultFactors)> = vault
        .factors_by_sealer(&view.devices, me_id, vault_key, access)
        .collect();
    let own = sealed.iter().position(|(sealer, _)| *sealer == me_id);
    let password = if sealed.is_empty() {
        HeldPassword::NoKey
    } else {
        let (_, factors) = sealed.swap_remove(own.unwrap_or(0));
        if own.is_none() {
            let left = vault.left_documents(&view.devices, &me_id, vault_key);
            records.push(FleetRecord::VaultSecrets(VaultSecrets::seal(
                &me_id,
                &binding,
                &vault.checks,
                me,
                &HeldSecrets {
                    ticket: held.ticket,
                    doc_secret: &access.secret,
                    factors: &factors,
                    move_keys: &move_keys(&left),
                },
            )?));
        }
        // None opening says nothing: only the device that signs an epoch
        // writes its first version, as any other may have missed a change.
        match vault.open_password(&factors.password_key) {
            Some(current) if *current.password != *held.password => HeldPassword::Differs,
            Some(current) => {
                let key = &factors.password_key;
                if !vault.has_password(key, &current).contains(&me_id) {
                    let version = current.version;
                    records.push(own_password(vault, &me_id, key, version, held.password)?);
                }
                HeldPassword::Current
            }
            None => HeldPassword::Current,
        }
    };
    records.extend(holding(Some(vault), &binding, &me_id, heads));
    Ok(Part { records, password })
}

/// A holding to write again: what this device has of a vault's copies has
/// changed since it last said.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HoldingOwed {
    pub record: FleetRecord,
    /// What it said before claims a copy its vault file may no longer have.
    pub takes_back: bool,
}

/// `me`'s holding of the vault `vault_id` again, if `heads` changes which
/// copies it claims. Only ever an update: `None` where it has no holding at
/// the vault's current epoch, or has let the vault go. It needs no key, since
/// it seals nothing and says only what the device has merged and saved.
#[must_use]
pub fn plan_holding_again(
    view: &FleetView,
    me: &DeviceId,
    vault_id: &VaultId,
    heads: Heads,
) -> Option<HoldingOwed> {
    let vault = view.vaults.iter().find(|v| v.vault_id == *vault_id)?;
    let said = vault
        .current_holding(me)
        .filter(|holding| holding.has_secrets && !holding.released)?;
    let may_lack_said = heads.claims_void;
    let record = holding(Some(vault), &vault.binding(), me, heads)?;
    let FleetRecord::Holding(now) = &record else {
        return None;
    };
    let lost_own = said.own_head.is_some() && now.own_head != said.own_head;
    let lost_peers = (said.peer_heads.iter()).any(|head| !now.peer_heads.contains(head));
    let takes_back = may_lack_said && (lost_own || lost_peers);
    (takes_back || now.peer_heads != said.peer_heads).then_some(HoldingOwed { record, takes_back })
}

/// This device's holding at `binding`, unless `current` (the vault as read,
/// if it is indexed yet) has it saying the same already. While this device
/// has a copy of its own (`heads.own`), the holding keeps what its holding
/// there already claims and adds `heads` (a peer's head as now), so a device
/// that has merged less since a restart doesn't take back a copy it said it
/// had; one with no copy of its own (it joined afresh) claims only `heads`.
/// It lists the peers with the lowest device ids that fit in one statement
/// ([`MAX_PEER_HEADS`]), so an account of more devices than that names only
/// those.
fn holding(
    current: Option<&FleetVault>,
    binding: &EpochBinding,
    me: &DeviceId,
    heads: Heads,
) -> Option<FleetRecord> {
    let said = current.and_then(|vault| {
        vault
            .holdings
            .iter()
            .find(|(device, _)| device == me)
            .map(|(_, holding)| holding)
    });
    // What this device already says it holds there, if it still holds it
    // and still has a copy of its own.
    let claimed = said.filter(|holding| {
        heads.own.is_some()
            && !heads.claims_void
            && !holding.released
            && holding.epoch == binding.epoch
            && holding.doc_id == binding.doc_id
    });
    let mut peers: BTreeMap<DeviceId, HeadHash> = claimed
        .map(|holding| holding.peer_heads.iter().copied().collect())
        .unwrap_or_default();
    peers.extend(heads.peers);
    peers.remove(me);
    let holding = Holding {
        vault_id: binding.vault_id,
        epoch: binding.epoch,
        doc_id: binding.doc_id,
        has_secrets: true,
        own_head: heads.own,
        peer_heads: peers.into_iter().take(MAX_PEER_HEADS).collect(),
        released: false,
    };
    // Written again though it reads the same where earlier claims are void:
    // one still on its way there may make them.
    (heads.claims_void || said != Some(&holding)).then_some(FleetRecord::Holding(holding))
}
