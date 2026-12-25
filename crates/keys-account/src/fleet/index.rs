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
//! and the vault's keyfile. Sealing to another device is the user's choice
//! of that device, and isn't done here.
//!
//! Both are pure: they plan records for the device to write, in order, from
//! the read it is given, and never read the member list or another device's
//! word as a reason to seal to anyone.

use std::collections::BTreeMap;

use keys_pairing::vault_seal::{KEYFILE_COMMITMENT_BYTES, KEYFILE_KEY_BYTES};
use keys_pairing::{AccountKeys, DeviceVaultKey};

use super::intent::SwitchIntent;
use super::limits::AccountFull;
use super::read::{FleetDevice, FleetVault, FleetView};
use super::record::{
    DeviceId, FleetRecord, HeadHash, Holding, MAX_PEER_HEADS, VaultEpoch, VaultId, move_keys,
};
use super::removal::HeldVault;
use super::secrets::{EpochBinding, SealSecretsError, VaultSecrets};
use crate::DeviceEnrolment;
use crate::statement::DOC_ID_BYTES;

/// The epoch a vault is indexed at: the first. A re-key moves it on from
/// here, one at a time.
pub const FIRST_VAULT_EPOCH: u64 = 1;

/// A vault to index: its id in the account, the document it syncs through,
/// that document's write ticket and the vault's keyfile key.
pub struct VaultToIndex<'a> {
    pub vault_id: VaultId,
    pub doc_id: [u8; DOC_ID_BYTES],
    pub ticket: &'a [u8],
    pub keyfile_key: &'a [u8; KEYFILE_KEY_BYTES],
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
    #[error(transparent)]
    Seal(#[from] SealSecretsError),
}

/// The records that put `vault` into the account's index, written by this
/// device (`me`), as read in `view`, in the order to write them: the
/// account's first epoch of the vault, signed by `account`, naming its
/// document; this device's secrets for it, sealed to itself with its vault
/// key; and its holding, with `heads`. `write_document` reads a ticket: the
/// document it gives write access to, if any.
///
/// Asking again once some of them are written plans only what the read
/// doesn't show yet, so a write cut short is finished by indexing again
/// with the same vault id.
///
/// # Errors
/// [`IndexRefused`].
pub fn plan_index(
    view: &FleetView,
    account: &AccountKeys,
    me: &DeviceEnrolment,
    vault_key: &DeviceVaultKey,
    vault: &VaultToIndex<'_>,
    heads: Heads,
    write_document: impl Fn(&[u8]) -> Option<[u8; DOC_ID_BYTES]>,
) -> Result<Vec<FleetRecord>, IndexRefused> {
    if DeviceEnrolment::open(&me.to_bytes(), &account.identity_public_key()).is_err() {
        return Err(IndexRefused::NotTheAccount);
    }
    check_current(view, me)?;
    if write_document(vault.ticket) != Some(vault.doc_id) {
        return Err(IndexRefused::TicketNotForDocument);
    }
    let mut records = Vec::new();
    let held = HeldVault {
        vault_id: vault.vault_id,
        ticket: vault.ticket,
        keyfile_key: vault.keyfile_key,
    };
    // The vault's own entry first: a vault the index holds is finished
    // where it is indexed, or refused naming nothing, whatever other vault
    // the index puts on its document. Only a vault the index doesn't hold
    // is told another vault's id there (the caller gates out an id that
    // left the account); the old identity key can sign any vault onto any
    // document, and a client renaming an indexed vault to that id would
    // publish under it.
    match view.vaults.iter().find(|v| v.vault_id == vault.vault_id) {
        Some(current) if current.doc_id != vault.doc_id => {
            return Err(IndexRefused::IndexedElsewhere);
        }
        Some(current) => {
            records.extend(seal_and_hold(
                Some(current),
                &view.devices,
                &current.binding(),
                &current.keyfile_commitment,
                me,
                vault_key,
                &held,
                heads,
            )?);
        }
        None => {
            if let Some(other) = view.vaults.iter().find(|v| v.doc_id == vault.doc_id) {
                return Err(IndexRefused::DocIndexedAsAnother(other.vault_id));
            }
            // On the account's claim alone: a device whose copy opens with
            // another keyfile than the epoch moved from couldn't check the
            // proof, and refusing fails safe.
            if let Some(moved) = moved_off(view, &vault.doc_id) {
                return Err(IndexRefused::DocMovedOff(moved));
            }
            view.room_for_vault()?;
            let epoch = VaultEpoch::sign(
                account,
                &vault.vault_id,
                &vault.doc_id,
                FIRST_VAULT_EPOCH,
                vault.keyfile_key,
                &[],
            );
            let binding = EpochBinding::from(&epoch);
            let commitment = epoch.keyfile_commitment();
            records.push(FleetRecord::VaultEpoch(epoch));
            records.extend(seal_and_hold(
                None,
                &view.devices,
                &binding,
                &commitment,
                me,
                vault_key,
                &held,
                heads,
            )?);
        }
    }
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
/// sealed itself them there, and its holding, unless it already says the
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
/// `write_document` reads a ticket.
///
/// # Errors
/// [`IndexRefused::NotCurrent`], or [`IndexRefused::Seal`] if sealing
/// fails other than for one vault's ticket.
pub fn plan_take_part(
    view: &FleetView,
    me: &DeviceEnrolment,
    vault_key: &DeviceVaultKey,
    held: &[(HeldVault<'_>, Heads)],
    write_document: impl Fn(&[u8]) -> Option<[u8; DOC_ID_BYTES]>,
) -> Result<TakenPart, IndexRefused> {
    check_current(view, me)?;
    let mut taken = TakenPart::default();
    for (vault, heads) in held {
        let current = view
            .vaults
            .iter()
            .find(|v| v.vault_id == vault.vault_id)
            .filter(|v| write_document(vault.ticket) == Some(v.doc_id));
        let Some(current) = current else {
            taken.skipped.push(vault.vault_id);
            continue;
        };
        match seal_and_hold(
            Some(current),
            &view.devices,
            &current.binding(),
            &current.keyfile_commitment,
            me,
            vault_key,
            vault,
            heads.clone(),
        ) {
            Ok(records) => {
                taken.records.extend(records);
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

/// The current sealers (among `devices`) of every keyfile key sealed to
/// this device (`me`, vault key `vault_key`) at `binding` in `current` (the
/// vault as read, if it is indexed yet) that opens and is the one
/// `commitment` commits to.
pub(super) fn committed_sealers(
    current: Option<&FleetVault>,
    devices: &[FleetDevice],
    binding: &EpochBinding,
    commitment: &[u8; KEYFILE_COMMITMENT_BYTES],
    me: &DeviceId,
    vault_key: &DeviceVaultKey,
) -> Vec<DeviceId> {
    current
        .into_iter()
        .flat_map(|vault| &vault.members)
        .filter(|member| member.device_id == *me)
        .flat_map(|member| &member.sealed)
        .filter(|(sealer, secrets)| {
            devices
                .iter()
                .any(|device| device.enrolment.device_id() == *sealer)
                && secrets
                    .open_keyfile_key(me, vault_key, sealer, binding, commitment)
                    .is_some()
        })
        .map(|(sealer, _)| *sealer)
        .collect()
}

/// This device's secrets at `binding`, sealed to itself, unless `current`
/// (the vault as read, if it is indexed yet) has them from it already; then
/// its holding, unless it says the same already. While this device has a
/// copy of its own (`heads.own`), the holding keeps what its holding there
/// already claims and adds `heads` (a peer's head as now), so a device
/// that has merged less since a restart doesn't take back a copy it said
/// it had; one with no copy of its own (it joined afresh) claims only
/// `heads`. It lists the peers with the lowest device ids that fit in one statement
/// ([`MAX_PEER_HEADS`]), so an account of more devices than that names only
/// those.
#[allow(clippy::too_many_arguments)]
fn seal_and_hold(
    current: Option<&FleetVault>,
    devices: &[FleetDevice],
    binding: &EpochBinding,
    commitment: &[u8; KEYFILE_COMMITMENT_BYTES],
    me: &DeviceEnrolment,
    vault_key: &DeviceVaultKey,
    held: &HeldVault<'_>,
    heads: Heads,
) -> Result<Vec<FleetRecord>, IndexRefused> {
    let me_id = me.device_id();
    let mut records = Vec::new();
    // A holder whose key isn't the one the account committed to for the
    // epoch refuses: it never seals, or adopts, another key within an
    // epoch. Only a proven move changes the key.
    if !binding.commits_to(held.keyfile_key, commitment) {
        return Err(IndexRefused::KeyfileDiffers);
    }
    // Its own seal of the committed key, if one opens, stands; one that
    // doesn't is sealed over.
    let sealers = committed_sealers(current, devices, binding, commitment, &me_id, vault_key);
    if !sealers.contains(&me_id) {
        let left = current.map_or_else(Vec::new, |vault| {
            vault.left_documents(devices, &me_id, vault_key)
        });
        records.push(FleetRecord::VaultSecrets(VaultSecrets::seal(
            &me_id,
            binding,
            commitment,
            me,
            held.ticket,
            held.keyfile_key,
            &move_keys(&left),
        )?));
    }
    let said = current.and_then(|vault| {
        vault
            .holdings
            .iter()
            .find(|(device, _)| *device == me_id)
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
    peers.remove(&me_id);
    let peer_heads: Vec<(DeviceId, HeadHash)> = peers.into_iter().take(MAX_PEER_HEADS).collect();
    let holding = Holding {
        vault_id: binding.vault_id,
        epoch: binding.epoch,
        doc_id: binding.doc_id,
        has_secrets: true,
        own_head: heads.own,
        peer_heads,
        released: false,
    };
    // Written again though it reads the same where earlier claims are void:
    // one still on its way there may make them.
    if heads.claims_void || said != Some(&holding) {
        records.push(FleetRecord::Holding(holding));
    }
    Ok(records)
}
