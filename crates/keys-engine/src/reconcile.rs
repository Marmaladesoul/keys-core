//! External-change reconcile — the owner-rows ("park conflicts") path.
//!
//! Implements
//! [`Engine::reconcile_with_disk_park_conflicts`](crate::Engine::reconcile_with_disk_park_conflicts)
//! and its iroh twin [`Engine::ingest_peer`](crate::Engine::ingest_peer):
//! external KDBX changes (`KeeWeb`, autofill, sync drop-in, a peer blob)
//! are ingested as an owner-tagged replica, non-conflicting diffs are
//! applied to `SQLite`, and conflicting facets are held as `conflict_*`
//! owner rows — sync never blocks on a resolver. The rich payload for
//! the resolver UI is rebuilt on demand by
//! [`Engine::held_conflict_payload`](crate::Engine::held_conflict_payload),
//! and resolution converges through
//! [`Engine::apply_conflict_resolution`](crate::Engine::apply_conflict_resolution),
//! which emits [`ChangeEvent::ExternalChangeMerged`].
//!
//! ## Atomicity
//!
//! The apply step writes through the engine's ingest path, which holds
//! a single transaction across the entire walk. A failure mid-apply
//! rolls the transaction back; the engine state is unchanged and no
//! events fire.
//!
//! ## Composite key
//!
//! The engine doesn't hold the composite key (master password) — only
//! the field protector. Reconcile takes the composite key as a
//! parameter on each call so frontends can pass it through from their
//! session state without long-lived storage on the [`Engine`].

use std::path::Path;
use std::sync::atomic::{AtomicI64, Ordering};

use keepass_core::CompositeKey;
use keepass_core::format::{KdfParams, Version};
use keepass_core::kdbx::{HeaderRead, Kdbx, Unlocked};
use rusqlite::{OptionalExtension, params};
use sha2::{Digest, Sha256};

use crate::conflict_resolution::{PendingConflictContext, record_put_back};
use crate::conflict_rows;
use crate::engine::Engine;
use crate::error::EngineError;
use crate::events::{ChangeEvent, ConflictPayload};
use crate::ingest::{
    drop_archived_copy_of_live, keep_in_history, lacks_uncompared_of, parts_put_back,
    rebind_attachments, restore_parts, settle_uncompared, with_history_of,
};
use crate::kdf_cost::{self, KdfCeiling, KdfCost, KdfPolicy};
use crate::util::tree::{contains_entry, find_entry};

/// The owner id the vault's own file has in the mirror's tables.
const FILE_OWNER_ID: &str = "file";

/// What the owner id of a version the vault's file held before begins with
/// ([`Owner::set_aside`]).
const SET_ASIDE_PREFIX: &str = "file:";

/// Whose copy an ingest merges: its conflicts are stored under this owner,
/// each replacing only that owner's last.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Owner<'a> {
    /// The vault's own file, whoever wrote it.
    File,
    /// A peer's copy, under the id its caller gave it.
    Peer(PeerOwner<'a>),
}

/// A peer's owner id: any but those that stand for the vault's own file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PeerOwner<'a>(&'a str);

impl<'a> PeerOwner<'a> {
    /// # Errors
    /// [`EngineError::ReservedOwner`] for the vault file's own ids.
    pub(crate) fn new(id: &'a str) -> Result<Self, EngineError> {
        if Owner::is_file_id(id) {
            Err(EngineError::ReservedOwner)
        } else {
            Ok(Self(id))
        }
    }
}

impl<'a> Owner<'a> {
    /// A new owner id for a version the vault's file held and a later one
    /// displaced while its conflict was unresolved. No ingest refreshes its
    /// row: it goes when someone chooses, or once it no longer clashes.
    /// Random, as owner ids reach callers and logs: an id made from the
    /// version would be a digest of its password.
    pub(crate) fn set_aside() -> String {
        format!("{SET_ASIDE_PREFIX}{}", uuid::Uuid::new_v4())
    }

    /// Is `id` one that [`Self::set_aside`] gave?
    pub(crate) fn is_set_aside_id(id: &str) -> bool {
        id.starts_with(SET_ASIDE_PREFIX)
    }

    /// Does `id` stand for the vault's own file, now or as it was?
    pub(crate) fn is_file_id(id: &str) -> bool {
        id == FILE_OWNER_ID || Self::is_set_aside_id(id)
    }

    /// The id the mirror's tables store.
    pub(crate) fn id(self) -> &'a str {
        match self {
            Self::File => FILE_OWNER_ID,
            Self::Peer(PeerOwner(id)) => id,
        }
    }
}

/// Aggregate counts of merge mutations applied to `SQLite`.
///
/// "Added" / "deleted" counts are exact — they mirror the merge
/// outcome's `added_on_disk` / `deleted_on_disk` buckets. "Updated"
/// counts cover the auto-resolution buckets (`disk_only_changes`,
/// `local_only_changes`). "Moved" counts are zero for v0.1 — the
/// merge algorithm reconciles group structure by LWW timestamp
/// without surfacing a "moved" bucket; moves still happen, they just
/// aren't broken out separately.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct MergeStats {
    /// Entries that were present only on disk and have now been
    /// inserted into `SQLite`.
    pub entries_added: usize,
    /// Entries whose disk state was applied on top of the local
    /// state (or vice versa for local-only changes that absorbed
    /// remote history records).
    pub entries_updated: usize,
    /// Entries that were tombstoned on disk and have now been
    /// removed from `SQLite`.
    pub entries_deleted: usize,
    /// Entries that changed group as part of the merge. Always
    /// `0` in v0.1 (group-tree reconciliation runs as LWW without
    /// surfacing a moves bucket); reserved for v0.2.
    pub entries_moved: usize,
    /// Groups added by the merge (LWW reconciliation).
    pub groups_added: usize,
    /// Groups whose metadata was updated by the merge.
    pub groups_updated: usize,
    /// Groups removed by the merge.
    pub groups_deleted: usize,
    /// Groups that changed parent. Always `0` in v0.1.
    pub groups_moved: usize,
    /// Entries whose history changed: the peer's snapshots folded in, and/or
    /// records pruned by a peer's `keys.history_tombstones.v1` record (a
    /// propagated history-snapshot deletion or quota trim). Distinct bucket
    /// because the live entry is often `InSync` — only its history changed —
    /// so it would otherwise be an invisible `Applied`-with-zero-counts. (The
    /// name predates the fold.)
    pub history_pruned: usize,
}

/// Outcome of a successful
/// [`Engine::reconcile_with_disk_park_conflicts`] call.
///
/// Two variants only — there is no `Conflict` case, because conflicting
/// facets are held as owner rows rather than blocking the ingest — sync
/// never stalls on a resolver. The user reviews via the resolver UI at
/// their leisure.
///
/// `applied` carries the per-bucket [`MergeStats`]; `parked` lists the
/// entry UUIDs whose conflicts were parked plus the auto-handled
/// categories from [`keepass_merge::ParkedConflictsReport`] for
/// downstream UX.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum ParkConflictsResult {
    /// Nothing to take from the ingested file, and nothing it must be
    /// given: it holds local's content or is a peer that is merely behind
    /// (which catches up by pulling local's head). Nothing changes.
    NoChange,
    /// Non-conflicting changes applied; any conflicts the merge
    /// surfaced were parked rather than reported. On the disk path this
    /// is also the answer, with empty `applied` stats and
    /// `needs_write_back: true`, when nothing came in but the vault file
    /// lacks what a clean mirror holds (an older copy put back), so the
    /// client rewrites it.
    Applied {
        /// Per-bucket counts of merge mutations applied to `SQLite`.
        applied: MergeStats,
        /// Per-bucket lists of entries the parker touched.
        parked: ParkedConflictsSummary,
        /// Whether the merged local state now differs from what the
        /// ingested file holds (by content digest — the convergence
        /// oracle). `true` ⇒ the local side carries content the disk
        /// peer lacks, and — the file peer having no other transport —
        /// the client should write the projection back. `false` ⇒ the
        /// ingest was one-way (disk already holds everything local
        /// does); a write-back would be pure byte-churn, bumping the
        /// file's mtime for every other watcher and, between two
        /// rewrite-on-ingest clients, seeding a save ping-pong.
        needs_write_back: bool,
    },
}

/// Wire-friendly mirror of
/// [`keepass_merge::ParkedConflictsReport`] in `Vec<String>` form so
/// the FFI boundary doesn't have to round-trip `EntryId`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct ParkedConflictsSummary {
    /// UUIDs of entries whose conflict was parked into history with
    /// a `keys.field_conflict.v1` marker.
    pub entries_with_parked_conflict: Vec<String>,
    /// UUIDs of entries restored from a remote tombstone under the
    /// edit-wins rule.
    pub entries_restored_from_deletion: Vec<String>,
    /// UUIDs of entries where attachment-both-differ was resolved
    /// via the keep-both rename path.
    pub attachments_kept_both: Vec<String>,
}

/// Source of unique-id assignment for [`ConflictPayload`]. Each
/// reconcile-with-conflicts call bumps the counter by one. Process-
/// local — there's no need for global uniqueness; the id only has to
/// distinguish concurrent payloads stashed on the same engine handle.
pub(crate) static NEXT_CONFLICT_ID: AtomicI64 = AtomicI64::new(1);

/// Rebuild the rich conflict payload for the **held** (parked) entries from
/// the owner-rows store and stash a context so they can be resolved through
/// the same [`Engine::apply_conflict_resolution`] entry point the live path
/// uses.
///
/// This is the resolver-open counterpart to the badge query
/// [`entries_with_parked_conflict`]. "Theirs" is reconstructed from the
/// `conflict_*` owner rows the park reconcile wrote — NOT from the vault file:
/// hold-open never writes the peer value to disk (loop-safety), and over iroh
/// the peer blob arrives in a throwaway temp file. `_kdbx_path` / `_composite`
/// are retained only for FFI-signature stability — this method touches neither
/// the disk file nor the composite key.
///
/// It builds a synthetic `theirs` vault (a clone of local with each parked
/// entry swapped for its reconstructed peer value), merges local-vs-theirs to
/// produce the rich [`ConflictPayload`] (the same field / icon / attachment
/// delta shape the live path emits), and stashes a [`PendingConflictContext`]
/// so a later `apply_conflict_resolution(id, …)` converges the chosen values
/// and writes the propagating resolution records.
///
/// Side effects: the stash, plus **clearing the `conflict_*` rows of any
/// candidate whose conflict has dissolved** — when the local-vs-theirs merge
/// for a held entry surfaces no conflict (e.g. a peer's resolution record
/// synced in, or local has since converged on the peer's values), the rows
/// are stale state. Leaving them made the badge immortal: the resolver
/// opened to nothing while [`entries_with_parked_conflict`] kept reporting
/// the entry forever (found by keyhole's fuzz soak — DESIGN.md Finding #5).
/// After clearing a dissolved candidate, the unfiltered path moves on to the
/// next held entry, so `None` genuinely means "nothing left to resolve".
/// That needs the settle to have run: one the mirror's moving abandons is
/// retried once against the fresh projection, and if the mirror moves again
/// the call fails with [`EngineError::ResolutionMismatch`] (open it again)
/// rather than return `None` over rows the settle never got to drop.
///
/// The stash carries the surfaced row and every other owner's row for the
/// entry that parks the same peer value ([`same_parked_value`]): the
/// user's choice answers each of them, so the apply drops them together.
/// Multi-peer note: when an entry carries rows from several peers this picks
/// the first owner that still clashes ([`conflict_rows::conflict_owners_for`]
/// returns them sorted) — surfacing the full N-value picker is deferred.
pub(crate) fn held_conflict_payload(
    engine: &mut Engine,
    _kdbx_path: &Path,
    _composite_key: &CompositeKey,
    entry_filter: Option<uuid::Uuid>,
) -> Result<Option<ConflictPayload>, EngineError> {
    let mut parked = conflict_rows::parked_conflict_uuids(engine.conn())?;
    // One conflict per resolution session — the resolver is one-entry-at-a-time.
    // The apply validates a session atomically, so a multi-entry session rejects
    // a single-entry resolution (the badge-never-clears soak bug). Scope to the
    // requested entry, else walk the held set uuid-sorted (deterministic pick);
    // resolving one drops only its rows, leaving the rest held.
    parked.sort();
    if let Some(filter) = entry_filter {
        parked.retain(|u| *u == filter);
    }

    // A settle below that changes local re-projects it, so the stash always
    // carries the projection it was merged from and that projection's seq.
    let mut local = LocalProjection::take(engine)?;
    let session_key = engine
        .field_protector_arc()
        .acquire_session_key()
        .map_err(|e| EngineError::Serialise(format!("acquire session key: {e}")))?;

    let mut unsettled = false;
    for uuid in parked {
        // First settle this entry's rows owner-by-owner: drop any whose
        // divergence has dissolved (or all, if the entry is gone), leaving
        // only genuinely-live owners. Using the same machinery as the
        // write-side reconcile keeps badge and resolver in agreement and
        // avoids the multi-owner over-clear an owner-agnostic drop here
        // would cause (drop owner B's dissolved row, NOT peer C's live one).
        // A settle the mirror's moving abandoned gets one more try, against
        // the projection it refreshed.
        let mut settle =
            || settle_entry_rows(engine, &mut local, &session_key, uuid, &mut Vec::new());
        let abandoned = settle()? && settle()?;

        // Build "theirs" from the first remaining owner that still clashes.
        // A remaining owner can merge clean: a settle abandoned because the
        // mirror moved leaves a dissolved row parked, and it sorts wherever
        // its owner does, so every owner is tried, not just the first.
        for owner in conflict_rows::conflict_owners_for(engine.conn(), uuid)? {
            let Some(row) = conflict_rows::read_peer_row(engine.conn(), &owner, uuid)? else {
                continue;
            };
            let theirs_vault = theirs_vault(engine, &local.vault, &session_key, &row)?;
            let outcome = keepass_merge::merge(&local.vault, &theirs_vault)
                .map_err(|e| EngineError::Serialise(format!("merge: {e}")))?;
            if outcome.entry_conflicts.is_empty() && outcome.delete_edit_conflicts.is_empty() {
                continue;
            }

            let remote_rows = rows_answered_with(engine, &session_key, row)?;
            let id = NEXT_CONFLICT_ID.fetch_add(1, Ordering::Relaxed);
            let payload = ConflictPayload {
                id,
                entry_conflicts: outcome.entry_conflicts.clone(),
                delete_edit_conflicts: outcome.delete_edit_conflicts.clone(),
            };
            engine.stash_conflict_payload(payload.clone());
            engine.stash_conflict_context(crate::conflict_resolution::PendingConflictContext {
                payload: payload.clone(),
                outcome,
                projected_at_seq: local.at_seq,
                local_vault: local.vault,
                remote_vault: theirs_vault,
                remote_rows,
            });
            return Ok(Some(payload));
        }
        // Nothing to show for this entry. If its settle was abandoned twice,
        // dissolved rows may still be parked, which the badge still lists.
        unsettled |= abandoned;
    }
    if unsettled {
        return Err(EngineError::ResolutionMismatch {
            reason: "the vault kept changing while the resolver opened".to_owned(),
        });
    }
    Ok(None)
}

/// `surfaced`, first, with every other owner's row for its entry that parks
/// the same peer value ([`same_parked_value`]).
fn rows_answered_with(
    engine: &Engine,
    session_key: &keepass_core::protector::SessionKey,
    surfaced: conflict_rows::ParkedRow,
) -> Result<Vec<conflict_rows::ParkedRow>, EngineError> {
    // One pool for every rebuild, so equal attachment bytes bind to equal
    // refs and compare equal.
    let mut pool = Vec::new();
    let value =
        conflict_rows::reconstruct_peer_entry(engine.conn(), &surfaced, session_key, &mut pool)?;
    let uuid = surfaced.entry_uuid;
    let owners = conflict_rows::conflict_owners_for(engine.conn(), uuid)?;
    let mut rows = vec![surfaced];
    for owner in owners {
        if owner == rows[0].owner {
            continue;
        }
        let Some(row) = conflict_rows::read_peer_row(engine.conn(), &owner, uuid)? else {
            continue;
        };
        let other =
            conflict_rows::reconstruct_peer_entry(engine.conn(), &row, session_key, &mut pool)?;
        if same_parked_value(&other, &value) {
            rows.push(row);
        }
    }
    Ok(rows)
}

/// Whether two owners' parked versions of an entry are the same peer value,
/// so a choice made against one answers the other: equal in every field,
/// attachment, icon, tag, `<CustomData>`, expiry and history version (the
/// [`same_entry`] comparison), whenever each was last modified, accessed or
/// used. Two peers that synced each other park the same value, and so do
/// two that made the same edit to the same base. A row differing in
/// anything else carries a change the choice never saw, and stays.
fn same_parked_value(a: &keepass_core::model::Entry, b: &keepass_core::model::Entry) -> bool {
    let unclocked = |e: &keepass_core::model::Entry| {
        let mut e = e.clone();
        e.times.last_modification_time = None;
        e.times.last_access_time = None;
        e.times.usage_count = 0;
        e
    };
    same_entry(&unclocked(a), &unclocked(b))
}

/// The conflict in `shown`, which a resolver showed, on the mirror as it now
/// is: what a choice made there is applied to once something else has moved the
/// mirror, or a row it answers was stored again. `None` if the choice may no longer answer it: the entry, or the
/// version held against it, is gone or has changed ([`same_shown_entry`]). With
/// both as they were, the merge asks what it asked before.
///
/// The version held is compared as rebuilt, not as stored: a sync parks it
/// again, sealed afresh, though the owner still has the same one, or has it
/// with a later date from a peer that made the same edit ([`same_parked_value`]).
/// So the rows the choice answers are read again too. The merge still goes by
/// the date shown: it takes what it doesn't ask about, such as the expiry, from
/// the side edited last.
pub(crate) fn conflict_as_shown(
    engine: &Engine,
    shown: &PendingConflictContext,
) -> Result<Option<PendingConflictContext>, EngineError> {
    let surfaced = &shown.remote_rows[0];
    let uuid = surfaced.entry_uuid;
    let local = LocalProjection::take(engine)?;
    let Some(row) = conflict_rows::read_peer_row(engine.conn(), &surfaced.owner, uuid)? else {
        return Ok(None);
    };
    let session_key = engine
        .field_protector_arc()
        .acquire_session_key()
        .map_err(|e| EngineError::Serialise(format!("acquire session key: {e}")))?;
    let mut remote_vault = theirs_vault(engine, &local.vault, &session_key, &row)?;
    if !same_shown_entry(uuid, &shown.local_vault, &local.vault, same_entry)?
        || !same_shown_entry(uuid, &shown.remote_vault, &remote_vault, same_parked_value)?
    {
        return Ok(None);
    }
    let id = keepass_core::model::EntryId(uuid);
    if let (Some(before), Some(now)) = (
        find_entry(&shown.remote_vault.root, id),
        find_entry(&remote_vault.root, id),
    ) {
        let mut as_dated = now.clone();
        as_dated.times.last_modification_time = before.times.last_modification_time;
        swap_entry_in_tree(&mut remote_vault.root, as_dated);
    }
    let outcome = keepass_merge::merge(&local.vault, &remote_vault)
        .map_err(|e| EngineError::Serialise(format!("merge: {e}")))?;
    Ok(Some(PendingConflictContext {
        payload: shown.payload.clone(),
        outcome,
        projected_at_seq: local.at_seq,
        local_vault: local.vault,
        remote_vault,
        remote_rows: rows_answered_with(engine, &session_key, row)?,
    }))
}

/// Whether two vaults both have the entry `uuid`, and it is the same in each:
/// equal by `same`, its history included, but for when it
/// was last opened and how often, which another app can change by showing it.
/// Attachments are compared by their bytes, as a change elsewhere in the vault
/// can renumber them.
fn same_shown_entry(
    uuid: uuid::Uuid,
    before: &keepass_core::model::Vault,
    now: &keepass_core::model::Vault,
    same: fn(&keepass_core::model::Entry, &keepass_core::model::Entry) -> bool,
) -> Result<bool, EngineError> {
    let mut pool = Vec::new();
    let mut in_one_pool = |vault: &keepass_core::model::Vault| {
        let Some(entry) = find_entry(&vault.root, keepass_core::model::EntryId(uuid)) else {
            return Ok(None);
        };
        let mut entry = entry.clone();
        entry.times.last_access_time = None;
        entry.times.usage_count = 0;
        rebind_attachments(&mut entry, &vault.binaries, &mut pool)?;
        for version in &mut entry.history {
            rebind_attachments(version, &vault.binaries, &mut pool)?;
        }
        Ok::<_, EngineError>(Some(entry))
    };
    Ok(match (in_one_pool(before)?, in_one_pool(now)?) {
        (Some(before), Some(now)) => same(&before, &now),
        _ => false,
    })
}

/// The local vault as projected from the mirror, with the `mutation_seq` it
/// was projected at, so that a merge built from it lands only if the mirror
/// hasn't moved since (see [`crate::ingest::ingest_projected_vault`]). Other
/// connections to the mirror can write at any time, so the two travel
/// together: re-projecting refreshes both.
struct LocalProjection {
    vault: keepass_core::model::Vault,
    at_seq: i64,
}

impl LocalProjection {
    /// Project the mirror. The seq is read first, so a write landing between
    /// the two reads as moved.
    fn take(engine: &Engine) -> Result<Self, EngineError> {
        let at_seq = engine.persistence_state()?.mutation_seq;
        Ok(Self {
            vault: engine.project_to_vault()?,
            at_seq,
        })
    }
}

/// What [`apply_dissolve`] did to local.
enum Dissolved {
    /// Nothing landed: local is unchanged, though dissolved rows may have
    /// been dropped.
    Unchanged,
    /// An adopted merge landed, and its row was dropped unless re-parked
    /// meanwhile: local changed.
    Adopted,
    /// Nothing was landed or dropped, because the mirror moved after the
    /// projection the decision was made on: landing a merge built from it
    /// would have discarded whatever moved it, and its judgements of which
    /// rows had dissolved may no longer hold. The rows stay parked for the
    /// next settle.
    MirrorMoved,
}

/// Per-owner decision for one entry's parked conflict rows, made against a
/// projection of local: what to drop, and what, if anything, to land.
struct DissolveDecision {
    /// Rows to drop, as read: their divergence dissolved and local already
    /// holds everything they carry, or the entry is gone locally (deleted)
    /// and so is every row. An owner whose row isn't listed still
    /// genuinely conflicts and stays parked.
    drops: Vec<conflict_rows::ParkedRow>,
    /// A row whose divergence dissolved too but which still carries changes
    /// local lacks: land the vault (local with those changes merged in),
    /// dropping the row with it.
    adopt: Option<(conflict_rows::ParkedRow, Box<keepass_core::model::Vault>)>,
}

/// Read-only: decide which of `uuid`'s parked conflict rows have
/// dissolved against the current local state. No DB writes — the caller
/// applies the decision. `owners` is `uuid`'s current owner set (already
/// known non-empty by the caller).
///
/// A row dissolves when merging its entry against local finds no conflict
/// — the same check the resolver (`held_conflict_payload`) runs, so badge
/// and resolver always agree. Dissolved is not "nothing to adopt", though:
/// the row is the peer's whole entry, so a clean merge can still carry the
/// peer's non-clashing changes, which local never took while the conflict
/// was held (a clash on the username, say, with a peer title edit riding
/// alongside; local then converges on the username). Dropping that row
/// would strand those changes — and for the disk-file peer, local's next
/// save overwrites the only other copy. So a clean merge that would change
/// local is landed instead, exactly as a clean pull lands it. At most one
/// owner is adopted per decision: the others must be re-checked against
/// the local it produces.
fn dissolve_decision(
    engine: &Engine,
    local_vault: &keepass_core::model::Vault,
    session_key: &keepass_core::protector::SessionKey,
    uuid: uuid::Uuid,
    owners: &[String],
) -> Result<DissolveDecision, EngineError> {
    let id = keepass_core::model::EntryId(uuid);
    let mut drops = Vec::new();
    // Entry deleted locally → no live side to conflict against; the
    // rows are orphans (Finding #11). Drop them all.
    let Some(local_entry) = find_entry(&local_vault.root, id) else {
        for owner in owners {
            drops.extend(conflict_rows::read_peer_row(engine.conn(), owner, uuid)?);
        }
        return Ok(DissolveDecision { drops, adopt: None });
    };
    for owner in owners {
        // A row already gone needs no drop.
        let Some(row) = conflict_rows::read_peer_row(engine.conn(), owner, uuid)? else {
            continue;
        };
        let theirs = theirs_vault(engine, local_vault, session_key, &row)?;
        let outcome = keepass_merge::merge(local_vault, &theirs)
            .map_err(|e| EngineError::Serialise(format!("merge: {e}")))?;
        if !outcome.entry_conflicts.is_empty() || !outcome.delete_edit_conflicts.is_empty() {
            continue;
        }
        let mut merged = local_vault.clone();
        keepass_merge::apply_merge(
            &mut merged,
            &theirs,
            &outcome,
            &keepass_merge::Resolution::default(),
        )
        .map_err(|e| EngineError::Serialise(format!("apply_merge: {e}")))?;
        keepass_merge::reconcile_timestamps(&mut merged, &theirs);
        let merged = land_held(local_vault, &theirs, merged, id)?;
        if find_entry(&merged.root, id).is_some_and(|m| same_entry(m, local_entry)) {
            drops.push(row);
        } else {
            return Ok(DissolveDecision {
                drops,
                adopt: Some((row, Box::new(merged))),
            });
        }
    }
    Ok(DissolveDecision { drops, adopt: None })
}

/// `merged`, the clean merge of `theirs`, a version held, into `local`, but
/// for two things the merge can't tell. A value someone put back stays put
/// back ([`parts_put_back`]), and is recorded as the choice it is, so that
/// other devices take it as they take a conflict resolved here. And what the
/// merge doesn't compare, an expiry say, comes from the version that changed
/// it ([`settle_uncompared`]). Where either leaves out something of the held
/// version's, that version goes in the entry's history: it may be the only
/// copy, and nobody chose over it. The versions before it always do: a merge
/// of two that now read the same takes none of them.
fn land_held(
    local: &keepass_core::model::Vault,
    theirs: &keepass_core::model::Vault,
    mut merged: keepass_core::model::Vault,
    id: keepass_core::model::EntryId,
) -> Result<keepass_core::model::Vault, EngineError> {
    let (Some(ours), Some(held), Some(landed)) = (
        find_entry(&local.root, id),
        find_entry(&theirs.root, id),
        find_entry(&merged.root, id),
    ) else {
        return Ok(merged);
    };
    let put_back = parts_put_back(
        (ours, &local.binaries),
        (held, &theirs.binaries),
        (landed, &merged.binaries),
    )?;
    let mut landed = landed.clone();
    // The merge gives it the held version's, which may be older than what is
    // now in it.
    let modified = |e: &keepass_core::model::Entry| e.times.last_modification_time;
    landed.times.last_modification_time = modified(ours).max(modified(held));
    settle_uncompared(
        &mut landed,
        (ours, &local.binaries),
        (held, &theirs.binaries),
    )?;
    if !put_back.is_empty() {
        restore_parts(&mut landed, ours, &put_back);
        drop_archived_copy_of_live(&mut landed, &merged.binaries)?;
    }
    let keep = if !put_back.is_empty() || lacks_uncompared_of(&landed, held) {
        keep_in_history
    } else {
        with_history_of
    };
    landed = keep(&landed, &mut merged.binaries, held, &theirs.binaries)?;
    if let Some(chosen_at) = landed.times.last_modification_time {
        record_put_back(&mut merged, id, &put_back, chosen_at);
    }
    swap_entry_in_tree(&mut merged.root, landed);
    Ok(merged)
}

/// Apply a [`DissolveDecision`] made against a projection taken at
/// `projected_at_seq`: all of it, in one transaction, or none of it if the
/// mirror has moved since. Every drop is of a row as read, so a newer
/// version re-parked meanwhile stays.
fn apply_dissolve(
    engine: &mut Engine,
    uuid: uuid::Uuid,
    decision: DissolveDecision,
    projected_at_seq: i64,
) -> Result<Dissolved, EngineError> {
    use crate::ingest::ProjectedIngest;
    let DissolveDecision { mut drops, adopt } = decision;
    let Some((row, merged)) = adopt else {
        if drops.is_empty() {
            return Ok(Dissolved::Unchanged);
        }
        return Ok(
            match engine.drop_projected_rows(projected_at_seq, &drops)? {
                ProjectedIngest::Landed => Dissolved::Unchanged,
                ProjectedIngest::MirrorMoved => Dissolved::MirrorMoved,
            },
        );
    };
    // Same landing as a resolution's apply: re-ingest the merged vault,
    // dropping the row it settled with the rest.
    drops.push(row);
    match engine.ingest_projected_vault(&merged, projected_at_seq, &drops)? {
        ProjectedIngest::Landed => {
            engine.emit(ChangeEvent::EntriesUpdated(vec![uuid]));
            Ok(Dissolved::Adopted)
        }
        ProjectedIngest::MirrorMoved => Ok(Dissolved::MirrorMoved),
    }
}

/// Entry equality that ignores the order of custom fields and custom data,
/// which carries no meaning (KDBX keys them by name) and differs between local's projection
/// and an entry rebuilt from a peer row.
fn same_entry(a: &keepass_core::model::Entry, b: &keepass_core::model::Entry) -> bool {
    let sorted = |e: &keepass_core::model::Entry| {
        let mut e = e.clone();
        e.custom_fields.sort_by(|x, y| x.key.cmp(&y.key));
        e.custom_data.sort_by(|x, y| x.key.cmp(&y.key));
        for h in &mut e.history {
            h.custom_fields.sort_by(|x, y| x.key.cmp(&y.key));
        }
        e
    };
    sorted(a) == sorted(b)
}

/// Settle `uuid`'s parked rows against `local` until none is left that has
/// dissolved: drop dissolved rows, land any adopted merge (then re-project
/// `local`, since local changed, and re-check the remaining owners against
/// it). Each pass drops at least one row or stops, so the loop is bounded
/// by the owner count, plus one pass per row re-parked by another writer
/// during the settle.
///
/// If the mirror moved after `local` was projected, the decision is applied
/// not at all — no merge landed, no row dropped: the settle stops there,
/// leaving the rows parked for the next settle (the next sweep, local edit
/// of the entry or resolver open) rather than retrying against a mirror
/// something else is writing. `local` is re-projected, so the caller's next
/// entry is checked against the mirror as it now is.
///
/// Notes the entry in `landed` when a merge lands, so also where a later step
/// fails. Returns whether the settle was abandoned: it stopped because the
/// mirror moved after the projection it was deciding on, so rows it would
/// have dropped or landed may still be parked.
fn settle_entry_rows(
    engine: &mut Engine,
    local: &mut LocalProjection,
    session_key: &keepass_core::protector::SessionKey,
    uuid: uuid::Uuid,
    landed: &mut Vec<uuid::Uuid>,
) -> Result<bool, EngineError> {
    loop {
        let owners = conflict_rows::conflict_owners_for(engine.conn(), uuid)?;
        if owners.is_empty() {
            return Ok(false);
        }
        let decision = dissolve_decision(engine, &local.vault, session_key, uuid, &owners)?;
        match apply_dissolve(engine, uuid, decision, local.at_seq)? {
            Dissolved::Unchanged => return Ok(false),
            Dissolved::Adopted => {
                if !landed.contains(&uuid) {
                    landed.push(uuid);
                }
                *local = LocalProjection::take(engine)?;
            }
            Dissolved::MirrorMoved => {
                *local = LocalProjection::take(engine)?;
                return Ok(true);
            }
        }
    }
}

/// Reconcile ONE entry's parked conflict rows against the current local
/// state, dropping rows whose divergence has dissolved (Finding #10) and
/// landing what a dissolved row still carries (see [`dissolve_decision`]).
///
/// The badge query ([`conflict_rows::parked_conflict_uuids`]) is a cheap
/// `SELECT` that can't tell a live conflict from a dissolved one; the
/// merge-backed resolver ([`held_conflict_payload`]) only healed stale
/// rows lazily on open, so the badge could show a conflict the resolver
/// considered gone (a ghost badge). This restores the invariant "a
/// `conflict_entry(owner, E)` row exists iff E exists locally AND still
/// genuinely diverges from that owner's stored value" eagerly, on the
/// write side — so badge reads stay a trivial `SELECT`.
///
/// Cheap when `entry_uuid` has no parked rows (the overwhelmingly common
/// case): one indexed `SELECT` and return, no projection. Only an entry
/// that is *actually* in conflict pays the projection + per-owner merge —
/// rare, and exactly when the caller is already touching that conflict.
/// Call it after any local content edit or delete of an entry.
///
/// Best-effort, not part of the edit's atomic unit: callers run this in
/// its own transaction *after* the mutation has committed, so a crash in
/// the window, or another connection writing mid-settle (see
/// [`settle_entry_rows`]), leaves a transiently over-reported badge (never
/// lost vault data). The next ingest sweep ([`reconcile_all_conflict_rows`]) or
/// resolver-open ([`held_conflict_payload`]) is the backstop.
///
/// Returns whether the settle was **abandoned** — another connection wrote
/// between the projection and the apply, so rows that would have dropped or
/// landed stay transiently parked. That is "could not finish this time",
/// distinct from an `Err`, and a caller reporting whether conflicts are left
/// unsettled must treat both the same. The common no-conflict path returns
/// `Ok(false)`.
pub(crate) fn reconcile_conflict_rows(
    engine: &mut Engine,
    entry_uuid: uuid::Uuid,
) -> Result<bool, EngineError> {
    if conflict_rows::conflict_owners_for(engine.conn(), entry_uuid)?.is_empty() {
        return Ok(false);
    }
    #[cfg(test)]
    if FAIL_NEXT_SWEEP.with(std::cell::Cell::take) {
        return Err(EngineError::Serialise(
            "injected post-commit sweep failure (test)".to_owned(),
        ));
    }
    let mut local = LocalProjection::take(engine)?;
    let session_key = engine
        .field_protector_arc()
        .acquire_session_key()
        .map_err(|e| EngineError::Serialise(format!("acquire session key: {e}")))?;
    settle_entry_rows(
        engine,
        &mut local,
        &session_key,
        entry_uuid,
        &mut Vec::new(),
    )
}

/// Best-effort post-commit conflict sweep for the single-entry and group
/// mutation paths. The mutation has already committed; this reconciles any
/// parked conflict rows the edit may have dissolved. A failure here cannot
/// unwrite the committed edit; its only visible effect is that the entry's
/// conflict badge may over-report until the next settle, which heals it. So the
/// error is swallowed, not propagated — propagating would make a saved edit
/// look failed and risk a client discarding its own copy. Logged by KIND only:
/// a reconcile error can carry an entry UUID, and this is a library whose
/// stderr may be a client's log.
///
/// The atomic save does NOT use this — it folds the same outcome into its
/// `SaveOutcome::conflicts_unsettled` flag instead, so a client can retry the
/// sweep deliberately.
pub(crate) fn sweep_conflict_rows_after_commit(engine: &mut Engine, entry_uuid: uuid::Uuid) {
    let why = match reconcile_conflict_rows(engine, entry_uuid) {
        Ok(false) => return,
        Ok(true) => "abandoned: another connection wrote meanwhile",
        Err(err) => sweep_failure_kind(&err),
    };
    eprintln!(
        "keys-engine: post-commit conflict sweep didn't finish ({why}); the edit is saved \
         and the conflict stays held, so its badge may over-report until the next settle"
    );
}

/// Say that a sweep around a merge couldn't settle something.
pub(crate) fn log_unsettled(err: &EngineError) {
    eprintln!(
        "keys-engine: a conflict sweep around a merge failed ({}); what it couldn't \
         settle stays held",
        sweep_failure_kind(err)
    );
}

/// What to log of a sweep's failure: its kind only, never the error's text,
/// which can carry a UUID or path.
fn sweep_failure_kind(err: &EngineError) -> &'static str {
    match err {
        EngineError::Sqlite(_) => "sqlite",
        EngineError::Projection(_) => "projection",
        EngineError::Serialise(_) => "serialise",
        _ => "other",
    }
}

// Test-only seam: arm the next post-commit sweep (the one `reconcile_conflict_rows`
// does when an entry actually has parked rows) to fail with a synthetic error,
// so a test can prove the mutation still returns `Ok` and the conflict stays
// held. Mirrors projection's `arm_after_snapshot_interpose`; compiled out of
// release builds. (Plain `//`, not `///`: rustdoc can't document a macro call.)
#[cfg(test)]
thread_local! {
    static FAIL_NEXT_SWEEP: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(test)]
pub(crate) fn arm_sweep_failure() {
    FAIL_NEXT_SWEEP.with(|c| c.set(true));
}

/// Reconcile EVERY parked entry's conflict rows in one pass, before a merge
/// and after it. A sync can dissolve a conflict with peer C as a side effect
/// of adopting peer B's value (the ingest arms only clear the ingested owner,
/// owner-scoped), so after ingest we sweep the whole parked set to drop any
/// rows that dissolved. Before it, for a row an edit dissolved whose own sweep
/// didn't finish. Projects the vault once, and again only after a dissolve
/// lands an adopted merge or finds the mirror moved (see
/// [`settle_entry_rows`]).
///
/// Adds to `landed` the entries whose dissolve landed a merge — local
/// changed, so the caller reports them as merged (and saves). An entry that
/// can't be settled is logged, stays held and doesn't keep the rest from it.
/// Returns whether any entry's settle was abandoned, as
/// [`reconcile_conflict_rows`] does.
pub(crate) fn reconcile_all_conflict_rows(
    engine: &mut Engine,
    landed: &mut Vec<uuid::Uuid>,
) -> Result<bool, EngineError> {
    let parked = conflict_rows::parked_conflict_uuids(engine.conn())?;
    if parked.is_empty() {
        return Ok(false);
    }
    let mut local = LocalProjection::take(engine)?;
    let session_key = engine
        .field_protector_arc()
        .acquire_session_key()
        .map_err(|e| EngineError::Serialise(format!("acquire session key: {e}")))?;
    let mut abandoned = false;
    for uuid in parked {
        abandoned |= settle_entry_rows(engine, &mut local, &session_key, uuid, landed)
            .unwrap_or_else(|err| {
                log_unsettled(&err);
                false
            });
    }
    Ok(abandoned)
}

/// The synthetic "theirs" vault for a parked conflict `row`: `local_vault`
/// with the row's entry replaced by the owner's exact parked entry (spliced
/// into local's placement).
///
/// The parked entry's attachments bind into the clone's binary pool, which
/// is the local projection's (content-deduplicated), so the common case —
/// peer and local agree on the bytes — adds nothing to it.
fn theirs_vault(
    engine: &Engine,
    local_vault: &keepass_core::model::Vault,
    session_key: &keepass_core::protector::SessionKey,
    row: &conflict_rows::ParkedRow,
) -> Result<keepass_core::model::Vault, EngineError> {
    let mut theirs = local_vault.clone();
    let peer_entry = conflict_rows::reconstruct_peer_entry(
        engine.conn(),
        row,
        session_key,
        &mut theirs.binaries,
    )?;
    // Spliced into local's placement, so it carries local's placement
    // stamps too: the row stores no location, and a merge that takes this
    // entry whole must not clear local's.
    let mut peer_entry = peer_entry;
    if let Some(local_entry) = find_entry(&local_vault.root, peer_entry.id) {
        peer_entry.times.location_changed = local_entry.times.location_changed;
        peer_entry.previous_parent_group = local_entry.previous_parent_group;
    }
    swap_entry_in_tree(&mut theirs.root, peer_entry);
    Ok(theirs)
}

/// Replace the entry with `replacement.id` in the group tree with
/// `replacement` (in place, preserving its group). A no-op if no entry with
/// that id exists in the tree. Used to splice a reconstructed peer entry into
/// the synthetic "theirs" vault.
fn swap_entry_in_tree(
    group: &mut keepass_core::model::Group,
    replacement: keepass_core::model::Entry,
) {
    if let Some(slot) = group.entries.iter_mut().find(|e| e.id == replacement.id) {
        *slot = replacement;
        return;
    }
    for child in &mut group.groups {
        // Cheap to recurse; the entry lives in exactly one group.
        if contains_entry(child, replacement.id) {
            swap_entry_in_tree(child, replacement);
            return;
        }
    }
}

/// The external-change reconcile — the live sync path, backed by the
/// multi-peer **owner-rows** store.
///
/// Reads / parses / unlocks the disk kdbx and projects the remote vault, then
/// hands it to [`Engine::ingest_peer`] (the owner-rows ingest) under the
/// file's own owner ([`Owner::File`]). `ingest_peer` runs the per-entry `classify` brain
/// and, in one transaction:
///
/// - advances the local mirror for one-sided / non-overlapping peer edits
///   (`auto_merged`), and
/// - holds open genuine clashes — local untouched, the peer's value stored as
///   an `owner`-keyed `conflict_*` row (`conflicted`) the resolver reads.
///
/// **Loop-safety (the #1 invariant).** A held conflict advances *nothing*
/// locally, so there is nothing to save → no fresh-nonce re-push → the iroh
/// loop can't start. The discriminator is exact: `auto_merged`, `added`, *and*
/// `deleted` all empty ⇒ `NoChange`; any non-empty (a real local advance — a
/// merged edit, a peer-only add, or a propagated cross-peer delete) ⇒
/// `Applied`. This structural guarantee replaces the old `park_merge_is_no_op`
/// tree-compare guard. One addition, loop-safe because it writes only what
/// the file lacks: a clean mirror over a file that holds less than it (an
/// older copy put back) ⇒ `Applied` with empty stats and
/// `needs_write_back: true`, so the file is rewritten rather than settled on.
/// Entries held in a conflict don't count as lacking: once the rest is
/// written, two devices sharing the file differ in those alone, and neither
/// writes its own side over the other's again.
///
/// The badge ([`entries_with_parked_conflict`]) and the resolver's "theirs"
/// ([`held_conflict_payload`]) both read the owner rows directly — no derived
/// `held_conflicts` kv, no theirs-stash, no baseline refresh on this path.
///
/// **Write-back contract:** a client saves the KDBX from the advanced
/// projection on `Applied { needs_write_back: true }` — and ONLY then. A
/// digest-equal ingest (`needs_write_back: false`) means the disk file
/// already holds everything local does; rewriting it churns the file's
/// mtime for every other watcher, and between two rewrite-on-ingest
/// clients (two clients sharing a vault over syncthing/rsync) would
/// ping-pong forever.
///
/// Also returns the file as it was read, for the caller to record if the
/// reconcile settled.
pub(crate) fn reconcile_with_disk_park_conflicts(
    engine: &mut Engine,
    kdbx_path: &Path,
    composite_key: &CompositeKey,
    _now: chrono::DateTime<chrono::Utc>,
    kdf: KdfPolicy<'_>,
    change: Option<crate::save::KeyChange<'_>>,
) -> Result<DiskReconcile, EngineError> {
    // The disk file is one peer under Owner::File — the
    // file-watcher / Syncthing / external-client path. It is the vault's own
    // file, whose KDF settings its user may legitimately change in any
    // client — so a changed cost isn't refused outright like a peer's, but
    // it isn't derived until the user approves it either.
    let (bytes, read) = crate::VouchedFile::read(kdbx_path)?;
    let disk = parse_kdbx_header(bytes)?;
    kdf_cost::check_vault_header(&disk, recorded_kdf_cost(engine)?.as_ref(), kdf)?;
    let disk = unlock_kdbx(engine, disk, composite_key)?;
    let admitted = engine.check_factors(&disk, composite_key, change)?;
    let ingested = ingest_kdbx_as_owner(engine, &disk, Owner::File)?;
    // This mirror now saves under this file's envelope, so its recorded
    // cipher / KDF cost follow the file — recorded only once the file has
    // decrypted and passed the replica gate inside the ingest.
    crate::meta::refresh_kdbx_outer_header_facts(engine.conn(), disk.outer_header())?;
    // So do its key factors, salt included: what a save into this envelope is
    // held to. Unless the file is to be put back under the recorded ones.
    let key_owed =
        admitted.key_changed && change.is_some_and(|c| c.end_on == crate::save::EndOn::Recorded);
    if !key_owed {
        engine.record_merged_key_factors(
            &crate::save::KeyFactorRecord::of(&disk)?,
            &admitted.accepted,
        )?;
    }
    Ok(DiskReconcile {
        result: ingested.result,
        read,
        settled: ingested.settled,
        shortfall: ingested.shortfall,
        key_changed: admitted.key_changed,
        key_owed,
    })
}

/// Per-device-key sync transport: ingest a fetched peer KDBX blob under the
/// peer's own device-id `owner`, so 3+ peers' divergences land in distinct
/// owner rows (vs the single [`Owner::File`] used for the disk-watcher path). Same
/// owner-rows engine; the owner string is the only difference — plus the
/// KDF-cost gate, which runs on the blob's unauthenticated outer header before
/// any key derivation ([`ensure_same_kdf_cost`]).
///
/// The bytes last merged from `owner` are answered [`ParkConflictsResult::NoChange`]
/// before any gate or derivation ([`PeerHead`]): this mirror already holds
/// everything they carry. With `must_open` they are merged as any others
/// are, for a caller the answer also has to show that the copy opens under
/// `composite_key`.
pub(crate) fn ingest_peer_from_kdbx(
    engine: &mut Engine,
    kdbx_path: &Path,
    composite_key: &CompositeKey,
    owner: &str,
    must_open: bool,
) -> Result<PeerCopyIngest, EngineError> {
    let owner = PeerOwner::new(owner)?;
    let bytes = std::fs::read(kdbx_path)?;
    let head = PeerHead::of(owner, &bytes);
    if !must_open && head.already_applied(engine)? {
        return Ok(PeerCopyIngest {
            result: ParkConflictsResult::NoChange,
            settled: true,
        });
    }
    let peer = parse_kdbx_header(bytes)?;
    ensure_same_kdf_cost(engine, &peer)?;
    let peer = unlock_kdbx(engine, peer, composite_key)?;
    let ingested = ingest_kdbx_as_owner(engine, &peer, Owner::Peer(owner))?;
    if ingested.settled {
        head.record(engine)?;
    }
    Ok(ingested.into())
}

/// A peer's copy as this mirror remembers merging it: the owner it came
/// from and the SHA-256 of its exact bytes (`peer_applied_head`, one row
/// per owner, migration 0014). Recorded once a merge of those bytes
/// takes all they hold ([`OwnerIngest::settled`]), so merging them
/// again would change nothing; a refused or failed ingest, or one that
/// parked a conflict, records nothing. The row lives in the mirror it
/// describes: a mirror rebuilt from its vault file has none and merges
/// each peer's copy again.
struct PeerHead<'a> {
    owner: &'a str,
    content_sha256: [u8; 32],
}

impl<'a> PeerHead<'a> {
    fn of(owner: PeerOwner<'a>, bytes: &[u8]) -> Self {
        Self {
            owner: owner.0,
            content_sha256: Sha256::digest(bytes).into(),
        }
    }

    /// Whether these are the bytes last merged from this owner.
    fn already_applied(&self, engine: &Engine) -> Result<bool, EngineError> {
        let recorded: Option<Vec<u8>> = engine
            .conn()
            .query_row(
                "SELECT content_sha256 FROM peer_applied_head WHERE owner = ?1",
                params![self.owner],
                |r| r.get(0),
            )
            .optional()?;
        Ok(recorded.as_deref() == Some(self.content_sha256.as_slice()))
    }

    /// Remember these as the bytes last merged from this owner.
    fn record(&self, engine: &Engine) -> Result<(), EngineError> {
        engine.conn().execute(
            "INSERT INTO peer_applied_head (owner, content_sha256) VALUES (?1, ?2) \
             ON CONFLICT(owner) DO UPDATE SET content_sha256 = excluded.content_sha256",
            params![self.owner, self.content_sha256.as_slice()],
        )?;
        Ok(())
    }
}

/// The KDF-cost gate: refuse a peer replica whose outer header demands a
/// different KDF cost ([`crate::kdf_cost`]) from this mirror's vault file.
/// The header is unauthenticated until the KDF has run, so this is checked
/// from the header alone — no derivation, nothing written.
fn ensure_same_kdf_cost(engine: &Engine, peer: &Kdbx<HeaderRead>) -> Result<(), EngineError> {
    let local = crate::meta::read_kdf_cost(engine.conn())?;
    let peer = KdfCost::of_header(peer)?;
    if peer == local {
        Ok(())
    } else {
        Err(EngineError::KdfParametersMismatch { local, peer })
    }
}

/// The KDF cost the mirror recorded for its vault file, `None` when it
/// recorded none (a fresh or pre-fact-row mirror).
pub(crate) fn recorded_kdf_cost(engine: &Engine) -> Result<Option<KdfCost>, EngineError> {
    match crate::meta::read_kdf_cost(engine.conn()) {
        Ok(cost) => Ok(Some(cost)),
        Err(EngineError::MirrorKdfUnknown) => Ok(None),
        Err(e) => Err(e),
    }
}

/// Adopt a peer replica whose KDF settings changed — the approved
/// counterpart of [`ingest_peer_from_kdbx`]. The peer blob is derived only
/// if its header demands exactly the `approved` cost; it then merges under
/// `owner` like any peer replica, and the merged mirror is saved to the
/// vault file at `vault_path` in **that file's own envelope with only its
/// KDF settings replaced** by the approved ones (fresh seeds), so this
/// vault's file — and every replica it publishes — carries the adopted
/// settings, and the mirror records them as its own.
///
/// What an approval covers is the KDF settings the user was shown, and
/// nothing else of the peer's envelope: the vault keeps its own KDBX
/// version, outer cipher, compression and inner-stream cipher whatever the
/// peer's are. A KDF the vault's format can't carry (Argon2 in a KDBX3
/// file) is refused from the headers, before any derive, rather than taken
/// as licence to change the format
/// ([`EngineError::KdfUnsupportedByFormat`]).
///
/// The vault's file is derived as the save template, gated on its recorded
/// cost (or the approved one) under `ceiling`; then the peer; then the
/// template's re-key to the approved settings. All run before anything
/// merges, so a failure there leaves the mirror untouched. The facts are recorded only after the
/// save lands: a failed save leaves the mirror merged but keyed as before,
/// so the next peer round asks again rather than refusing this vault's own
/// file.
#[allow(clippy::too_many_arguments)] // the adoption's inputs are each distinct
pub(crate) fn adopt_peer_kdf(
    engine: &mut Engine,
    peer_path: &Path,
    composite_key: &CompositeKey,
    owner: &str,
    approved: &KdfCost,
    ceiling: KdfCeiling,
    vault_path: &Path,
    temp_dir: Option<&Path>,
) -> Result<PeerCopyIngest, EngineError> {
    let owner = PeerOwner::new(owner)?;
    let peer_bytes = std::fs::read(peer_path)?;
    let head = PeerHead::of(owner, &peer_bytes);
    let peer = parse_kdbx_header(peer_bytes)?;
    let peer_cost = KdfCost::of_header(&peer)?;
    if peer_cost != *approved {
        // The approval was for other settings — the peer has moved on since
        // the user saw it. Refused as any unapproved peer cost is.
        return Err(EngineError::KdfParametersMismatch {
            local: crate::meta::read_kdf_cost(engine.conn())?,
            peer: peer_cost,
        });
    }
    // The peer's parameters as its header states them: the approved cost
    // plus a salt of the peer's length, which the re-key replaces.
    let approved_params = peer
        .header()
        .decode_kdf_params()
        .map_err(|e| EngineError::Serialise(format!("read peer kdf parameters: {e}")))?;
    // The save template is the vault's own file, which the save replaces —
    // so it must be one the mirror has absorbed (as for any save): what sits
    // at the path otherwise has been neither merged nor identity-checked.
    // Checked here, and again after the derives, which can take a while.
    let (bytes, signature) = crate::KdbxStateSignature::read_file(vault_path)?;
    crate::save::ensure_absorbed(engine, signature)?;
    let template = parse_kdbx_header(bytes)?;
    // A KDBX3 header carries AES-KDF rounds only; anything else would mean
    // changing the vault's format, which the approval doesn't cover.
    if template.version() == Version::V3 && !matches!(approved_params, KdfParams::AesKdf { .. }) {
        return Err(EngineError::KdfUnsupportedByFormat {
            kdf: approved.clone(),
        });
    }
    // Its own derive is gated like any open of it: the recorded settings, or
    // the approved ones should it already carry them.
    kdf_cost::check_vault_header(
        &template,
        recorded_kdf_cost(engine)?.as_ref(),
        KdfPolicy {
            ceiling,
            approved: Some(approved),
        },
    )?;
    // Unlocked with no field protector, like any save template: the save
    // projects the mirror over its contents.
    let mut template = template
        .unlock(composite_key)
        .map_err(|e| crate::error::unlock_failure("unlock vault kdbx", &e))?;
    engine.ensure_same_replica(
        crate::identity::file_identity(&template),
        &template.vault().meta.custom_data,
    )?;
    let opened_by = crate::save::KeyFactorRecord::of(&template)?;
    // Before the peer is merged, as nothing should come in with a refusal.
    engine.ensure_accepts(&opened_by)?;
    // The peer must open before the vault pays for a re-key to its settings.
    let peer = unlock_kdbx(engine, peer, composite_key)?;
    template
        .rekey_with_kdf(composite_key, &approved_params)
        .map_err(|e| {
            EngineError::Serialise(format!(
                "re-key the vault file to the approved KDF settings: {e}"
            ))
        })?;
    crate::save::ensure_replaceable(engine, vault_path)?;
    let ingested = ingest_kdbx_as_owner(engine, &peer, Owner::Peer(owner))?;
    // Adopting the peer's KDF changes the vault's KDF COST, so this goes through
    // `save_adopting_kdf`: a write that lands but fails to record must leave the
    // file reading `Changed` (healed through the merge path, which honours KDF
    // approval), not marked merged and routed to the direct save path.
    let (written, seq_at_start) =
        crate::save::save_adopting_kdf(engine, vault_path, &mut template, &opened_by, temp_dir)?;
    // The adopted settings become the recorded ones, and the file just written
    // holds them, so settle the watermark past the fact rows — unless another
    // writer moved the mirror while the save ran, in which case the file lacks
    // that change and the mirror is left owing a write. The save already
    // reported the file.
    //
    // The write has landed (at the new KDF cost), so a failure here — settling
    // the file, or recording the sync head below — is a written-not-recorded,
    // not a "nothing written": the file at `vault_path` holds this save's
    // bytes under the adopted settings, and opens next time under them.
    //
    // By the time this settle runs, `save_adopting_kdf` above has returned Ok,
    // so `record_after_write` inside it has ALREADY recorded the mirror↔file
    // correspondence: this engine's recorded signature IS the file just
    // written, and `ensure_absorbed` passes — NOT `VaultFileChanged`. But the
    // adopted KDF cost was not settled, so the recorded cost stays the old one
    // while the file on disk carries the new one. The next DIRECT save would
    // open at the recorded (old) cost with no approval and be refused
    // `KdfApprovalRequired`, and a reconcile finds the signature unchanged and
    // returns `UpToDate` — neither heals it. The heal is RE-ADOPTION: a failed
    // settle leaves the sync head unrecorded (below), so the peer copy is
    // asked about again, and the template gate (`check_vault_header`, with the
    // approved cost) accepts a file already at that cost. Surface it typed so
    // the caller keeps the adopted file rather than treating the adoption as
    // failed.
    crate::save::KeyFactorRecord::of(&template)
        .and_then(|factors| {
            engine.settle_new_file(&written, template.outer_header(), seq_at_start, &factors)
        })
        .map_err(|cause| EngineError::SaveWrittenNotRecorded(Box::new(cause)))?;
    // Only now, so a failed save leaves this copy to be asked about again.
    if ingested.settled {
        head.record(engine)
            .map_err(|cause| EngineError::SaveWrittenNotRecorded(Box::new(cause)))?;
    }
    engine.emit(ChangeEvent::SaveCompleted);
    Ok(ingested.into())
}

/// Parse a KDBX file's bytes up to its outer header — everything that can
/// be known about it before a key derivation.
fn parse_kdbx_header(bytes: Vec<u8>) -> Result<Kdbx<HeaderRead>, EngineError> {
    Kdbx::open_from_bytes(bytes)
        .map_err(|e| EngineError::KdbxUnreadable(format!("open kdbx: {e}")))?
        .read_header()
        .map_err(|e| EngineError::KdbxUnreadable(format!("read kdbx header: {e}")))
}

/// Open the vault's own file at `path` under `composite_key`, deriving only
/// if its KDF settings pass `kdf` (against `recorded`, the cost a mirror
/// recorded for it, if any). Returns it with the file as it was read, which
/// is what a caller ingesting it must record. Needs no engine, so the
/// derivation can run without holding one.
///
/// # Errors
///
/// [`EngineError::Io`] or [`EngineError::KdbxUnreadable`] for a file that
/// can't be read, [`EngineError::KdfApprovalRequired`] from its header alone,
/// [`EngineError::VaultKeyRefused`] if the key doesn't open it.
pub fn open_vault_file(
    path: &Path,
    composite_key: &CompositeKey,
    recorded: Option<&KdfCost>,
    kdf: KdfPolicy<'_>,
) -> Result<(Kdbx<Unlocked>, crate::VouchedFile), EngineError> {
    let (bytes, file) = crate::VouchedFile::read(path)?;
    let header = parse_kdbx_header(bytes)?;
    kdf_cost::check_vault_header(&header, recorded, kdf)?;
    let unlocked = header
        .unlock(composite_key)
        .map_err(|e| crate::error::unlock_failure("unlock vault kdbx", &e))?;
    Ok((unlocked, file))
}

/// Unlock a read KDBX under `composite_key` — the key derivation.
fn unlock_kdbx(
    engine: &Engine,
    header_read: Kdbx<HeaderRead>,
    composite_key: &CompositeKey,
) -> Result<Kdbx<Unlocked>, EngineError> {
    header_read
        .unlock_with_protector(composite_key, Some(engine.field_protector_arc()))
        .map_err(|e| crate::error::unlock_failure("unlock disk kdbx", &e))
}

/// What merging one peer's copy did: its merge result, and whether the
/// copy is settled — this mirror holds everything it carries, so it needn't
/// be offered again.
///
/// A copy is unsettled when its merge held a conflict for the user (the
/// peer's value lives only in the conflict rows, which dismissing the badge
/// drops), or left some of an entry's history with a peer that has yet to
/// take our version of it. Neither changes anything here, so such a merge can answer
/// [`ParkConflictsResult::NoChange`] and still leave its copy unsettled. So
/// an unsettled copy doesn't always have a badge to show. A peer that never
/// takes ours is merged again, at the cost of a key derivation, each time its
/// copy is offered (over document sync, after the next unlock).
#[derive(Debug, Clone)]
pub struct PeerCopyIngest {
    pub result: ParkConflictsResult,
    pub settled: bool,
}

/// What [`reconcile_with_disk_park_conflicts`] did with the vault file.
pub(crate) struct DiskReconcile {
    pub(crate) result: ParkConflictsResult,
    /// The file as it was read.
    pub(crate) read: crate::VouchedFile,
    /// See [`OwnerIngest::settled`].
    pub(crate) settled: bool,
    pub(crate) shortfall: FileShortfall,
    /// The file opened under other key factors than the mirror recorded.
    pub(crate) key_changed: bool,
    /// The vault keeps the recorded ones, so the file is owed a write under
    /// them.
    pub(crate) key_owed: bool,
}

/// What a reconcile found the vault file and the mirror to hold differently,
/// and doesn't by itself owe the file a write for
/// ([`Engine::file_shortfall`]). A write for these would lose the file's copy,
/// or have two devices that share it rewrite it in turn, so a caller about to
/// delete the mirror is told instead.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FileShortfall {
    /// Entries the file has, without everything the mirror holds of them: an
    /// old version, the expiry, the built-in icon or the custom data.
    pub held_in_part: Vec<uuid::Uuid>,
}

/// What [`ingest_kdbx_as_owner`] did with one copy.
struct OwnerIngest {
    result: ParkConflictsResult,
    /// The merge took everything the copy holds: it parked no conflict, and
    /// left nothing for the peer to take our version first. Only then is the
    /// copy done with ([`PeerHead`]): a parked peer value lives only in
    /// conflict rows, which dismissing the badge drops, and what was left
    /// behind is taken from the same bytes if only our side has changed since.
    settled: bool,
    /// Empty for a peer's copy.
    shortfall: FileShortfall,
}

impl From<OwnerIngest> for PeerCopyIngest {
    fn from(ingested: OwnerIngest) -> Self {
        Self {
            result: ingested.result,
            settled: ingested.settled,
        }
    }
}

fn ingest_kdbx_as_owner(
    engine: &mut Engine,
    disk_kdbx: &Kdbx<Unlocked>,
    owner: Owner<'_>,
) -> Result<OwnerIngest, EngineError> {
    // Project the remote vault — the same prefix the eager-merge path used.
    let mut remote_vault = disk_kdbx
        .vault_with_unwrapped_protected()
        .map_err(|e| EngineError::Serialise(format!("unwrap disk protected: {e}")))?;
    // The file's identity, stamped if its root has none — the identity the
    // ingest gave the mirror from the same file.
    crate::identity::assign_file_identity(&mut remote_vault, disk_kdbx);

    // Owner-rows ingest under `owner` (Owner::File for the disk path, the peer's
    // device id for the per-device-key transport). `ingest_peer` advances local
    // on auto-merge and writes owner rows on a held conflict, committing its
    // own transaction.
    let outcome = engine.ingest_owned(owner, &remote_vault)?;
    let settled = outcome.conflicted.is_empty() && outcome.left_for_peer.is_empty();

    // Loop-safety discriminator: only an advanced local side (a non-empty
    // `auto_merged`, `added`, `deleted`, `moved`, or `history_pruned`) is
    // something to save. A held conflict advanced nothing → NoChange → no save
    // → no re-push → the loop never starts. The badge reads the owner rows
    // directly, so `conflicted` does NOT make this `Applied`. A propagated
    // cross-peer delete (Phase 5b), location move (Phase 5d), or history change
    // (peer snapshots folded in, or a propagated snapshot deletion) is a real
    // local change, so it does (mirrors the `added` bucket). Loop-safe: an
    // adopted move takes the peer's verbatim `location_changed`, and the
    // history fold is idempotent once both sides hold the same union, so the
    // re-saved value matches what the peer holds → the peer's next pull sees
    // nothing newer → the loop settles.
    let local_advanced = !(outcome.auto_merged.is_empty()
        && outcome.added.is_empty()
        && outcome.deleted.is_empty()
        && outcome.moved.is_empty()
        && outcome.groups_added.is_empty()
        && outcome.groups_updated.is_empty()
        && outcome.groups_moved.is_empty()
        && outcome.groups_deleted.is_empty()
        && outcome.history_pruned.is_empty());
    if !local_advanced {
        // Nothing came in, but the vault FILE may still hold less than the
        // mirror: an older copy put back underneath it (a sync tool or a
        // file-hosting client restoring a previous version, a backup restore).
        // The mirror is ahead, so the pass changes nothing locally, yet the
        // file must be rewritten or the next fresh read (another app, another
        // device, a rebuilt mirror) undoes whatever the mirror holds beyond it
        // — a recycle or delete comes back. Only for the file: a peer that's
        // behind catches up by pulling local's head. Only over a clean mirror:
        // a dirty one already owes the file a write, which stays the save
        // orchestrator's to flush (and a re-ingest refuses it meanwhile).
        // Entries whose versions weren't settled are left out of the
        // comparison: they keep the park model's no-save rule (see above),
        // and say nothing of what else the file lacks. An entry left for the
        // peer (`left_for_peer`) doesn't stop the write: another device on
        // this file reads our version from it, over the history we decided
        // by. Old versions only the replaced file held go with it, if no
        // device that wrote it is still there.
        let mut result = ParkConflictsResult::NoChange;
        let mut shortfall = FileShortfall::default();
        if owner == Owner::File {
            let clean = !engine.persistence_state()?.is_dirty();
            let mut local_vault = engine.project_to_vault()?;
            leave_out(&mut local_vault.root, &outcome.conflicted);
            leave_out(&mut remote_vault.root, &outcome.conflicted);
            shortfall.held_in_part = crate::ingest::held_in_part(&local_vault, &remote_vault);
            let lacks_more = file_lacks_content(&mut local_vault, &remote_vault)?;
            if clean && lacks_more {
                result = ParkConflictsResult::Applied {
                    applied: MergeStats::default(),
                    parked: parked_summary(&outcome.conflicted),
                    needs_write_back: true,
                };
            }
        }
        return Ok(OwnerIngest {
            result,
            settled,
            shortfall,
        });
    }

    let stats = MergeStats {
        entries_added: outcome.added.len(),
        entries_updated: outcome.auto_merged.len(),
        entries_deleted: outcome.deleted.len(),
        entries_moved: outcome.moved.len(),
        groups_added: outcome.groups_added.len(),
        groups_updated: outcome.groups_updated.len(),
        groups_moved: outcome.groups_moved.len(),
        groups_deleted: outcome.groups_deleted.len(),
        history_pruned: outcome.history_pruned.len(),
    };
    let parked = parked_summary(&outcome.conflicted);

    // The write-back discriminator: does the merged local state differ from
    // what the file we just ingested holds? Compared with the content-digest
    // convergence oracle — the same equality the fuzz harness asserts with.
    // Digest-equal ⇒ the ingest was one-way (a pure external edit, now adopted)
    // and rewriting the file would add nothing; digest-unequal ⇒ local holds
    // content the disk peer lacks (a genuine two-sided merge, or a parked
    // conflict's held local value — which the park model deliberately projects
    // over the file until resolved). Computed only on the Applied arm, so the
    // common NoChange path never pays for a projection.
    let mut local_vault = engine.project_to_vault()?;
    let (needs_write_back, shortfall) = if owner == Owner::File {
        let mut held_in_part = crate::ingest::held_in_part(&local_vault, &remote_vault);
        // Named as held already.
        held_in_part.retain(|id| !outcome.conflicted.contains(id));
        // An old version alone isn't owed a write, but one that came from a
        // conflict that has just ended may be nowhere but here.
        let only_copy = held_in_part
            .iter()
            .any(|id| outcome.landed_from_held.contains(id));
        (
            file_lacks_content(&mut local_vault, &remote_vault)? || only_copy,
            FileShortfall { held_in_part },
        )
    } else {
        let differs = crate::facets::vault_digest(&remote_vault)?
            != crate::facets::vault_digest(&local_vault)?;
        (differs, FileShortfall::default())
    };

    engine.emit(ChangeEvent::ExternalChangeMerged {
        applied: stats.clone(),
    });

    Ok(OwnerIngest {
        result: ParkConflictsResult::Applied {
            applied: stats,
            parked,
            needs_write_back,
        },
        settled,
        shortfall,
    })
}

fn parked_summary(conflicted: &[uuid::Uuid]) -> ParkedConflictsSummary {
    ParkedConflictsSummary {
        entries_with_parked_conflict: conflicted.iter().map(uuid::Uuid::to_string).collect(),
        ..Default::default()
    }
}

/// Does `file` lack content `mirror` has, by the convergence digest? A
/// built-in icon alone doesn't count, and `mirror`'s are overwritten to
/// compare: the merge has no order between two of them, so two devices that
/// chose differently would write one file in turn for ever.
fn file_lacks_content(
    mirror: &mut keepass_core::model::Vault,
    file: &keepass_core::model::Vault,
) -> Result<bool, EngineError> {
    let icons = crate::util::tree::collect_entries(&file.root)
        .into_iter()
        .map(|e| (e.id.0, e.icon_id))
        .collect();
    take_builtin_icons(&mut mirror.root, &icons);
    Ok(crate::facets::vault_digest(file)? != crate::facets::vault_digest(mirror)?)
}

fn take_builtin_icons(
    group: &mut keepass_core::model::Group,
    icons: &std::collections::HashMap<uuid::Uuid, u32>,
) {
    for entry in &mut group.entries {
        if let Some(icon) = icons.get(&entry.id.0) {
            entry.icon_id = *icon;
        }
    }
    for child in &mut group.groups {
        take_builtin_icons(child, icons);
    }
}

/// Take `entries` out of `group` and every group under it.
fn leave_out(group: &mut keepass_core::model::Group, entries: &[uuid::Uuid]) {
    group.entries.retain(|e| !entries.contains(&e.id.0));
    for child in &mut group.groups {
        leave_out(child, entries);
    }
}

// ---------------------------------------------------------------------------
// Parked-conflict surface — queries + marker-clearing.
// ---------------------------------------------------------------------------

/// Return the UUIDs of every entry currently **held** in an unresolved
/// sync conflict — the resolver badge set.
///
/// Reads the owner-rows store directly: any entry with at least one stored
/// peer `conflict_*` row (`SELECT DISTINCT entry_uuid FROM conflict_entry`).
/// This replaced the derived `held_conflicts` kv — the badge is now a plain
/// query over the rows [`reconcile_with_disk_park_conflicts`] populates, so it
/// can't flap or go stale, and it survives engine close + reopen for free.
pub(crate) fn entries_with_parked_conflict(
    engine: &Engine,
) -> Result<Vec<uuid::Uuid>, EngineError> {
    conflict_rows::parked_conflict_uuids(engine.conn())
}

/// Dismiss the held-conflict badge on the named entry locally by dropping its
/// owner (`conflict_*`) rows across every peer. Not a version held from the
/// vault's own file, which may be nowhere else: that one stays, and the badge
/// with it, until the user resolves it.
///
/// This is the **local** dismissal half of hold-open: clearing the rows drops
/// the entry from the owner-rows badge query immediately on this device.
/// Cross-peer convergence is driven separately by the
/// `keys.conflict_resolutions.v1` record that
/// [`crate::conflict_resolution::apply_conflict_resolution`] writes — merely
/// clearing the rows here does not resolve the conflict on other peers.
///
/// Idempotent: an entry with no stored conflict rows returns 0.
///
/// Returns the number of `conflict_entry` rows removed.
pub(crate) fn clear_parked_conflict_marker(
    engine: &mut Engine,
    entry_uuid: uuid::Uuid,
    _now: chrono::DateTime<chrono::Utc>,
) -> Result<u32, EngineError> {
    conflict_rows::drop_peer_conflict_rows(engine.conn(), entry_uuid)
}
