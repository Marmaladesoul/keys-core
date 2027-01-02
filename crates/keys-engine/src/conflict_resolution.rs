//! Conflict-resolution apply — Phase 4 task 4.7.
//!
//! Implements [`Engine::apply_conflict_resolution`](crate::Engine::apply_conflict_resolution):
//! the back half of the conflict dance kicked off by the resolver-open
//! path ([`Engine::held_conflict_payload`](crate::Engine::held_conflict_payload)).
//!
//! When `held_conflict_payload` rebuilds a held conflict it
//! stashes a `PendingConflictContext` on the engine alongside the
//! public [`crate::events::ConflictPayload`] (both keyed by a
//! synthetic `i64`). The frontend renders a resolver UI, gathers the
//! user's per-field / per-attachment / per-icon / delete-vs-edit
//! choices into a [`keepass_merge::Resolution`], and calls back into
//! [`Engine::apply_conflict_resolution`] with the stash id and the
//! resolution.
//!
//! Apply is a thin pass-through:
//!
//! 1. Take the stashed context by id (consumed — second call with the
//!    same id returns [`EngineError::NotFound`]).
//! 2. Run `keepass_merge::apply_merge` against the stashed local /
//!    remote vaults and outcome, with the caller's resolution.
//! 3. Record a `keys.conflict_resolutions.v1` entry into the merged
//!    vault's Meta for every resolved facet, so the decision propagates
//!    and peers adopt the resolving side's value (design §5.3). The
//!    record carries no value and no side — secret-safe; the chosen value
//!    rides as ordinary protected entry data that step 2 already set.
//! 4. Reconcile timestamps and re-ingest the merged [`Vault`] into
//!    `SQLite` in a single transaction, which lands only if the mirror's
//!    `mutation_seq` hasn't moved since the projection it was merged from:
//!    that is a whole-vault snapshot and would discard whatever moved it. In
//!    the same transaction, drop only the owner (`conflict_*`) rows the
//!    resolver read — the surfaced row and any other owner's row with the
//!    same value, as last read — so a row the user never saw stays parked.
//! 5. If the mirror had moved, project it and read the rows again. With the
//!    entry in conflict and the version held against it both as the resolver
//!    showed them, go back to step 2 on the fresh projection, a bounded number
//!    of times. Otherwise refuse.
//!
//!    The same re-reading comes before step 2 if one of those rows was stored
//!    again meanwhile, which doesn't move the mirror. If the version held is
//!    no longer as shown and the mirror hasn't moved, the choice goes ahead on
//!    what was shown, and the newer row stays parked.
//! 6. Emit [`crate::events::ChangeEvent::ExternalChangeMerged`] with
//!    empty `conflicts`.
//!
//! ## Atomicity
//!
//! The `apply_merge` step runs against an owned clone of the local
//! vault; failure bails before touching `SQLite`. The re-ingest path
//! wraps the entire `SQLite` walk in a single transaction. The stash
//! is consumed *before* either step, so a failed apply does not leave
//! the same id reusable — by design, a retry needs a fresh
//! `held_conflict_payload` rebuild because the caller's mental model of
//! the conflict shape may be stale.
//!
//! ## Resolution validation
//!
//! `keepass_merge::apply_merge` runs a read-only validation pass
//! first; any mismatch (entry not in conflict bucket, field key not
//! in delta list, missing resolution for a `delete_edit` conflict,
//! `KeepBoth` on a single-sided attachment) is collapsed to
//! [`EngineError::ResolutionMismatch`] via the `MergeError` Display. A
//! choice step 5 refuses gets the same error: nothing has been applied,
//! the conflict stays held, and the caller rebuilds the resolver from
//! `held_conflict_payload`.

use std::collections::HashSet;

use chrono::{DateTime, Utc};
use keepass_core::model::{EntryId, Vault};
use keepass_merge::{ConflictKind, ConflictResolution, MergeOutcome, Resolution};
use secrecy::SecretString;
use uuid::Uuid;

use crate::conflict_rows;
use crate::engine::{Engine, MERGE_REPROJECT_ATTEMPTS};
use crate::error::EngineError;
use crate::events::{ChangeEvent, ConflictPayload};
use crate::ingest::{EntryPart, ProjectedIngest};
use crate::quiet::Quiet;
use crate::reconcile::{MergeStats, conflict_as_shown, swap_entry_in_tree};

use crate::util::PASSWORD_FIELD;
use crate::util::tree::find_entry;

/// Internal stash entry siblinged with a public [`ConflictPayload`].
///
/// Holds the additional context [`Engine::apply_conflict_resolution`]
/// needs to drive `keepass_merge::apply_merge` without re-running the
/// merge or re-asking the caller for the composite key:
///
/// - the full [`MergeOutcome`] (the public payload only carries the
///   conflict buckets);
/// - both pre-merge vaults (so apply has both sides verbatim, and the
///   per-side reveal path can read either);
/// - the `mutation_seq` as of `local_vault`'s projection, so apply can tell
///   whether the mirror has moved on from that snapshot;
/// - the conflict row `remote_vault` was rebuilt from, first, and every
///   other owner's row parking the same peer value, as read: the rows the
///   user's choice answers, and the only rows apply drops.
///
/// The apply path re-ingests the merged [`Vault`] directly via
/// `Engine::ingest_projected_vault`, so the context no longer carries a disk Kdbx
/// envelope or the disk bytes — the owner-rows switch dropped the baseline
/// refresh from these paths (the database envelope and its `meta.*` header
/// rows are unchanged by an in-memory re-ingest).
pub(crate) struct PendingConflictContext {
    pub(crate) payload: ConflictPayload,
    pub(crate) outcome: MergeOutcome,
    pub(crate) projected_at_seq: i64,
    pub(crate) local_vault: Vault,
    pub(crate) remote_vault: Vault,
    pub(crate) remote_rows: Vec<conflict_rows::ParkedRow>,
}

impl std::fmt::Debug for PendingConflictContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // `MergeOutcome` and `Vault` are heavy types that would dominate
        // any debug-print and add zero signal here — the payload id and
        // bucket sizes are the only thing a caller actually needs.
        // `finish_non_exhaustive` makes the intent explicit to clippy.
        f.debug_struct("PendingConflictContext")
            .field("payload_id", &self.payload.id)
            .field("entry_conflicts", &self.payload.entry_conflicts.len())
            .field(
                "delete_edit_conflicts",
                &self.payload.delete_edit_conflicts.len(),
            )
            .finish_non_exhaustive()
    }
}

/// The apply implementation. Pulled out of [`Engine`] so the method
/// body stays narrow — mirrors the free-function split used across
/// `reconcile`.
pub(crate) fn apply_conflict_resolution(
    engine: &mut Engine,
    id: i64,
    resolution: &Resolution,
) -> Result<(), EngineError> {
    // 1. Consume the stash. A second call with the same id falls
    //    through to NotFound. Also drop the peek-side payload mirror
    //    so [`Engine::pending_conflict`] starts returning `None` —
    //    even if the apply walk below fails, the context is gone
    //    (see this fn's type-level doc on irrevocable consumption).
    let ctx = engine
        .take_pending_conflict_context(id)
        .ok_or(EngineError::NotFound {
            entity: "conflict_payload",
        })?;
    engine.discard_pending_conflict_payload(id);

    // Stamp the resolution record from the engine's injected clock, not
    // the system wall clock — otherwise a test / fuzzer that pins edit
    // times via a FixedClock gets a `resolved_at` in real "now", later
    // than every pinned edit and resolution it is compared with
    // (Finding #9). Production (SystemClock) is unaffected.
    let now = engine.now();
    let mut shown = ctx;
    // A sync while the resolver was open can have stored the version held
    // again, sealed afresh, which doesn't move the mirror. The choice answers
    // that row too, so read the rows again, or it would be left held.
    for row in &shown.remote_rows {
        if !row.is_as_read(engine.conn())? {
            if let Some(again) = conflict_as_shown(engine, &shown)? {
                shown = again;
            }
            break;
        }
    }
    for _ in 0..MERGE_REPROJECT_ATTEMPTS {
        let merged = resolved_vault(&shown, resolution, now)?;
        // 4. Re-ingest the merged vault directly. No KDBX envelope needed: the
        //    database header (cipher / KDF / `meta.*` rows) is unchanged by an
        //    in-memory re-ingest, so the replace reuses the existing rows.
        //    This also drops the baseline refresh the eager-merge path did — the
        //    owner-rows switch took `set_last_saved_kdbx_bytes` off this path
        //    (the caller saves the resolved projection out of band).
        //
        //    The conflict rows the user's choice answers (the one the resolver
        //    showed, and any other owner's parking the same value) are dropped
        //    with it, so the badge clears, but only those and only as read: the
        //    user chose against that peer value, not against a newer one
        //    re-parked since, nor against another owner's different value,
        //    which may still carry changes local lacks. Those stay parked for
        //    the next settle or resolver open. (Cross-peer clearing rides the
        //    resolution records written in step 3.)
        match engine.ingest_projected_vault(&merged, shown.projected_at_seq, &shown.remote_rows)? {
            ProjectedIngest::Landed => {
                emit_resolved(engine, &shown.outcome);
                return Ok(());
            }
            // 5. Something else changed the vault meanwhile. The choice still
            //    stands if what it was made on hasn't changed.
            ProjectedIngest::MirrorMoved => {
                shown = conflict_as_shown(engine, &shown)?.ok_or_else(|| {
                    EngineError::ResolutionMismatch {
                        reason: "the entry changed after the resolver opened".to_owned(),
                    }
                })?;
            }
        }
    }
    Err(EngineError::ResolutionMismatch {
        reason: "the vault kept changing while the choice was applied".to_owned(),
    })
}

/// The local vault of `shown` with `resolution` applied, and recorded.
fn resolved_vault(
    shown: &PendingConflictContext,
    resolution: &Resolution,
    now: DateTime<Utc>,
) -> Result<Vault, EngineError> {
    // 2. Apply the merge against an owned copy of the local side.
    //    `apply_merge` does its own read-only validation pass before
    //    any mutation; a validation failure bails here without
    //    touching SQLite or the engine state.
    let mut merged = shown.local_vault.clone();
    keepass_merge::apply_merge(&mut merged, &shown.remote_vault, &shown.outcome, resolution)
        .map_err(|e| EngineError::ResolutionMismatch {
            reason: e.to_string(),
        })?;
    keepass_merge::reconcile_timestamps(&mut merged, &shown.remote_vault);
    // The choice is about what clashed. The quiet values were merged when the
    // conflict was held, so ours stand, whichever side was chosen.
    for conflict in &shown.outcome.entry_conflicts {
        let id = conflict.entry_id;
        if let (Some(ours), Some(mut landed)) = (
            find_entry(&shown.local_vault.root, id),
            find_entry(&merged.root, id).cloned(),
        ) {
            Quiet::of(ours).apply_to(&mut landed)?;
            swap_entry_in_tree(&mut merged.root, landed);
        }
    }

    // 3. Record the resolution into the merged vault's Meta so it
    //    propagates: the next save writes a `keys.conflict_resolutions.v1`
    //    record per resolved facet, and on the peer's next merge the
    //    adoption rule (`ingest::resolution_winner`) converges it to this
    //    side's (now chosen) value (design §5.3), as this side's history now
    //    holds the version that lost. Secret-safe: the record
    //    carries no value and no side — the chosen value rides as ordinary
    //    protected entry data, which `apply_merge` already set above.
    record_resolutions_into_meta(&mut merged, resolution, now)?;
    Ok(merged)
}

/// Tell the frontend a conflict resolved from `outcome` has landed.
fn emit_resolved(engine: &Engine, outcome: &MergeOutcome) {
    // 6. Emit the success event. Stats are best-effort — the resolved
    //    state has already landed and the frontend's primary signal is
    //    that the conflict has cleared; cardinality of the merge here
    //    is reported as zero across the board because the field-level
    //    resolution doesn't fit the "added / updated / deleted entry"
    //    taxonomy of the MergeStats counters cleanly. Future slices
    //    may refine this; the bucket counts on `outcome` are available
    //    if a downstream consumer wants finer breakdown.
    let applied = MergeStats {
        entries_added: outcome.added_on_disk.len(),
        entries_updated: outcome.disk_only_changes.len()
            + outcome.local_only_changes.len()
            + outcome.entry_conflicts.len(),
        entries_deleted: outcome.deleted_on_disk.len(),
        entries_moved: 0,
        groups_added: 0,
        groups_updated: 0,
        groups_deleted: 0,
        groups_moved: 0,
        // History-tombstone reconciliation rides the eager `apply_merge` on this
        // path, so there's no separate count to surface.
        history_pruned: 0,
        // Nor for the settings it merges.
        settings_updated: false,
    };
    engine.emit(ChangeEvent::ExternalChangeMerged { applied });
}

/// Write a [`ConflictResolution`] record into `merged`'s Meta for every
/// facet covered by `resolution`, so the user's decision propagates and
/// peers adopt the resolving side's value (design §5.3).
///
/// One record per resolved field / attachment / icon, keyed by
/// `(entry, kind, key)` and set-unioned via
/// [`keepass_merge::add_conflict_resolution`]. The records are
/// **side-agnostic and value-free** by the secret-safety rule: which side
/// won and the chosen value never travel in the record — the value rides as
/// ordinary protected entry data that `apply_merge` already set, and the
/// peer takes this side's current value when this side's history knows the
/// version the peer holds (see `ingest::resolution_winner`).
///
/// Dated `now`, or as the entry is when that is in the future (a version made
/// under a fast clock): a clash over the icon goes by whether the other side's
/// icon was set by then, and the merged entry carries the later of the two
/// versions' dates. No later than that, or the next local change, which is
/// dated a second past the entry, would read as already covered.
///
/// `delete_edit_choices` get no record: a delete-vs-edit decision isn't a
/// field/icon/attachment facet (there's no matching [`ConflictKind`]), and
/// the merge's tombstone/restore logic already converges it.
fn record_resolutions_into_meta(
    merged: &mut Vault,
    resolution: &Resolution,
    now: DateTime<Utc>,
) -> Result<(), EngineError> {
    let resolved_at = |entry: EntryId| {
        find_entry(&merged.root, entry)
            .and_then(|e| e.times.last_modification_time)
            .map_or(now, |dated| dated.max(now))
    };
    let cd = &mut merged.meta.custom_data;
    let mut add = |record: &ConflictResolution| -> Result<(), EngineError> {
        // Not the parser's text, which can quote the list: it holds the
        // names of fields and attachments.
        keepass_merge::add_conflict_resolution(cd, record).map_err(|_| {
            EngineError::Serialise("the vault's list of conflict resolutions can't be read".into())
        })
    };

    for (entry, fields) in &resolution.entry_field_choices {
        for field_name in fields.keys() {
            add(&ConflictResolution::new(
                entry.0,
                ConflictKind::Field,
                Some(field_name.clone()),
                resolved_at(*entry),
                None,
            ))?;
        }
    }
    for (entry, attachments) in &resolution.entry_attachment_choices {
        for name in attachments.keys() {
            add(&ConflictResolution::new(
                entry.0,
                ConflictKind::Attachment,
                Some(name.clone()),
                resolved_at(*entry),
                None,
            ))?;
        }
    }
    for entry in resolution.entry_icon_choices.keys() {
        add(&ConflictResolution::new(
            entry.0,
            ConflictKind::Icon,
            None,
            resolved_at(*entry),
            None,
        ))?;
    }
    Ok(())
}

/// Record the `parts` of `entry` a user put back, against a version held, as
/// [`record_resolutions_into_meta`] does a conflict resolved: putting a value
/// back chooses it over the other. Dated as the entry is, so a change made
/// elsewhere since isn't covered.
///
/// A list that can't be read, a newer client's say, is left as it is, and the
/// choice goes unrecorded. Other devices mostly know it by the entry's
/// history all the same, and the version held has to be settled.
pub(crate) fn record_put_back(
    vault: &mut Vault,
    entry: EntryId,
    parts: &HashSet<EntryPart>,
    chosen_at: DateTime<Utc>,
) {
    for part in parts {
        let field = |name: &str| (ConflictKind::Field, Some(name.to_owned()));
        let (kind, key) = match part {
            EntryPart::Title => field("Title"),
            EntryPart::UserName => field("UserName"),
            EntryPart::Password => field("Password"),
            EntryPart::Url => field("URL"),
            EntryPart::Notes => field("Notes"),
            EntryPart::Field(name) => field(name),
            EntryPart::Attachment(name) => (ConflictKind::Attachment, Some(name.clone())),
            EntryPart::Icon => (ConflictKind::Icon, None),
            // Tags merge one by one: no two versions of them clash.
            EntryPart::Tags => continue,
        };
        let record = ConflictResolution::new(entry.0, kind, key, chosen_at, None);
        if keepass_merge::add_conflict_resolution(&mut vault.meta.custom_data, &record).is_err() {
            eprintln!(
                "keys-engine: the vault's list of conflict resolutions can't be read; \
                 a value put back goes unrecorded"
            );
            return;
        }
    }
}

/// Reveal a single field on the local side of a stashed conflict.
///
/// Pulled out of [`Engine`] so the method body stays narrow; mirrors
/// [`apply_conflict_resolution`]'s placement. See the engine method
/// [`Engine::reveal_conflict_local_field`] for the public contract.
pub(crate) fn reveal_conflict_local_field(
    engine: &Engine,
    conflict_id: i64,
    entry_uuid: Uuid,
    field_name: &str,
) -> Result<SecretString, EngineError> {
    let guard = engine.pending_conflict_contexts_lock();
    let ctx = guard.get(&conflict_id).ok_or(EngineError::NotFound {
        entity: "conflict_payload",
    })?;
    reveal_conflict_field_from_vault(&ctx.local_vault, entry_uuid, field_name)
}

/// Reveal a single field on the remote side of a stashed conflict.
///
/// Sibling of [`reveal_conflict_local_field`]; routes through the
/// stash's `remote_vault` instead.
pub(crate) fn reveal_conflict_remote_field(
    engine: &Engine,
    conflict_id: i64,
    entry_uuid: Uuid,
    field_name: &str,
) -> Result<SecretString, EngineError> {
    let guard = engine.pending_conflict_contexts_lock();
    let ctx = guard.get(&conflict_id).ok_or(EngineError::NotFound {
        entity: "conflict_payload",
    })?;
    reveal_conflict_field_from_vault(&ctx.remote_vault, entry_uuid, field_name)
}

/// Find `entry_uuid` in `vault` and return `field_name` as a
/// [`SecretString`].
///
/// ## Plaintext invariant
///
/// Both vaults stashed in [`PendingConflictContext`] hold protected
/// fields as **plaintext** by construction. `local_vault` is produced
/// by [`Engine::project_to_vault`] (which unwraps `entry_protected`
/// rows under the session key on projection). `remote_vault` is produced
/// either by [`keepass_core::kdbx::Kdbx::vault_with_unwrapped_protected`]
/// (the live disk path) or, for an owner-rows held conflict, by
/// `conflict_rows::reconstruct_peer_entry` unsealing the `conflict_*`
/// rows under the session key (`held_conflict_payload`) — both yield the
/// same post-unwrap plaintext shape. No protector / session-key
/// acquisition is needed here — the values already sit in
/// `Entry::password` / `CustomField::value` ready to read.
///
/// `field_name == "Password"` reads [`keepass_core::model::Entry::password`];
/// any other name reads from [`keepass_core::model::Entry::custom_fields`].
fn reveal_conflict_field_from_vault(
    vault: &Vault,
    entry_uuid: Uuid,
    field_name: &str,
) -> Result<SecretString, EngineError> {
    let entry = find_entry(&vault.root, EntryId(entry_uuid))
        .ok_or(EngineError::NotFound { entity: "entry" })?;
    let value = if field_name == PASSWORD_FIELD {
        entry.password.clone()
    } else {
        entry
            .custom_fields
            .iter()
            .find(|cf| cf.key == field_name)
            .map(|cf| cf.value.clone())
            .ok_or(EngineError::NotFound {
                entity: "custom_field",
            })?
    };
    Ok(SecretString::from(value))
}

#[cfg(test)]
mod tests {
    use keepass_core::model::{Entry, GroupId};
    use keepass_merge::{ConflictSide, parse_conflict_resolutions};

    use super::*;

    /// The time an icon resolution made at `now` records, for an entry last
    /// changed at `changed`.
    fn icon_resolved_at(now: DateTime<Utc>, changed: DateTime<Utc>) -> DateTime<Utc> {
        let id = EntryId(Uuid::new_v4());
        let mut entry = Entry::empty(id);
        entry.times.last_modification_time = Some(changed);
        let mut vault = Vault::empty(GroupId(Uuid::new_v4()));
        vault.root.entries = vec![entry];
        let mut choice = Resolution::default();
        choice.entry_icon_choices.insert(id, ConflictSide::Local);

        record_resolutions_into_meta(&mut vault, &choice, now).expect("record the resolution");
        let records = parse_conflict_resolutions(&vault.meta.custom_data).expect("parse");
        assert_eq!(records.len(), 1);
        records[0].resolved_at
    }

    /// The list names fields and attachments, and the error can reach a log.
    #[test]
    fn a_list_that_cant_be_read_is_not_quoted() {
        let id = EntryId(Uuid::new_v4());
        let mut vault = Vault::empty(GroupId(Uuid::new_v4()));
        vault.meta.custom_data = vec![keepass_core::model::CustomDataItem::new(
            keepass_merge::CONFLICT_RESOLUTION_CUSTOM_DATA_KEY.into(),
            r#""a field's name""#.into(),
            None,
        )];
        let mut choice = Resolution::default();
        choice.entry_icon_choices.insert(id, ConflictSide::Local);
        let error = record_resolutions_into_meta(&mut vault, &choice, Utc::now())
            .expect_err("the list can't be read");
        assert!(!error.to_string().contains("a field's name"), "{error}");
    }

    /// An icon clash goes by whether the other side's icon was set by the time
    /// of the resolution. Dated earlier than the entry, the resolution would
    /// miss the icon it chose over; dated later, it would cover the next local
    /// change, which is dated a second past the entry, and that change would be
    /// replaced unasked.
    #[test]
    fn a_resolution_is_dated_as_the_entry_is_when_that_is_in_the_future() {
        let at = |secs| DateTime::<Utc>::from_timestamp(secs, 0).expect("in range");
        assert_eq!(icon_resolved_at(at(2000), at(1000)), at(2000));
        assert_eq!(icon_resolved_at(at(2000), at(9000)), at(9000));
    }
}
