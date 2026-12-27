//! `KDBX` → `SQLite` ingest path.
//!
//! Walks an unlocked [`Kdbx`] in-memory tree and INSERTs the entire
//! contents into the engine's `SQLite` mirror in a single transaction.
//! Idempotent: every call DELETEs the vault tables before writing, so
//! re-ingest produces the same final state regardless of what was
//! there. Schema (migrations, settings) is preserved.
//!
//! Subsequent tasks (Phase 2.4 projection, 2.5 serialise) close the
//! round-trip. Mutation semantics — single-row edits without rewriting
//! every table — land in Phase 4.

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap, HashSet};

use chrono::{DateTime, Utc};
use keepass_core::format::OuterHeader;
use keepass_core::kdbx::{Kdbx, Unlocked, compute_history_drop_count};
use keepass_core::model::{Binary, CustomDataItem, CustomIcon, Entry, Group, GroupId, Meta, Vault};
use keepass_core::protector::{FieldProtector, SessionKey, seal_with_key};
use keepass_merge::{
    Classification, Granularity, classify, merge_meta_scalars, parse_conflict_resolutions,
};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::PersistenceState;
use crate::conflict_rows;
use crate::error::{EngineError, IngestError, ProjectionError};
use crate::facets::{self, EntryFacets, GroupFacets};
use crate::fingerprint;
use crate::history_snapshot::HistorySnapshotIo;
use crate::history_version::{HistoryVersionId, identify, knows_version};
use crate::meta;
use crate::reconcile::Owner;
use crate::strength;
use crate::totp;
use crate::util::PASSWORD_FIELD;
use crate::util::sql::{
    MS_PER_SECOND, clamp_ms_to_kdbx_range, dt_to_ms, entry_exists, expiry_ms, group_exists,
    parse_host, upsert_tag,
};
use crate::util::tree::{collect_entries, collect_entries_with_parent};

/// Outcome of an ingest pass. Captured uuids let the engine fire a
/// single combined `GroupsAdded` + `EntriesAdded` pair of events after
/// the transaction commits.
#[derive(Debug, Default)]
pub(crate) struct IngestOutcome {
    pub group_uuids: Vec<Uuid>,
    pub entry_uuids: Vec<Uuid>,
}

/// Top-level ingest entry point. Holds a single transaction across the
/// entire walk so a failure rolls back cleanly.
pub(crate) fn ingest(
    conn: &mut Connection,
    fingerprint_key: &[u8; 32],
    protector: &dyn FieldProtector,
    kdbx: &Kdbx<Unlocked>,
) -> Result<IngestOutcome, EngineError> {
    // Unwrap the in-memory wrap layer once: every Entry from this
    // Vault carries plaintext in `password` and `custom_fields[i].value`
    // for the duration of the call. Drop it as soon as the walk is
    // done.
    let mut vault = kdbx
        .vault_with_unwrapped_protected()
        .map_err(|e| EngineError::Ingest(IngestError::Kdbx(e.to_string())))?;
    // A nil root takes the file's stamped identity, which the file lacks
    // until the mirror is next written back — so this ingest leaves the
    // mirror owing that write.
    let stamped = crate::identity::assign_file_identity(&mut vault, kdbx);
    match replace_vault(
        conn,
        fingerprint_key,
        protector,
        &vault,
        Source::VaultFile {
            header: kdbx.outer_header(),
            settles: !stamped,
        },
    )? {
        Replaced::Done(outcome) => Ok(outcome),
        Replaced::Refused(state) => Err(EngineError::MirrorOwesWrite {
            mutation_seq: state.mutation_seq,
            persisted_seq: state.persisted_seq,
        }),
    }
}

/// Whether [`ingest_projected_vault`] replaced the mirror.
#[derive(Debug)]
pub(crate) enum ProjectedIngest {
    /// The mirror hadn't moved since the projection, and now holds the vault.
    Landed,
    /// The mirror's `mutation_seq` had moved since the projection: something
    /// else wrote meanwhile, and replacing the mirror would have discarded
    /// it. Nothing was written.
    MirrorMoved,
}

/// Whether [`ingest_peer`] merged the peer, or found the mirror had moved
/// since the projection it was handed and did nothing.
//
// `Ingested` carries the whole merge outcome while `MirrorMoved` is a unit, so
// the variants differ in size. The value lives only long enough for
// `ingest_owned` to match it and is never stored, so boxing the common arm to
// shrink the rare one would only add an allocation on the hot ingest path.
#[derive(Debug)]
#[allow(clippy::large_enum_variant)]
pub(crate) enum PeerIngest {
    /// The merge ran against a still-current projection and committed.
    Ingested(IngestPeerOutcome),
    /// The mirror's `mutation_seq` moved between the projection and the write
    /// lock, so the projection the merge would classify against is stale:
    /// nothing was written. The caller re-projects and retries.
    MirrorMoved,
}

/// A projection of the local mirror paired with the `mutation_seq` it was
/// taken at. The two travel together so a caller can't pass a projection with
/// the wrong (or no) sequence: [`ingest_peer`] re-reads the sequence under the
/// write lock and refuses the merge if the mirror moved since `at_seq`, which
/// only guards correctly when the sequence is the one read just before this
/// projection.
pub(crate) struct ProjectedLocal<'a> {
    /// The mirror's `mutation_seq` read immediately before `vault` was
    /// projected.
    pub at_seq: i64,
    /// The whole mirror projected to a vault, the merge's view of local.
    pub vault: &'a Vault,
}

/// Replace the mirror with `vault`, rebuilt in memory from a projection of
/// this mirror taken when its `mutation_seq` was `projected_at_seq` — unless
/// the mirror has moved since, because replacing it would discard whatever
/// moved it. Other connections to the mirror can write at any time, so the
/// check shares the replace's transaction.
///
/// This is the only way to replace the mirror from memory: a projection is
/// a snapshot, so there is no unguarded form. Read `projected_at_seq` before
/// projecting, so a write landing in between reads as moved.
///
/// `consumed` are the conflict rows the caller decided on the same
/// projection to drop (the row `vault` merged in, say). They are dropped in
/// the replace's transaction, each only if it is still the row as read:
/// `conflict_*` writes don't move `mutation_seq`, so the seq check can't see
/// a newer version of a row re-parked meanwhile, which the caller never saw
/// and which therefore stays parked.
///
/// The outer-header facts (cipher / KDF / transform-rounds) carried
/// in `meta.*` setting rows are left as the existing ingest wrote
/// them; the database envelope hasn't changed, only its decoded
/// content.
pub(crate) fn ingest_projected_vault(
    conn: &mut Connection,
    fingerprint_key: &[u8; 32],
    protector: &dyn FieldProtector,
    vault: &Vault,
    projected_at_seq: i64,
    consumed: &[conflict_rows::ParkedRow],
) -> Result<ProjectedIngest, EngineError> {
    let source = Source::InMemory {
        projected_at_seq,
        consumed,
    };
    Ok(
        match replace_vault(conn, fingerprint_key, protector, vault, source)? {
            Replaced::Done(_) => ProjectedIngest::Landed,
            Replaced::Refused(_) => ProjectedIngest::MirrorMoved,
        },
    )
}

/// Drop conflict `rows` decided on a projection of this mirror taken when
/// its `mutation_seq` was `projected_at_seq`, each only if it is still the
/// row as read — unless the mirror has moved since, when nothing is
/// dropped: the decision was made against a vault that no longer exists.
/// The form of [`ingest_projected_vault`] for a decision that lands no
/// vault, under the same guard.
pub(crate) fn drop_projected_rows(
    conn: &mut Connection,
    projected_at_seq: i64,
    rows: &[conflict_rows::ParkedRow],
) -> Result<ProjectedIngest, EngineError> {
    let source = Source::InMemory {
        projected_at_seq,
        consumed: rows,
    };
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    if source.refuses(&PersistenceState::read(&tx)?) {
        return Ok(ProjectedIngest::MirrorMoved);
    }
    drop_rows_at_projection(&tx, rows)?;
    tx.commit()?;
    Ok(ProjectedIngest::Landed)
}

/// Drop `rows`, each only if it is still the row as read, in `tx`, which
/// the caller has just found still at the `mutation_seq` of the projection
/// the rows were decided on, before any write.
fn drop_rows_at_projection(
    tx: &rusqlite::Transaction<'_>,
    rows: &[conflict_rows::ParkedRow],
) -> Result<(), EngineError> {
    let at = AtProjection(tx);
    for row in rows {
        conflict_rows::drop_peer_row_as_read(&at, row)?;
    }
    Ok(())
}

/// A transaction in which the mirror has been found, before any write, to
/// be still at the `mutation_seq` a projection was taken at. Only
/// [`drop_rows_at_projection`] makes one, and its callers call it right
/// after that check, so a write decided on a projection (dropping a
/// conflict row) can't commit without it.
pub(crate) struct AtProjection<'t, 'c>(&'t rusqlite::Transaction<'c>);

impl AtProjection<'_, '_> {
    /// The checked transaction, to write through.
    pub(crate) fn conn(&self) -> &Connection {
        self.0
    }
}

/// Where a replacing vault came from, which decides what the mirror must
/// be for the replace to go ahead and whether the replace is a persistence
/// correspondence point.
#[derive(Clone, Copy)]
enum Source<'a> {
    /// The vault was read from its file, whose outer-header facts it
    /// carries. Replacing the mirror with it is refused while the mirror
    /// owes a write. Once ingested the mirror owes that file nothing, so
    /// the watermark settles — unless `settles` is false because the
    /// ingest stamped an identity the file lacks.
    VaultFile {
        header: &'a OuterHeader,
        settles: bool,
    },
    /// The vault was rebuilt in memory from a projection of the mirror
    /// taken at `projected_at_seq`; `consumed` are the conflict rows decided
    /// on the same projection, dropped with it. Replacing the mirror with it
    /// is refused once the mirror has moved past that seq. It may hold
    /// changes no file has seen, so the watermark advances with the
    /// replace's writes and stays owed. The envelope is unchanged, so the
    /// header-fact rows are left as the originating ingest wrote them.
    InMemory {
        projected_at_seq: i64,
        consumed: &'a [conflict_rows::ParkedRow],
    },
}

impl Source<'_> {
    /// Whether the mirror, in `state`, must not be replaced from this
    /// source.
    fn refuses(&self, state: &PersistenceState) -> bool {
        match self {
            Source::VaultFile { .. } => state.is_dirty(),
            Source::InMemory {
                projected_at_seq, ..
            } => state.mutation_seq != *projected_at_seq,
        }
    }
}

/// What [`replace_vault`] did.
enum Replaced {
    /// The mirror now holds the vault.
    Done(IngestOutcome),
    /// The source refused the mirror, in this state. Nothing was written.
    Refused(PersistenceState),
}

/// Replace the mirror's vault content with `vault`, in one transaction
/// that first checks the mirror is one `source` may replace (see
/// [`Source::refuses`]). Every replace goes through here, so no caller can
/// wipe the mirror unchecked.
///
/// The session key is fetched first: one fetch per ingest call, the same
/// discipline as the keepass-core wrap pass. The transaction is IMMEDIATE,
/// so the write lock is held from the check through the commit, and no
/// other connection's mutation can land between the check and the wipe
/// that relies on it.
fn replace_vault(
    conn: &mut Connection,
    fingerprint_key: &[u8; 32],
    protector: &dyn FieldProtector,
    vault: &Vault,
    source: Source<'_>,
) -> Result<Replaced, EngineError> {
    refuse_repeated_group_ids(&vault.root)?;
    let session_key = protector
        .acquire_session_key()
        .map_err(|e| EngineError::Ingest(IngestError::SessionKey(e.to_string())))?;
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let state = PersistenceState::read(&tx)?;
    if source.refuses(&state) {
        return Ok(Replaced::Refused(state));
    }

    // The root can't be the bin (see `meta_without_root_bin`): a file naming
    // it has no bin until one is made.
    let recycle_bin_uuid = vault
        .meta
        .recycle_bin_uuid
        .filter(|&bin| bin != vault.root.id);
    let recycle_bin_enabled = vault.meta.recycle_bin_enabled;

    clear_vault_tables(&tx)?;
    meta::clear_meta_tables(&tx)?;
    if matches!(source, Source::VaultFile { .. }) {
        // The vault now holds its file's content alone, so the peer copies
        // the mirror had merged must be merged again: forget which they were.
        // A replace from the mirror's own projection keeps them.
        tx.execute("DELETE FROM peer_applied_head", [])?;
    }

    // Persist the full `Meta` block and `Vault::deleted_objects`. After
    // this, SQLite is a complete representation of the vault — the save
    // path no longer has to splice anything from a live `Kdbx` handle.
    meta::write_meta(&tx, &meta_without_root_bin(&vault.meta, vault.root.id))?;
    meta::write_deleted_objects(&tx, &vault.deleted_objects)?;

    // Persist the three outer-header facts the engine's
    // `database_metadata` accessor needs to render the Info-tab cipher /
    // KDF strings. Not part of `Meta` (they live on the encrypted
    // envelope, not the XML payload), but persisted as `meta.*` setting
    // rows so the engine doesn't have to hold a live `Kdbx` handle to
    // surface them.
    //
    // Header-facts are absent on the [`ingest_projected_vault`] code path —
    // that path mutates the in-memory vault without re-wrapping the
    // envelope, so the existing rows (written by the originating
    // ingest call) remain accurate.
    if let Source::VaultFile { header, .. } = source {
        meta::write_kdbx_outer_header_facts(&tx, header)?;
        // The walks below fill the bundle tables from the file itself.
        facets::mark_captured(&tx)?;
    }

    // Persist `Meta::recycle_bin_enabled` explicitly. The `is_recycle_bin`
    // column on `group` can only tell us "enabled" when a bin group
    // already exists; KeePassXC happily ships vaults with
    // `enabled=true, recycle_bin_uuid=None` (the bin group is lazily
    // created on first soft-delete), and without this row that state
    // would round-trip as `enabled=false`. Projection consults this row
    // first and falls back to the derived behaviour for legacy DBs
    // without it. Encoded as a 1-byte BLOB (`[0]` / `[1]`) to match the
    // `setting.value BLOB` convention already used by `fingerprint_key`.
    let enabled_blob: [u8; 1] = [u8::from(recycle_bin_enabled)];
    tx.execute(
        "INSERT OR REPLACE INTO setting(key, value) VALUES ('meta.recycle_bin_enabled', ?1)",
        params![&enabled_blob[..]],
    )?;

    let mut outcome = IngestOutcome::default();

    // Walk groups first so entries' FK references resolve. The root
    // group has no parent and therefore no meaningful sibling
    // position; we record it with `sort_order = 0` for consistency.
    walk_groups(&tx, &vault.root, None, 0, recycle_bin_uuid, &mut outcome)?;

    // Index the binary pool by ref_id so attachment lookups are O(1).
    // KDBX `ref_id` is the index into `Vault::binaries`.
    let binaries: Vec<&[u8]> = vault.binaries.iter().map(|b| b.data.as_slice()).collect();

    walk_entries(
        &tx,
        vault,
        &vault.root,
        recycle_bin_uuid,
        false,
        fingerprint_key,
        &session_key,
        &binaries,
        &mut outcome,
    )?;
    mark_protected_blobs(&tx, &vault.binaries)?;

    if let Source::InMemory { consumed, .. } = source {
        // `source.refuses` passed above, before any write.
        drop_rows_at_projection(&tx, consumed)?;
    }

    if matches!(source, Source::VaultFile { settles: true, .. }) {
        // After every row write above has advanced `mutation_seq`.
        tx.execute(
            "UPDATE setting SET value = \
             (SELECT value FROM setting WHERE key = 'persistence.mutation_seq') \
             WHERE key = 'persistence.persisted_seq'",
            [],
        )?;
    }

    tx.commit()?;
    Ok(Replaced::Done(outcome))
}

/// `DELETE FROM` every vault-content table. Schema and migration rows
/// stay. Order respects foreign-key references — children before
/// parents.
fn clear_vault_tables(conn: &Connection) -> Result<(), rusqlite::Error> {
    // Child tables first.
    conn.execute("DELETE FROM entry_tag", [])?;
    conn.execute("DELETE FROM entry_attachment", [])?;
    conn.execute("DELETE FROM entry_history", [])?;
    conn.execute("DELETE FROM entry_protected", [])?;
    conn.execute("DELETE FROM entry_custom_field", [])?;
    conn.execute("DELETE FROM entry_custom_data", [])?;
    conn.execute("DELETE FROM entry", [])?;
    conn.execute("DELETE FROM tag", [])?;
    // Pool blobs referenced by a parked conflict survive the wipe: the
    // conflict_* tables deliberately outlive a full re-ingest (migration
    // 0007), and a peer's DIVERGENT attachment bytes exist only in the
    // pool — rebuilding from the vault alone would leave the conflict row
    // dangling and the resolver's "theirs" silently attachment-less again
    // (Finding #7). The re-ingest below re-adds vault blobs idempotently
    // (INSERT OR IGNORE).
    conn.execute(
        "DELETE FROM attachment_blob WHERE sha256 NOT IN \
             (SELECT blob_sha256 FROM conflict_entry_blob_ref)",
        [],
    )?;
    // Group goes last; entries FK to it.
    conn.execute("DELETE FROM \"group\"", [])?;
    Ok(())
}

/// Recursive group walk. `parent_uuid = None` for the root group.
///
/// `sort_order` is the position of `group` within its parent's
/// `groups` vec. KDBX XML stores child groups positionally; we
/// preserve that order so a user's manual drag-reorder survives
/// save/load.
fn walk_groups(
    conn: &Connection,
    group: &Group,
    parent_uuid: Option<Uuid>,
    sort_order: u32,
    recycle_bin_uuid: Option<GroupId>,
    outcome: &mut IngestOutcome,
) -> Result<(), rusqlite::Error> {
    let uuid_str = group.id.0.to_string();
    let parent_str = parent_uuid.as_ref().map(Uuid::to_string);
    let is_recycle_bin = recycle_bin_uuid.is_some_and(|rb| rb == group.id);

    conn.execute(
        "INSERT INTO \"group\" (\
            uuid, parent_uuid, name, icon_index, icon_custom_uuid, notes, \
            created_at, modified_at, expires_at, is_recycle_bin, sort_order, \
            location_changed_at\
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
        params![
            uuid_str,
            parent_str,
            group.name,
            i64::from(group.icon_id),
            group.custom_icon_uuid.map(|u| u.to_string()),
            group.notes,
            dt_to_ms(group.times.creation_time),
            dt_to_ms(group.times.last_modification_time),
            expiry_ms(&group.times),
            i64::from(is_recycle_bin),
            i64::from(sort_order),
            group.times.location_changed.map(|d| d.timestamp_millis()),
        ],
    )?;

    facets::write_group_facets(conn, &uuid_str, &GroupFacets::from_group(group))?;

    outcome.group_uuids.push(group.id.0);
    for (idx, child) in group.groups.iter().enumerate() {
        let child_pos = u32::try_from(idx).unwrap_or(u32::MAX);
        walk_groups(
            conn,
            child,
            Some(group.id.0),
            child_pos,
            recycle_bin_uuid,
            outcome,
        )?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn walk_entries(
    conn: &Connection,
    vault: &Vault,
    group: &Group,
    recycle_bin_uuid: Option<GroupId>,
    is_under_recycle_bin: bool,
    fingerprint_key: &[u8; 32],
    session_key: &SessionKey,
    binaries: &[&[u8]],
    outcome: &mut IngestOutcome,
) -> Result<(), EngineError> {
    let group_is_recycle_bin = recycle_bin_uuid.is_some_and(|rb| rb == group.id);
    let in_recycle_bin = is_under_recycle_bin || group_is_recycle_bin;

    for entry in &group.entries {
        insert_entry(
            conn,
            vault,
            entry,
            group.id,
            in_recycle_bin,
            fingerprint_key,
            session_key,
            binaries,
        )?;
        outcome.entry_uuids.push(entry.id.0);
    }

    for child in &group.groups {
        walk_entries(
            conn,
            vault,
            child,
            recycle_bin_uuid,
            in_recycle_bin,
            fingerprint_key,
            session_key,
            binaries,
            outcome,
        )?;
    }

    Ok(())
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn insert_entry(
    conn: &Connection,
    vault: &Vault,
    entry: &Entry,
    group_id: GroupId,
    is_recycled: bool,
    fingerprint_key: &[u8; 32],
    session_key: &SessionKey,
    binaries: &[&[u8]],
) -> Result<(), EngineError> {
    let entry_uuid = entry.id.0.to_string();
    let group_uuid = group_id.0.to_string();

    // Pull canonical Password plaintext off the entry. Empty string
    // when the entry has no password (KDBX models that as the empty
    // value, so we keep that semantics through to SQLite).
    let password_plain = entry.password.as_bytes();
    let strength_result = strength::strength(&entry.password);
    let bucket = strength_result.bucket as u8;
    let entropy = strength_result.entropy_bits;
    let pw_fingerprint: [u8; 32] = if entry.password.is_empty() {
        // No password → no meaningful fingerprint. Leaving the column
        // NULL preserves "duplicate detection ignores empty passwords",
        // which matches the Swift StrengthCache behaviour.
        [0u8; 32]
    } else {
        fingerprint::fingerprint(fingerprint_key, password_plain)
    };
    let pw_fingerprint_param: Option<&[u8]> = if entry.password.is_empty() {
        None
    } else {
        Some(&pw_fingerprint)
    };

    let url_host = parse_host(&entry.url);
    let has_totp = totp::url_is_otpauth(&entry.url)
        || entry
            .custom_fields
            .iter()
            .any(|cf| totp::is_totp_field(&cf.key));

    let created_at = dt_to_ms(entry.times.creation_time);
    let modified_at = dt_to_ms(entry.times.last_modification_time);
    let accessed_at = dt_to_ms(entry.times.last_access_time);
    // `last_used_at` doesn't have a dedicated KDBX field. The
    // accessed-time on an entry is the closest proxy — clients update
    // it on AutoFill / copy-password — so we mirror that into
    // `last_used_at` whenever it's non-default. A zero / missing
    // accessed-time means "never used" → NULL column.
    let last_used_at: Option<i64> = entry.times.last_access_time.map(|d| d.timestamp_millis());

    conn.execute(
        "INSERT INTO entry (\
            uuid, group_uuid, title, username, url, url_host, notes, \
            icon_index, icon_custom_uuid, created_at, modified_at, \
            accessed_at, last_used_at, expires_at, \
            password_strength_bucket, password_entropy, password_fingerprint, \
            is_recycled, has_totp, previous_parent_uuid, location_changed_at\
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21)",
        params![
            entry_uuid,
            group_uuid,
            entry.title,
            entry.username,
            entry.url,
            url_host,
            entry.notes,
            i64::from(entry.icon_id),
            entry.custom_icon_uuid.map(|u| u.to_string()),
            created_at,
            modified_at,
            accessed_at,
            last_used_at,
            expiry_ms(&entry.times),
            i64::from(bucket),
            entropy,
            pw_fingerprint_param,
            i64::from(is_recycled),
            i64::from(has_totp),
            entry.previous_parent_group.map(|g| g.0.to_string()),
            entry.times.location_changed.map(|d| d.timestamp_millis()),
        ],
    )?;

    facets::write_entry_facets(conn, &entry_uuid, &EntryFacets::from_entry(entry))?;

    // Canonical Password slot. Always written (even empty) so the
    // reveal path has a deterministic row to look up.
    let wrapped_password = seal_with_key(session_key, password_plain)
        .map_err(|e| EngineError::Ingest(IngestError::Wrap(e.to_string())))?;
    conn.execute(
        "INSERT INTO entry_protected (entry_uuid, field_name, wrapped_blob) \
         VALUES (?1, ?2, ?3)",
        params![entry_uuid, PASSWORD_FIELD, wrapped_password],
    )?;

    // Custom fields. Protected ones go into entry_protected; non-
    // protected ones go into entry_custom_field (migration 0002). A
    // custom field accidentally named "Password" is dropped rather
    // than colliding with the canonical Password slot.
    for cf in &entry.custom_fields {
        if cf.protected {
            // Avoid colliding with the canonical Password slot if a
            // custom field happens to be named "Password" — extremely
            // unlikely but easy to handle by skipping.
            if cf.key == PASSWORD_FIELD {
                continue;
            }
            let wrapped = seal_with_key(session_key, cf.value.as_bytes())
                .map_err(|e| EngineError::Ingest(IngestError::Wrap(e.to_string())))?;
            conn.execute(
                "INSERT INTO entry_protected (entry_uuid, field_name, wrapped_blob) \
                 VALUES (?1, ?2, ?3)",
                params![entry_uuid, cf.key, wrapped],
            )?;
        } else {
            insert_non_protected_custom_field(conn, &entry_uuid, &cf.key, &cf.value)?;
        }
    }

    // Per-entry `<CustomData>`. Migration 0006. Each `(key, value)`
    // pair round-trips verbatim — needed for Keys-namespaced
    // extensions like `keys.history_tombstones.v1` that must survive a
    // reconcile→project→save cycle.
    for cd in &entry.custom_data {
        conn.execute(
            "INSERT INTO entry_custom_data (entry_uuid, key, value, last_modified_at) \
             VALUES (?1, ?2, ?3, ?4)",
            params![
                entry_uuid,
                cd.key,
                cd.value,
                cd.last_modified.map(|d| d.timestamp_millis()),
            ],
        )?;
    }

    // Tags. `Entry::tags` is already a deduplicated Vec<String> per
    // the keepass-core decoder; we still trim and skip empties for
    // safety against hand-rolled vaults.
    for raw in &entry.tags {
        let name = raw.trim();
        if name.is_empty() {
            continue;
        }
        let tag_id = upsert_tag(conn, name)?;
        conn.execute(
            "INSERT OR IGNORE INTO entry_tag (entry_uuid, tag_id) VALUES (?1, ?2)",
            params![entry_uuid, tag_id],
        )?;
    }

    // Attachments. Resolve ref_id → bytes via the binary pool index.
    for att in &entry.attachments {
        let Some(bytes) = binaries.get(att.ref_id as usize).copied() else {
            // Dangling ref_id — skip rather than fail. A future audit
            // task can decide if this should be a hard error.
            continue;
        };
        insert_attachment(conn, &entry_uuid, &att.name, bytes)?;
    }

    // History snapshots. KDBX stores oldest-first in `Entry::history`
    // (per the decoder doc); we use the slice index as
    // `history_index` directly.
    for (idx, hist) in entry.history.iter().enumerate() {
        insert_history_snapshot(conn, &entry_uuid, idx, hist, session_key, binaries)?;
    }

    // Suppress unused warnings for vault when history snapshots don't
    // need to consult the meta — keeps the parameter list a single
    // shape across future revisions.
    let _ = vault;

    Ok(())
}

/// Like [`insert_attachment`], but the link row **upserts**: adopting a
/// peer's replacement of an existing attachment re-points the link at
/// the new blob (`INSERT OR IGNORE` would silently keep the old
/// bytes). Used by the `AttachmentChange::Take` apply in
/// [`ingest_peer`]; mirrors `mutations::set_attachment`.
fn insert_attachment_link_upsert(
    conn: &Connection,
    entry_uuid: &str,
    attachment_name: &str,
    bytes: &[u8],
) -> Result<(), rusqlite::Error> {
    let sha = upsert_attachment_blob(conn, bytes)?;
    conn.execute(
        "INSERT INTO entry_attachment (entry_uuid, attachment_name, blob_sha256) \
         VALUES (?1, ?2, ?3) \
         ON CONFLICT(entry_uuid, attachment_name) DO UPDATE SET blob_sha256 = excluded.blob_sha256",
        params![entry_uuid, attachment_name, sha.as_slice()],
    )?;
    Ok(())
}

/// Insert an attachment blob (content-addressed by SHA-256) plus its
/// `entry_attachment` link row.
fn insert_attachment(
    conn: &Connection,
    entry_uuid: &str,
    attachment_name: &str,
    bytes: &[u8],
) -> Result<(), rusqlite::Error> {
    let sha = upsert_attachment_blob(conn, bytes)?;
    conn.execute(
        "INSERT OR IGNORE INTO entry_attachment (entry_uuid, attachment_name, blob_sha256) \
         VALUES (?1, ?2, ?3)",
        params![entry_uuid, attachment_name, sha.as_slice()],
    )?;
    Ok(())
}

/// Content-address `bytes` into the shared `attachment_blob` pool
/// (`INSERT OR IGNORE` — the pool rows are immutable by construction)
/// and return the SHA-256 key.
pub(crate) fn upsert_attachment_blob(
    conn: &Connection,
    bytes: &[u8],
) -> Result<[u8; 32], rusqlite::Error> {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let sha: [u8; 32] = hasher.finalize().into();
    let size_i64 = i64::try_from(bytes.len()).unwrap_or(i64::MAX);
    conn.execute(
        "INSERT OR IGNORE INTO attachment_blob (sha256, bytes, size) VALUES (?1, ?2, ?3)",
        params![sha.as_slice(), bytes, size_i64],
    )?;
    Ok(sha)
}

/// Flag every pooled blob whose bytes `binaries` marks protected (KDBX 4's
/// per-binary inner-header flag). Only ever sets the flag: the same bytes
/// protected on either side of a sync stay protected, so replicas converge.
pub(crate) fn mark_protected_blobs(
    conn: &Connection,
    binaries: &[Binary],
) -> Result<(), rusqlite::Error> {
    for bin in binaries.iter().filter(|b| b.protected) {
        let sha: [u8; 32] = Sha256::digest(&bin.data).into();
        conn.execute(
            "UPDATE attachment_blob SET protected = 1 WHERE sha256 = ?1",
            params![sha.as_slice()],
        )?;
    }
    Ok(())
}

/// Persist a single non-protected custom field via the
/// `entry_custom_field` table (migration 0002). Values are stored as
/// `TEXT` — the KDBX wire format models custom fields as XML strings,
/// so TEXT is the natural fit and keeps direct-SQL inspection readable.
fn insert_non_protected_custom_field(
    conn: &Connection,
    entry_uuid: &str,
    field_name: &str,
    value: &str,
) -> Result<(), rusqlite::Error> {
    conn.execute(
        "INSERT INTO entry_custom_field (entry_uuid, field_name, value) \
         VALUES (?1, ?2, ?3)",
        params![entry_uuid, field_name, value],
    )?;
    Ok(())
}

// ───────────────────────────────────────────────────────────────────────────
// Owner-tagged peer ingest — the multi-peer owner-rows store (Phase 2).
//
// `ingest_peer` is the lazy-conflict counterpart to the eager-merge reconcile
// path. For each entry a peer holds that we also hold, it runs the
// keepass-merge `classify` brain (item granularity) and:
//   - InSync     → nothing diverged; clear any stale row for this (owner, entry);
//                  the vault file's only once someone chose (`drop_rows_chosen_over`).
//   - AutoMerged → advance our local entry to the merged value; clear the row.
//   - Conflict   → keep our local value (hold-open) and store the peer's value
//                  as an `owner`-keyed `conflict_*` row for the resolver.
//
// Phase 5b adds cross-peer DELETE reconciliation, applied symmetrically against
// each side's `<DeletedObjects>` tombstones (per sync-merge-strategies §4):
//   - A peer entry we don't hold but *did* delete is only resurrected if the
//     peer's copy post-dates our tombstone (edit-wins); otherwise it stays
//     deleted (no zombie).
//   - A local entry the peer no longer holds is removed when the peer
//     tombstoned it and we hadn't edited since; kept (edit-wins) otherwise.
//   - Both sides' tombstones are unioned (grow-only, earliest deletion time
//     wins) so deletions propagate onward — never against a uuid that is still
//     a live local object (a live record must not carry its own tombstone).
//
// It is purely additive: it writes only the `conflict_*` tables, the advanced /
// resurrected / removed local entries, and `meta_deleted_object`; it never
// calls `clear_vault_tables`. As of Phase 4 this is the live sync reconcile's
// ingest path (`reconcile::reconcile_with_disk_park_conflicts`).
// ───────────────────────────────────────────────────────────────────────────

/// Outcome of an `ingest_peer` pass.
///
/// The buckets let the caller decide save-vs-no-save (the loop-safety
/// contract): a non-empty [`Self::auto_merged`], [`Self::added`], **or**
/// [`Self::deleted`] means the local side changed and must be persisted; pure
/// conflicts / in-sync advance nothing locally, so no save (and thus no
/// fresh-nonce re-push) is needed.
#[derive(Debug, Default, Clone)]
#[non_exhaustive]
pub struct IngestPeerOutcome {
    /// Entries where the peer genuinely conflicts — a `conflict_*` row was
    /// written/refreshed for this `owner`. The badge candidates.
    pub conflicted: Vec<Uuid>,
    /// Entries advanced to a merged value (one-sided / non-overlapping peer
    /// edits), or restored from our own tombstone because the peer's copy
    /// post-dates our deletion (edit-wins resurrection, Phase 5b). The local
    /// side changed → the caller must persist.
    pub auto_merged: Vec<Uuid>,
    /// Peer-only entries the peer added that we didn't hold — inserted locally
    /// (present beats absent; an add is unambiguous). Includes edit-wins
    /// resurrections of entries we had deleted (the peer's copy is newer than
    /// our tombstone). The local side changed → the caller must persist.
    pub added: Vec<Uuid>,
    /// Local entries removed because the peer tombstoned them and we hadn't
    /// edited since (cross-peer delete propagation, Phase 5b). The local side
    /// changed → the caller must persist.
    pub deleted: Vec<Uuid>,
    /// Local entries relocated to the peer's group because the peer's
    /// `<LocationChanged>` is strictly newer (location LWW, Phase 5d). The
    /// local side changed → the caller must persist.
    pub moved: Vec<Uuid>,
    /// Peer-only GROUPS the peer created that we didn't hold — inserted
    /// locally so entries can be placed into them (Phase 5d group adoption).
    /// The local side changed → the caller must persist.
    pub groups_added: Vec<Uuid>,
    /// Existing groups whose metadata (name / notes / icon / expiry) the peer changed
    /// more recently than us — adopted by LWW on the group's
    /// `modified_at` (Phase 5d group metadata). The local side changed →
    /// the caller must persist.
    pub groups_updated: Vec<Uuid>,
    /// Existing groups the peer re-parented (moved) more recently than us —
    /// adopted by LWW on the group's `location_changed` (Phase 5d group
    /// move). The local side changed → the caller must persist.
    pub groups_moved: Vec<Uuid>,
    /// Local groups removed because the peer tombstoned them, they were
    /// empty locally, and we hadn't changed them since (cross-peer group
    /// delete, Phase 5d). The local side changed → the caller must persist.
    pub groups_deleted: Vec<Uuid>,
    /// Shared entries whose persisted history changed: the peer's snapshots
    /// folded in (the lossless history merge), records pruned by a
    /// `keys.history_tombstones.v1` record this side hadn't applied (a "scrub
    /// this old version" deletion or a quota trim propagating cross-peer),
    /// and/or the tombstone list grew. The classify verdict for these is often
    /// `InSync` (the live entry is identical; only the history differs), so
    /// this is reconciled out-of-band like the location pass. (The name
    /// predates the fold.) The local side changed → the caller must persist.
    pub history_pruned: Vec<Uuid>,
    /// Entries the sweeps before and after the merge changed, landing what a held version
    /// still carried. Its old versions may be in no file.
    pub landed_from_held: Vec<Uuid>,
    /// Shared entries where our version stands and the peer has yet to take
    /// it, and part of what the peer's copy holds beside its version (history,
    /// tombstones, facets) was left there until it does, because taking it now
    /// could change which version the peer goes by (see `peer_would_take`).
    /// The copy isn't done with, and must be merged again.
    pub left_for_peer: Vec<Uuid>,
    /// Count of entries the peer agreed on outright — nothing written.
    pub in_sync: usize,
}

/// Ingest one peer's vault as owner-tagged conflict rows. See the module
/// section header for the per-entry classification. `local` is the engine's
/// projected vault (the source of truth for our side); `peer` is the peer
/// KDBX with protected fields unwrapped to plaintext for the call's duration.
/// `owner` is the vault's own file or the peer the sync layer names; it is
/// the conflict-row key, so the same string must be used across that peer's
/// pulls for the refresh-in-place semantics to hold. `now` stamps the
/// `quota_trim` history tombstones a history fold may write (see
/// [`fold_entry_history_into_mirror`]).
// Flat per-entry classification dispatch — one arm per verdict, same shape
// (and same allow) as `insert_entry` above.
#[allow(clippy::too_many_lines)]
pub(crate) fn ingest_peer(
    conn: &mut Connection,
    fingerprint_key: &[u8; 32],
    protector: &dyn FieldProtector,
    owner: Owner<'_>,
    local: &ProjectedLocal<'_>,
    peer: &Vault,
    now: DateTime<Utc>,
) -> Result<PeerIngest, EngineError> {
    // Unpack the projection and the sequence it was taken at: the guard below
    // re-reads the sequence under the write lock and refuses if the mirror
    // moved since (see [`ProjectedLocal`]).
    let &ProjectedLocal {
        at_seq: projected_at_seq,
        vault: local,
    } = local;
    refuse_repeated_group_ids(&peer.root)?;
    // One session-key fetch per call — same discipline as `ingest`.
    let session_key = protector
        .acquire_session_key()
        .map_err(|e| EngineError::Ingest(IngestError::SessionKey(e.to_string())))?;

    // A payload either side protects is protected on both before anything
    // compares versions: the flag is part of an entry's content hash.
    let (local, peer, raised) = share_protected_flags(local, peer);
    let local = without_unreadable_tombstones(local);
    let peer = without_unreadable_tombstones(peer);
    let (local, peer): (&Vault, &Vault) = (&local, &peer);
    let protection_raised = entries_using_binaries(&local.root, &raised);

    let local_by_uuid = index_entries(&local.root);
    let local_bin_refs: Vec<&[u8]> = local.binaries.iter().map(|b| b.data.as_slice()).collect();
    let peer_bin_refs: Vec<&[u8]> = peer.binaries.iter().map(|b| b.data.as_slice()).collect();
    // The pools the history folds index into: local's for a local-based fold,
    // the peer's after an adopt-peer. A fold grows its pool in place
    // (append-only, so existing `ref_id`s stay valid) when the other side's
    // snapshots carry attachment bytes it lacks. Each is cloned at most once
    // per pass, and only if some entry actually needs a fold.
    let mut local_pool: Option<Vec<Binary>> = None;
    let mut peer_pool: Option<Vec<Binary>> = None;
    // The vault meta both replicas converge on after this pass. Its history
    // caps bound every folded history, so both sides trim the same union the
    // same way.
    let mut merged_meta = local.meta.clone();
    merge_meta_scalars(&mut merged_meta, &peer.meta);
    keep_local_bin_over_root(&mut merged_meta, &local.meta, local.root.id);
    let history_fold = HistoryFoldContext {
        session_key: &session_key,
        max_items: merged_meta.history_max_items,
        max_size: merged_meta.history_max_size,
        // The vault file is this copy's own: the caps it converges on are
        // still this copy's, so trimming to them deletes nothing elsewhere.
        tombstone_trims: owner != Owner::File,
        now,
    };

    // Cross-peer resolution adoption (design §5.3): a side carrying a
    // `keys.conflict_resolutions.v1` record for an entry has decided a
    // conflict on it. Which one, and so whether it settles the clash met
    // here, `resolution_winner` reads off the two copies of the entry.
    let peer_resolved = resolution_times(&peer.meta.custom_data);
    let local_resolved = resolution_times(&local.meta.custom_data);
    debug_adoption_records(peer);

    // Tombstone maps (Phase 5b). Deduplicated per uuid with the earliest
    // deletion time winning — the grow-only `<DeletedObjects>` merge rule.
    let peer_tomb = tombstone_map(&peer.deleted_objects);
    let local_tomb = tombstone_map(&local.deleted_objects);
    // Uuids the peer still holds live, so the local-side delete pass can tell a
    // shared entry from one the peer dropped.
    let peer_uuids: HashSet<Uuid> = collect_entries(&peer.root).iter().map(|e| e.id.0).collect();

    let mut outcome = IngestPeerOutcome::default();
    // IMMEDIATE so BEGIN takes the write lock here, making the `mutation_seq`
    // re-check below genuinely "under the lock" rather than relying on the
    // connection's default behaviour.
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

    // The classification below is built against `local`, projected before we
    // took the write lock. If another connection committed a mutation in that
    // gap, `local` is stale: advancing an entry from it (an AutoMerged
    // rebuild, say) would erase that change with no conflict and no error, and
    // a peer tombstone or meta difference would be judged against a stale
    // copy. Re-check the mirror's `mutation_seq` under the lock, as the first
    // thing in the transaction; if it moved, write nothing and let the caller
    // re-project. (`conflict_*` writes don't move `mutation_seq`; the
    // post-ingest sweep re-reads parked rows on the retry's projection.)
    if crate::save::mirror_moved_since(&tx, projected_at_seq)? {
        return Ok(PeerIngest::MirrorMoved);
    }

    // Phase 5d: reconcile the peer's GROUP tree before the entry passes —
    // adopt peer-only groups (so an entry moved/added into a group the peer
    // just created lands there instead of falling back to root), apply
    // metadata + parent LWW to groups we already hold, and break any cycle
    // the move-LWW produced. `local_tomb` lets adoption refuse to resurrect
    // a group we deleted (the group twin of the entry zombie guard).
    reconcile_peer_groups(&tx, peer, &mut outcome)?;

    for (peer_entry, peer_parent) in collect_entries_with_parent(&peer.root) {
        let uuid = peer_entry.id.0;
        let uuid_str = uuid.to_string();
        let Some(local_entry) = local_by_uuid.get(&uuid) else {
            // The peer holds an entry we don't. Either a peer-side ADD (we've
            // never seen it) or a RESURRECTION candidate (we deleted it). The
            // Phase 5b tombstone guard stops a stale peer from zombie-ing an
            // entry we intentionally deleted: re-add only when the peer's copy
            // post-dates our tombstone (edit-wins).
            if let Some(&our_deleted_at) = local_tomb.get(&uuid) {
                if !live_edit_wins(peer_entry.times.last_modification_time, our_deleted_at) {
                    // Our deletion is at least as recent as the peer's copy →
                    // keep it deleted, don't re-add. The peer learns our
                    // tombstone (it rides in our projection) and converges.
                    continue;
                }
                // Peer edited strictly after our delete → edit wins: resurrect.
                // Scrub our tombstone first so the restored entry never coexists
                // with it (a live entry + matching tombstone is re-deleted by
                // other KDBX clients — sync-merge-strategies §4).
                remove_tombstone(&tx, &uuid_str)?;
            }
            // Insert under the peer's parent group if we hold it, else the local
            // root (group-structure reconciliation — renames / moves / recycle
            // bin — is Phase 5d).
            let group_id = if group_exists(&tx, &peer_parent.0.to_string())? {
                peer_parent
            } else {
                local.root.id
            };
            insert_entry(
                &tx,
                peer,
                peer_entry,
                group_id,
                false,
                fingerprint_key,
                &session_key,
                &peer_bin_refs,
            )?;
            outcome.added.push(uuid);
            continue;
        };
        // Which history the verdict arm leaves in the mirror, and so what the
        // history pass below folds from. Held until an arm says otherwise.
        let mut history_base = HistoryBase::Held;
        let verdict = classify(
            local_entry,
            peer_entry,
            &local.binaries,
            &peer.binaries,
            // Field granularity: non-overlapping edits (different fields on each
            // side) auto-merge instead of parking the whole entry; only a
            // same-field clash is a held conflict. (Was Item — park any
            // divergence — the conservative choice while the sync transport was
            // unproven. Flip back to Granularity::Item if field auto-merge
            // misbehaves.)
            Granularity::Field,
        );
        // Has either side already resolved this divergence (Phase 5a)? A clash
        // asks that before it is held. An auto-merge asks it only when the
        // merge's ancestor is a guess (see `each_replaced_the_other`).
        let local_side = ResolutionSide {
            entry: local_entry,
            binaries: &local.binaries,
            resolved_at: local_resolved.get(&uuid).copied(),
        };
        let peer_side = ResolutionSide {
            entry: peer_entry,
            binaries: &peer.binaries,
            resolved_at: peer_resolved.get(&uuid).copied(),
        };
        let winner = match &verdict {
            Classification::Conflict { .. } => resolution_winner(local_side, peer_side)?,
            Classification::AutoMerged { .. }
                if each_replaced_the_other(
                    (local_entry, &local.binaries),
                    (peer_entry, &peer.binaries),
                )? =>
            {
                resolution_winner(local_side, peer_side)?
            }
            _ => None,
        };
        let peer_behind = merge_leaves_local_unchanged(&verdict, local_entry);
        match verdict {
            // Our side settled it: keep our value and leave the badge clear;
            // the peer adopts on its pull. Holding here would re-badge a
            // conflict we already settled (the bug that made resolve-on-one
            // fail to clear-on-all). Local unchanged → no save.
            _ if winner == Some(ResolutionWinner::Local) => {
                drop_settled_row(&tx, owner, uuid)?;
                history_base = HistoryBase::Untouched;
            }
            // The peer's side settled it → adopt its value:
            // resolve-on-one ⇒ clears-on-all.
            _ if winner == Some(ResolutionWinner::Peer) => {
                drop_settled_row(&tx, owner, uuid)?;
                advance_local_entry(
                    &tx,
                    peer,
                    peer_entry,
                    fingerprint_key,
                    &session_key,
                    &peer_bin_refs,
                )?;
                // The live entry — history included — now holds the peer's
                // copy, so the history pass must fold from the PEER's history,
                // not our stale local one. The version overwritten here needs
                // no record of its own: the peer knows it, so its history
                // holds it or its tombstones delete it.
                history_base = HistoryBase::Peer;
                outcome.auto_merged.push(uuid);
            }
            // The peer is merely behind: local edited since the copy the peer
            // holds, so classify returns an auto-merge whose result IS local.
            // Nothing to advance. Settling it as in sync keeps a pull of a stale
            // copy from bumping the watermark and re-saving local unchanged on
            // every pull; the peer catches up by pulling local's head.
            _ if peer_behind => {
                drop_settled_row(&tx, owner, uuid)?;
                outcome.in_sync += 1;
                history_base = HistoryBase::Ahead;
            }
            Classification::InSync => {
                if std::env::var_os("KEYS_DEBUG_ADOPTION").is_some() {
                    eprintln!(
                        "ADOPTION-DEBUG {uuid}: branch=in-sync local_atts={} peer_atts={} \
                         local_bins={} peer_bins={}",
                        local_entry.attachments.len(),
                        peer_entry.attachments.len(),
                        local.binaries.len(),
                        peer.binaries.len(),
                    );
                }
                drop_settled_row(&tx, owner, uuid)?;
                outcome.in_sync += 1;
                history_base = HistoryBase::Local;
            }
            Classification::AutoMerged {
                merged,
                attachment_changes,
            } => {
                // Does the merge move local to a new version — a field or tag
                // taken from the peer, or an adopted attachment change? The
                // icon is cosmetic (favicon semantics), as in version identity.
                let moves_local =
                    !attachment_changes.is_empty() || !same_version(local_entry, &merged);
                let merged = with_advanced_mtime(*merged, moves_local, local_entry, peer_entry);
                let merged = with_pre_merge_snapshot(
                    merged,
                    moves_local,
                    (local_entry, &local.binaries),
                    (peer_entry, &peer.binaries),
                );
                advance_local_entry(
                    &tx,
                    local,
                    &merged,
                    fingerprint_key,
                    &session_key,
                    &local_bin_refs,
                )?;
                // 5c: apply the LCA-backed one-sided peer attachment
                // changes the classifier adopted. The bytes ride the
                // instruction (a merged entry can't reference two
                // binary pools), landing in the content-addressed
                // pool exactly like an ingest write.
                for change in &attachment_changes {
                    match change {
                        keepass_merge::AttachmentChange::Take { name, bytes } => {
                            insert_attachment_link_upsert(&tx, &uuid_str, name, bytes)?;
                        }
                        keepass_merge::AttachmentChange::Drop { name } => {
                            tx.execute(
                                "DELETE FROM entry_attachment \
                                 WHERE entry_uuid = ?1 AND attachment_name = ?2",
                                params![uuid_str, name],
                            )?;
                        }
                        // #[non_exhaustive] upstream: an unknown future
                        // instruction must not be silently half-applied.
                        other => {
                            return Err(EngineError::Ingest(IngestError::Wrap(format!(
                                "unknown AttachmentChange variant: {other:?}"
                            ))));
                        }
                    }
                }
                drop_settled_row(&tx, owner, uuid)?;
                outcome.auto_merged.push(uuid);
                history_base = HistoryBase::AutoMerged(Box::new(merged));
            }
            Classification::Conflict { conflict } => {
                // Unresolved, or resolved without knowing the other side's
                // version → hold open: leave the local entry
                // untouched and store the peer's whole entry (the
                // resolver's "theirs"), refreshed in place.
                //
                // The peer's NON-conflicting changes riding alongside the
                // held conflict (tags, non-clashing fields) are not folded
                // onto local while it is held — they are not lost: the
                // peer row carries the exact entry, history and tombstones
                // included, so resolving merges them 3-way against the
                // shared ancestor exactly as a clean pull would.
                if owner == Owner::File {
                    set_aside_unseen_version(
                        &tx,
                        [
                            (&conflict.remote, &peer.binaries),
                            (local_entry, &local.binaries),
                        ],
                        &session_key,
                    )?;
                }
                conflict_rows::drop_conflict_rows_for_owner(&tx, owner.id(), uuid)?;
                conflict_rows::write_peer_entry(
                    &tx,
                    owner.id(),
                    &conflict.remote,
                    &session_key,
                    &peer_bin_refs,
                )?;
                outcome.conflicted.push(uuid);
            }
            // `Classification` is `#[non_exhaustive]`: a new verdict must be
            // handled explicitly above. Until it is, the whole merge fails and
            // changes neither side, so it can't pass unnoticed.
            _ => {
                return Err(EngineError::Serialise(
                    "merge: a verdict this build doesn't handle".to_owned(),
                ));
            }
        }

        // Location LWW (Phase 5d), orthogonal to the content verdict above:
        // a move changes only the entry's group + `<LocationChanged>`, never
        // its content, so classify (fields/icon/attachments) verdicts it
        // InSync and the move would otherwise never propagate. The peer's
        // location triple is adopted VERBATIM when it wins the total order
        // (see `reconcile_entry_location`) — never re-stamped (Finding #8:
        // the same generation must not diverge in time across replicas).
        // Runs after the verdict arm so it survives the drop+reinsert in
        // `advance_local_entry` (which preserves the old group). Held
        // conflicts relocate too — location is independent of the field
        // clash being resolved.
        if reconcile_entry_location(&tx, uuid, peer_entry, peer_parent)? {
            outcome.moved.push(uuid);
        }

        // History convergence, orthogonal to the content verdict. The
        // cross-peer history merge is LOSSLESS: once local's live entry
        // incorporates the peer's current version (InSync, auto-merged, or
        // adopted), the peer's snapshots are part of local's lineage, so fold
        // them into the history the arm just persisted — a set union that
        // honours both sides' `keys.history_tombstones.v1` lists, trimmed to
        // the converged history caps with `quota_trim` tombstones. So:
        //
        //   * a peer edit adopted here brings the peer's snapshots with it
        //     (otherwise every device but the editor loses the old versions);
        //   * an InSync entry still picks up snapshots the peer grew (e.g. the
        //     loser a peer's conflict resolution recorded) — the live values
        //     match, so only the fold can carry them;
        //   * a deletion ("scrub this old version") or quota trim travels as a
        //     tombstone and prunes the record here — a bare delete without one
        //     is resurrected by design.
        //
        // A HELD conflict is the exception: local has NOT incorporated the
        // peer's version, and classify finds the ancestor by content in each
        // side's history. Folding the peer's intermediate versions in would
        // hand classify a later, false common ancestor, against which a peer
        // edit to a non-clashing field reads as local's change — and would be
        // silently reverted when the clash resolves. So a held conflict only
        // deletes the versions it holds that the peer deleted; its histories
        // converge once the conflict does. That includes a conflict RESOLUTION: it records
        // the loser in the resolver's history alone, and it makes the live
        // values match, so the peer's next pull adopts or agrees — and folds.
        //
        // Runs after the verdict arm so it survives `advance_local_entry`'s
        // drop+reinsert; touches only history rows + the tombstone custom_data
        // item, never the live entry. Loop-safe: idempotent once both sides
        // agree.
        // The facet bundle has no field merge and no conflict UI, so a
        // peer's facet-only edit settles as in sync above. Once the fields
        // have settled, the later version's bundle wins (see
        // `adopt_later_entry_facets`), and the entry takes the later time. The
        // vault's own file can also show that its copy was edited from ours:
        // then all the merge doesn't compare is the file's. A
        // held conflict leaves both until the conflict resolves, and a clash
        // our side settled until the peer has pulled that.
        if !matches!(history_base, HistoryBase::Held | HistoryBase::Untouched) {
            let facets_changed = adopt_later_entry_facets(&tx, local_entry, peer_entry)?;
            let time_changed = take_later_modified_time(&tx, local_entry, peer_entry)?;
            let taken_from_file = owner == Owner::File
                && edited_from_ours(local_entry, peer_entry)
                && take_uncompared_from_file(&tx, local_entry, peer_entry)?;
            if (facets_changed || time_changed || taken_from_file)
                && !outcome.auto_merged.contains(&uuid)
            {
                outcome.auto_merged.push(uuid);
            }
        }

        let fold = match &history_base {
            HistoryBase::Held => HistoryFold::changed(reconcile_entry_history_tombstones(
                &tx,
                local_entry,
                peer_entry,
                &local.binaries,
                &session_key,
                &local_bin_refs,
            )?),
            HistoryBase::Untouched => HistoryFold::LeftForPeer,
            HistoryBase::Local | HistoryBase::Ahead => fold_entry_history_into_mirror(
                &tx,
                &history_fold,
                (local_entry, &local.binaries, &mut local_pool),
                (peer_entry, &peer.binaries),
                matches!(history_base, HistoryBase::Ahead),
            )?,
            HistoryBase::AutoMerged(merged) => fold_entry_history_into_mirror(
                &tx,
                &history_fold,
                (merged.as_ref(), &local.binaries, &mut local_pool),
                (peer_entry, &peer.binaries),
                false,
            )?,
            HistoryBase::Peer => fold_entry_history_into_mirror(
                &tx,
                &history_fold,
                (peer_entry, &peer.binaries, &mut peer_pool),
                (local_entry, &local.binaries),
                false,
            )?,
        };
        match fold {
            HistoryFold::Changed => outcome.history_pruned.push(uuid),
            HistoryFold::Unchanged => {}
            HistoryFold::LeftForPeer => {
                outcome.left_for_peer.push(uuid);
                continue;
            }
        }
        if owner == Owner::File && !matches!(history_base, HistoryBase::Held) {
            drop_rows_chosen_over(&tx, local_side, peer_side, &session_key)?;
        }
    }

    // Cross-peer DELETE propagation (Phase 5b/5d):
    //   1. entries the peer tombstoned (5b).
    //   2. union both sides' `<DeletedObjects>` — grow-only. Group
    //      tombstones are unioned even when a live group row still exists,
    //      because (3) is what decides a group's fate from the MERGED tree
    //      and scrubs the tombstone of any group it keeps (so no live group
    //      carries its own tombstone at commit — interop preserved).
    //   3. materialise group tombstones from the merged tree (5d, option 2):
    //      a tombstoned group with NO live descendant is deleted; one that
    //      still holds content is resurrected (kept, tombstone scrubbed).
    //      Deciding from the merged tree — not transient ingest-time
    //      emptiness — is what makes cross-peer group delete converge.
    reconcile_peer_deletes(
        &tx,
        &local_by_uuid,
        &peer_uuids,
        &peer_tomb,
        now,
        &mut outcome,
    )?;
    union_peer_tombstones(&tx, &peer_tomb)?;
    union_peer_custom_icons(&tx, &peer.meta.custom_icons)?;
    mark_protected_blobs(&tx, &peer.binaries)?;
    // Raising a pool flag changes what local's file holds for these entries.
    for uuid in protection_raised {
        if !outcome.auto_merged.contains(&uuid) && !outcome.deleted.contains(&uuid) {
            outcome.auto_merged.push(uuid);
        }
    }
    materialize_group_tombstones(&tx, &mut outcome)?;
    // Vault-meta convergence: LWW the scalar Meta facets (recycle-bin config,
    // db name/description, history caps, …). Runs last so the recycle-bin
    // group pointer is resolved against the final, post-tombstone group tree.
    reconcile_peer_meta(&tx, &local.meta, &merged_meta)?;

    tx.commit()?;
    Ok(PeerIngest::Ingested(outcome))
}

/// Reconcile the peer's vault Meta into the local mirror by LWW (Phase 5 —
/// meta convergence).
///
/// `ingest_peer` reconciles entries, groups, resolution records and the
/// custom-icon pool, but the **scalar** Meta facets were never reconciled — so
/// a recycle-bin toggle (or a db-name / history-quota edit) on one peer left
/// the other untouched and the replicas diverged. The convergence digest
/// covers the recycle-bin pair, so that one is a genuine, permanent digest
/// split until this runs.
///
/// Shares the canonical LWW rules with the disk-reconcile path via
/// [`merge_meta_scalars`] (one implementation, so the two ingest paths can't
/// drift on the rules); the caller runs it once up front, because the history
/// fold needs the converged caps, and hands the result in as `merged`. Only
/// the scalar subset runs here: the icon pool is unioned content-addressed by
/// [`union_peer_custom_icons`] and resolution records ride the custom-data
/// path, both above — so this deliberately does NOT touch them.
fn reconcile_peer_meta(
    tx: &Connection,
    local_meta: &Meta,
    merged: &Meta,
) -> Result<(), EngineError> {
    // Nothing won over local → write nothing. Rewriting identical
    // scalar rows would still advance the persistence watermark
    // (migration 0012's triggers fire per row write, changed or not),
    // making a content-identical peer ingest read as "KDBX owes a
    // write" — and a save orchestrator would then rewrite an unchanged
    // file, churning its mtime for every other watcher. A no-op merge
    // must be a no-op write.
    if *merged == *local_meta {
        return Ok(());
    }

    // Scalar setting rows (name/description/default-username + their
    // `*_changed`, `recycle_bin_changed`, `settings_changed`, history caps,
    // colour, …). The scalar-only writer upserts these and never touches the
    // icon or custom-data list tables — `write_meta`'s list writes are plain
    // inserts that would duplicate the resolution-record rows mid-ingest.
    meta::write_meta_scalars(tx, merged)?;

    // Recycle bin: the enabled flag (a 1-byte setting) plus the bin pointer,
    // which is the `is_recycle_bin` flag on a group row (derived, not a
    // setting) — moved together as `merge_meta_scalars` decided.
    meta::write_recycle_bin_enabled(tx, merged.recycle_bin_enabled)?;
    match merged.recycle_bin_uuid {
        // The winner names a bin group we actually hold → flag it.
        Some(g) if group_row_exists(tx, &g.0.to_string())? => {
            meta::write_recycle_bin_group(tx, &g.0.to_string())?;
        }
        // Disabled, or the winner's bin group isn't present locally yet (a
        // group not adopted on this ingest) → clear the flag; projection
        // derives `recycle_bin_uuid = None` until the group arrives.
        _ => meta::clear_recycle_bin_group(tx)?,
    }
    Ok(())
}

/// Refuse a vault whose group tree gives two groups the same UUID. Group
/// UUIDs key the mirror's tree: a repeat collides on insert, and in a peer
/// copy a nested group carrying the root's UUID would merge as a move of the
/// local root under its own descendant.
///
/// keepass-core's decoder already makes every group UUID *written in a file*
/// unique: each later holder of a repeat gets one derived from it and its
/// occurrence, the same for every reader of those bytes, so such a file or
/// peer copy merges with the repeat as a separate group. A repeat can still
/// arrive here: a file whose root has no UUID takes one stamped from its
/// master seed after decoding ([`crate::identity::assign_file_identity`]),
/// and a nested group can carry that stamped UUID. This refuses such a file
/// or peer copy, and any vault that reached the engine without the decoder.
fn refuse_repeated_group_ids(root: &Group) -> Result<(), EngineError> {
    let mut seen = HashSet::new();
    let mut pending = vec![root];
    while let Some(group) = pending.pop() {
        if !seen.insert(group.id.0) {
            return Err(EngineError::Ingest(IngestError::DuplicateGroupId(
                group.id.0,
            )));
        }
        pending.extend(&group.groups);
    }
    Ok(())
}

/// `meta` as a file's first ingest records it. A bin pointer naming the root
/// (see [`keep_local_bin_over_root`]) is dropped together with its
/// `recycle_bin_changed` stamp: kept, that stamp would let this replica's
/// binless facet win the merge on every peer and clear their real bin.
fn meta_without_root_bin(meta: &Meta, root: GroupId) -> Cow<'_, Meta> {
    if meta.recycle_bin_uuid != Some(root) {
        return Cow::Borrowed(meta);
    }
    let mut kept = meta.clone();
    kept.recycle_bin_uuid = None;
    kept.recycle_bin_changed = None;
    Cow::Owned(kept)
}

/// The bin can't be the root: that would put the whole vault in the bin, out
/// of search and auto-fill, and the next "Empty Recycle Bin" would delete
/// everything. When the merged bin facet names the root (a peer's winning
/// pointer), keep the local facet whole, as if the peer had never changed it.
fn keep_local_bin_over_root(merged: &mut Meta, local: &Meta, root: GroupId) {
    if merged.recycle_bin_uuid == Some(root) {
        merged.recycle_bin_enabled = local.recycle_bin_enabled;
        merged.recycle_bin_uuid = local.recycle_bin_uuid;
        merged.recycle_bin_changed = local.recycle_bin_changed;
    }
}

/// True if a group row with `uuid` exists in the mirror.
fn group_row_exists(conn: &Connection, uuid: &str) -> Result<bool, EngineError> {
    Ok(conn
        .query_row(
            "SELECT 1 FROM \"group\" WHERE uuid = ?1",
            params![uuid],
            |_| Ok(()),
        )
        .optional()?
        .is_some())
}

/// Phase 5b direction-1: reconcile local entries the peer no longer holds
/// against the peer's tombstones, then union both sides' `<DeletedObjects>`.
/// Mutates the local mirror inside `tx` and records propagated deletes in
/// `outcome.deleted`. See the module section header for the full rule set.
fn reconcile_peer_deletes(
    tx: &Connection,
    local_by_uuid: &HashMap<Uuid, &Entry>,
    peer_uuids: &HashSet<Uuid>,
    peer_tomb: &HashMap<Uuid, Option<DateTime<Utc>>>,
    now: DateTime<Utc>,
    outcome: &mut IngestPeerOutcome,
) -> Result<(), EngineError> {
    // A local entry the peer no longer holds may have been deleted there:
    //   - peer tombstoned it + we didn't edit after → propagate the delete
    //     (remove locally; the tombstone is unioned in below). A local change →
    //     drives the save.
    //   - peer tombstoned it + we edited after       → edit-vs-delete: keep
    //     local. The conservative default for a password manager — never
    //     silently drop a live edit. No surfaced conflict: the case is rare and
    //     the peer resurrects on its own pull of our still-present entry, so the
    //     two sides still converge (the edit wins everywhere).
    //   - peer tombstoned it + it holds a conflict with the vault file → keep
    //     local, and stamp it as edited since, so the entry comes back
    //     everywhere: whoever deleted it never saw the held version, which may
    //     be nowhere else (see `drop_settled_row`). Once the conflict is
    //     resolved, the entry can be deleted like any other.
    //   - no peer tombstone                          → the peer simply hasn't
    //     seen our add yet; keep it.
    for (uuid, local_entry) in local_by_uuid {
        if peer_uuids.contains(uuid) {
            continue; // present on both → handled by the classify walk above.
        }
        let Some(&peer_deleted_at) = peer_tomb.get(uuid) else {
            continue; // the peer never had it (our local-only add) → keep.
        };
        if live_edit_wins(local_entry.times.last_modification_time, peer_deleted_at) {
            continue; // edit wins → keep local (the union below skips its tombstone).
        }
        let owners = conflict_rows::conflict_owners_for(tx, *uuid)?;
        if owners.iter().any(|owner| Owner::is_file_id(owner)) {
            stamp_as_edited_since(tx, *uuid, peer_deleted_at, now)?;
            outcome.auto_merged.push(*uuid);
            continue;
        }
        delete_local_entry(tx, &uuid.to_string())?;
        outcome.deleted.push(*uuid);
    }
    Ok(())
}

/// Date the mirror's entry after a deletion at `deleted_at`, so that it wins
/// over that deletion on every copy ([`live_edit_wins`]). KDBX keeps whole
/// seconds, so it is dated at least one later. Only over a deletion dated at
/// the last second a file can hold does it tie, and lose elsewhere.
fn stamp_as_edited_since(
    tx: &Connection,
    uuid: Uuid,
    deleted_at: Option<DateTime<Utc>>,
    now: DateTime<Utc>,
) -> Result<(), EngineError> {
    let now = dt_to_ms(Some(now));
    let edited = deleted_at.map_or(now, |at| {
        now.max(dt_to_ms(Some(at)).saturating_add(MS_PER_SECOND))
    });
    tx.execute(
        "UPDATE entry SET modified_at = ?1 WHERE uuid = ?2",
        params![clamp_ms_to_kdbx_range(edited), uuid.to_string()],
    )?;
    Ok(())
}

/// Fold the peer's `<DeletedObjects>` into ours so deletions propagate onward
/// (grow-only set, earliest deletion time wins). Skip a uuid still backing a
/// live local ENTRY — a live entry must never carry its own tombstone, or
/// other KDBX clients re-delete it. GROUP tombstones are unioned even when a
/// live group row exists, because [`materialize_group_tombstones`] runs right
/// after (same transaction) and scrubs the tombstone of any group it keeps —
/// so no live group carries its own tombstone at commit either.
fn union_peer_tombstones(
    tx: &Connection,
    peer_tomb: &HashMap<Uuid, Option<DateTime<Utc>>>,
) -> Result<(), EngineError> {
    for (uuid, deleted_at) in peer_tomb {
        let uuid_str = uuid.to_string();
        if entry_exists(tx, &uuid_str)? {
            continue;
        }
        union_tombstone(tx, &uuid_str, *deleted_at)?;
    }
    Ok(())
}

/// Grow-only union of the peer's custom-icon pool into the local
/// `meta_custom_icon` (Phase 5c — the icon analogue of the attachment-pool
/// union).
///
/// An entry or group adopts a peer's `custom_icon_uuid` through the normal
/// content merge, but the icon BYTES live in this separate vault-level pool.
/// Without this union the adopting replica is left with a dangling reference
/// — an icon ref with no blob — which the convergence digest can't see (it
/// covers the ref, not the pool bytes), and which a save would write back as
/// a `<CustomIconUUID>` with no matching `<CustomIcons>` entry. Mirrors how
/// one-sided attachment changes carry their bytes across.
///
/// Keyed by `uuid`, the table's primary key, which is **content-addressed**
/// (a pure function of the icon bytes — see `meta::add_custom_icon_dedup`).
/// So `INSERT OR IGNORE` is exactly right: a uuid already present carries
/// identical bytes, so the local row (and its metadata) is kept untouched —
/// matching the pool's preserve-existing-metadata semantics — and only
/// genuinely-new icons are added. Grow-only by design: ingest only ever adds
/// to the pool (mirroring `<CustomIcons>`, which KDBX writers carry verbatim).
fn union_peer_custom_icons(tx: &Connection, peer_icons: &[CustomIcon]) -> Result<(), EngineError> {
    for icon in peer_icons {
        tx.execute(
            "INSERT OR IGNORE INTO meta_custom_icon (uuid, name, bytes, last_modified_at) \
             VALUES (?1, ?2, ?3, ?4)",
            params![
                icon.uuid.to_string(),
                icon.name,
                icon.data,
                icon.last_modified.map(|t| t.timestamp_millis()),
            ],
        )?;
    }
    Ok(())
}

/// Materialise group tombstones against the MERGED tree (Phase 5d, option 2:
/// content saves a deleted group). For every group that carries a tombstone:
///
/// - **dead** (no live descendant — no direct live entry, and every child is
///   itself dead) → delete the group row, leaving the tombstone so the delete
///   propagates. Bottom-up-safe: a dead group's children are all dead, so no
///   live object is ever orphaned.
/// - **alive** (a live entry survives somewhere in its subtree, or it holds a
///   non-tombstoned subgroup) → resurrect: keep the row and SCRUB the
///   tombstone, so the once-deleted group becomes an ordinary group again and
///   no live group carries its own tombstone (KDBX interop).
///
/// Deciding from the converged tree — not from transient ingest-time
/// emptiness — is what makes cross-peer group delete CONVERGE: "does this
/// tombstoned group have live content?" is a pure function of the merged
/// state, so both replicas reach the identical verdict. Runs after the entry
/// passes (so content placement is settled) and after the tombstone union
/// (so it sees every tombstone). The tree is acyclic here —
/// [`reconcile_peer_groups`] ran `break_group_cycles` earlier.
fn materialize_group_tombstones(
    tx: &Connection,
    outcome: &mut IngestPeerOutcome,
) -> Result<(), EngineError> {
    // All group rows: uuid + parent/child indices.
    let mut children: HashMap<String, Vec<String>> = HashMap::new();
    let mut parent_of: HashMap<String, String> = HashMap::new();
    let mut all_groups: Vec<String> = Vec::new();
    {
        let mut stmt = tx.prepare("SELECT uuid, parent_uuid FROM \"group\"")?;
        let rows = stmt.query_map([], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?))
        })?;
        for row in rows {
            let (uuid, parent) = row?;
            all_groups.push(uuid.clone());
            if let Some(p) = parent {
                children.entry(p.clone()).or_default().push(uuid.clone());
                parent_of.insert(uuid, p);
            }
        }
    }
    // Groups holding ≥1 direct live entry.
    let groups_with_entries: HashSet<String> = {
        let mut stmt = tx.prepare("SELECT DISTINCT group_uuid FROM entry")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        rows.collect::<Result<_, _>>()?
    };
    // Tombstoned uuids that are actually groups (the deleted-objects table
    // mingles entry + group tombstones).
    let group_set: HashSet<&String> = all_groups.iter().collect();
    let tombstoned: HashSet<String> = {
        let mut stmt = tx.prepare("SELECT uuid FROM meta_deleted_object")?;
        let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
        rows.filter_map(Result::ok)
            .filter(|u| group_set.contains(u))
            .collect()
    };
    if tombstoned.is_empty() {
        return Ok(());
    }

    // Partition tombstoned groups into resurrected (scrub) vs dead (delete).
    let mut dead: Vec<String> = Vec::new();
    for uuid in &tombstoned {
        if group_alive(uuid, &tombstoned, &groups_with_entries, &children) {
            // Resurrected by surviving content → scrub the tombstone.
            remove_tombstone(tx, uuid)?;
        } else {
            dead.push(uuid.clone());
        }
    }
    // Delete dead groups CHILDREN-FIRST: a dead group's children are all dead
    // too, and deleting a parent before its child would break the child's
    // `parent_uuid` FK. Order by tree depth descending (deepest first) — a
    // total order in which every child precedes its parent.
    dead.sort_by_key(|u| std::cmp::Reverse(group_depth(u, &parent_of)));
    for uuid in dead {
        tx.execute("DELETE FROM \"group\" WHERE uuid = ?1", params![uuid])?;
        if let Ok(u) = Uuid::parse_str(&uuid) {
            outcome.groups_deleted.push(u);
        }
    }
    Ok(())
}

/// Depth of a group from the root (root children = 1), by walking
/// `parent_of`. Bounded by the group count; used only to order deletions
/// children-before-parents.
fn group_depth(uuid: &str, parent_of: &HashMap<String, String>) -> usize {
    let mut depth = 0;
    let mut cur = uuid;
    while let Some(parent) = parent_of.get(cur) {
        depth += 1;
        cur = parent.as_str();
        if depth > 100_000 {
            break; // cycle backstop; the tree is acyclic here in practice
        }
    }
    depth
}

/// A group is alive iff it is NOT tombstoned, OR it directly holds a live
/// entry, OR some descendant is alive. (The tree is acyclic by the time this
/// runs, so the recursion terminates.)
fn group_alive(
    uuid: &str,
    tombstoned: &HashSet<String>,
    groups_with_entries: &HashSet<String>,
    children: &HashMap<String, Vec<String>>,
) -> bool {
    if !tombstoned.contains(uuid) || groups_with_entries.contains(uuid) {
        return true;
    }
    children.get(uuid).is_some_and(|kids| {
        kids.iter()
            .any(|c| group_alive(c, tombstoned, groups_with_entries, children))
    })
}

/// Latest `keys.conflict_resolutions.v1` `resolved_at` per entry, parsed from a
/// vault Meta's `custom_data`, for [`resolution_winner`]. It is the last time a
/// clash on the entry was resolved in that vault (a merge doesn't bring in the
/// other side's records), and doesn't say which clash. A parse failure
/// degrades to "no resolutions" (a corrupt record must not block ingest).
///
/// `resolved_at` is **floored to whole seconds** before use, the precision of
/// everything it is compared with once that has round-tripped a KDBX (see
/// `projection::ms_to_dt`). Both peers then decide from the same synced bytes
/// (keyhole DESIGN.md Finding #4).
fn resolution_times(
    custom_data: &[keepass_core::model::CustomDataItem],
) -> HashMap<Uuid, DateTime<Utc>> {
    let mut out: HashMap<Uuid, DateTime<Utc>> = HashMap::new();
    for record in parse_conflict_resolutions(custom_data).unwrap_or_default() {
        let floored = floor_to_second(record.resolved_at);
        out.entry(record.entry)
            .and_modify(|t| {
                if floored > *t {
                    *t = floored;
                }
            })
            .or_insert(floored);
    }
    out
}

/// Reconcile the peer's group tree into the local mirror (Phase 5d group
/// structure). Walks top-down (pre-order), so a parent is handled before
/// its children. Per group:
///
/// - **absent locally** → adopt it (insert), id → `outcome.groups_added`.
///   Adopted as an ORDINARY group (`is_recycle_bin = 0`): recycle-bin /
///   `<Meta>` reconciliation is its own deferred slice, and minting a
///   second bin from a peer's would corrupt the single-bin invariant.
/// - **present locally** → metadata LWW: if the peer's group changed more
///   recently, adopt its name / notes / icon / expiry, id → `outcome.groups_updated`.
///
/// Group *tombstone-driven deletion* is the final 5d slice — this pass never
/// removes a group. Metadata LWW keys on `modified_at`; re-parent LWW keys on
/// `location_changed` (a dedicated stamp so a concurrent rename + move don't
/// clobber each other) — both adopt the peer's stamp VERBATIM (Finding #8).
///
/// **Two passes** so re-parenting never references a not-yet-inserted group:
/// pass 1 inserts every peer-only group (top-down, parent before child);
/// pass 2 reconciles metadata + parent for every group now that all exist.
fn reconcile_peer_groups(
    tx: &Connection,
    peer: &Vault,
    outcome: &mut IngestPeerOutcome,
) -> Result<(), EngineError> {
    fn collect<'g>(
        group: &'g Group,
        parent: Option<Uuid>,
        sort_order: u32,
        out: &mut Vec<(&'g Group, Option<Uuid>, u32)>,
    ) {
        out.push((group, parent, sort_order));
        for (idx, child) in group.groups.iter().enumerate() {
            collect(
                child,
                Some(group.id.0),
                u32::try_from(idx).unwrap_or(u32::MAX),
                out,
            );
        }
    }

    // Flatten the peer tree top-down into (group, peer_parent, sort_order);
    // root carries `None` parent and is never inserted (it maps 1:1 onto the
    // local root), but still reconciles its own metadata in pass 2.
    let mut flat: Vec<(&Group, Option<Uuid>, u32)> = Vec::new();
    collect(&peer.root, None, 0, &mut flat);

    // Pass 1: adopt peer-only groups (top-down order ⇒ parent before child).
    // Adopted as ORDINARY groups (`is_recycle_bin = 0`) — bin/`<Meta>`
    // reconciliation is its own slice; a second minted bin would corrupt the
    // single-bin invariant.
    for (group, parent, sort_order) in &flat {
        if parent.is_none() || group_exists(tx, &group.id.0.to_string())? {
            continue;
        }
        // Adopt unconditionally — even a group WE tombstoned. The
        // merged-tree materialisation pass at the end of the ingest
        // (`materialize_group_tombstones`) is the single decider of a
        // tombstoned group's fate: it re-deletes this group right back if
        // it has no live descendant, or keeps it (scrubbing the tombstone)
        // if content survives under it. Deciding there — from the converged
        // tree rather than from transient ingest-time emptiness here —
        // is what makes cross-peer group delete converge.
        tx.execute(
            "INSERT INTO \"group\" (\
                uuid, parent_uuid, name, icon_index, icon_custom_uuid, notes, \
                created_at, modified_at, expires_at, is_recycle_bin, sort_order, \
                location_changed_at\
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 0, ?10, ?11)",
            params![
                group.id.0.to_string(),
                parent.map(|p| p.to_string()),
                group.name,
                i64::from(group.icon_id),
                group.custom_icon_uuid.map(|u| u.to_string()),
                group.notes,
                dt_to_ms(group.times.creation_time),
                dt_to_ms(group.times.last_modification_time),
                expiry_ms(&group.times),
                i64::from(*sort_order),
                group.times.location_changed.map(|d| d.timestamp_millis()),
            ],
        )?;
        facets::write_group_facets(tx, &group.id.0.to_string(), &GroupFacets::from_group(group))?;
        outcome.groups_added.push(group.id.0);
    }

    // Pass 2: metadata LWW for every group (incl. root — its name is in the
    // digest), plus re-parent LWW for non-root groups (now that every group
    // exists, a winning parent always resolves locally).
    for (group, parent, _) in &flat {
        reconcile_group_metadata(tx, group, outcome)?;
        if let Some(peer_parent) = parent {
            reconcile_group_location(tx, group, *peer_parent, outcome)?;
        }
    }

    // The symmetric move-LWW above can leave a cyclic parent map (concurrent
    // mutual moves); break it deterministically so both replicas land the
    // same acyclic tree. `peer.root.id` == the local root: `Engine::ingest_peer`
    // refuses a peer of a different vault before this runs.
    break_group_cycles(tx, peer.root.id.0, outcome)?;
    // Each side's tree fits a vault file, but the merged one can nest deeper:
    // a group one side moved deep, under which the other built a chain.
    reroot_past_max_depth(tx, peer.root.id.0, outcome)?;
    Ok(())
}

/// Metadata LWW for one group present on both sides (Phase 5d). Adopts the
/// peer's name / notes / icon iff the peer's metadata generation wins a
/// **total order** over `(floored modified_at, name, notes, icon_id,
/// custom_icon)` — `modified_at` is the LWW signal (bumped by every
/// `update_group`); the rest are a deterministic, replica-symmetric tiebreak
/// for same-second edits (without it concurrent same-second renames would
/// each keep their own name forever — the group twin of the entry
/// same-second race). The peer's `modified_at` is adopted VERBATIM so the
/// same generation can't carry different stamps across replicas. Never
/// touches `parent_uuid` (that's `reconcile_group_location`'s job) or
/// `is_recycle_bin`.
///
/// The group's expiry follows the rule the content facets follow. It has to
/// come with `modified_at` from every copy: a replica that took an edit's time
/// but not its expiry would hold two expiries for one edit, and the tie could
/// undo it where it was made. An entry's is taken only from the vault's own
/// file, when its history shows the file was edited from ours
/// ([`edited_from_ours`]); a group has no history, so here the later edit wins,
/// even one made without having seen our expiry.
fn reconcile_group_metadata(
    tx: &Connection,
    peer_group: &Group,
    outcome: &mut IngestPeerOutcome,
) -> Result<(), EngineError> {
    let uuid_str = peer_group.id.0.to_string();
    // No-op if the group isn't local. (The root-metadata call passes
    // `peer.root` unconditionally; that is always the local root, since
    // `Engine::ingest_peer` refuses a peer whose root id differs.)
    let Some((local_name, local_notes, local_icon, local_custom, local_mod)): Option<(
        String,
        String,
        i64,
        Option<String>,
        i64,
    )> = tx
        .query_row(
            "SELECT name, notes, icon_index, icon_custom_uuid, modified_at \
             FROM \"group\" WHERE uuid = ?1",
            params![uuid_str],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .optional()?
    else {
        return Ok(());
    };

    let peer_mod = dt_to_ms(peer_group.times.last_modification_time);
    let peer_mod_floored = peer_mod - peer_mod.rem_euclid(1000);
    let local_mod_floored = local_mod - local_mod.rem_euclid(1000);
    let peer_custom = peer_group.custom_icon_uuid.map(|u| u.to_string());
    let local_tuple = (
        local_mod_floored,
        local_name,
        local_notes,
        local_icon,
        local_custom,
    );
    let peer_tuple = (
        peer_mod_floored,
        peer_group.name.clone(),
        peer_group.notes.clone(),
        i64::from(peer_group.icon_id),
        peer_custom.clone(),
    );
    let mut updated = false;
    if peer_tuple > local_tuple {
        tx.execute(
            "UPDATE \"group\" SET name = ?1, notes = ?2, icon_index = ?3, \
             icon_custom_uuid = ?4, modified_at = ?5 WHERE uuid = ?6",
            params![
                peer_group.name,
                peer_group.notes,
                i64::from(peer_group.icon_id),
                peer_custom,
                peer_mod,
                uuid_str
            ],
        )?;
        updated = true;
    }

    let ours: Option<i64> = tx.query_row(
        "SELECT expires_at FROM \"group\" WHERE uuid = ?1",
        params![uuid_str],
        |r| r.get(0),
    )?;
    let theirs = expiry_ms(&peer_group.times);
    if facets::takes_peer_expiry(ours, theirs, local_mod, peer_mod)? {
        tx.execute(
            "UPDATE \"group\" SET expires_at = ?1 WHERE uuid = ?2",
            params![theirs, uuid_str],
        )?;
        updated = true;
    }

    // The facet bundle settles on the times from before this pass (see
    // `GroupFacets::settle`).
    let current = facets::read_group_facets(tx, &uuid_str)?;
    let settled = GroupFacets::settle(
        &current,
        &GroupFacets::from_group(peer_group),
        local_mod,
        peer_mod,
    )?;
    if settled != current {
        facets::write_group_facets(tx, &uuid_str, &settled)?;
        updated = true;
    }
    if updated {
        outcome.groups_updated.push(peer_group.id.0);
    }
    Ok(())
}

/// Re-parent LWW for one group present on both sides (Phase 5d group move).
/// Adopts the peer's `parent_uuid` iff the peer wins a total order over
/// `(floored location_changed, parent uuid)` — `location_changed` (a
/// dedicated move stamp, separate from metadata's `modified_at`, so a
/// concurrent rename and move don't clobber each other) is the LWW signal;
/// the parent uuid is the same-second tiebreak. The peer's
/// `location_changed` is adopted VERBATIM (Finding #8). `sort_order` is left
/// as-is — it isn't in the convergence digest.
///
/// The winning edge is applied **unconditionally** — even if it transiently
/// makes the mirror tree cyclic. That is deliberate and load-bearing for
/// convergence: the LWW *winner* per group is symmetric (it depends only on
/// the two candidate `(parent, loc)` values, not on which side is "local"),
/// so BOTH replicas compute the identical winning-edge set. A concurrent
/// *mutual* move (A→under B while B→under A) yields the same cyclic edge set
/// {A→B, B→A} on both — which [`break_group_cycles`] then resolves
/// identically at the end of the pass. (An earlier skip-on-cycle guard kept
/// the tree acyclic but, because the skip depended on application order,
/// left the two replicas in *different* acyclic trees — divergence. Applying
/// the symmetric winner + a deterministic break is what actually converges.)
/// `SQLite` has no FK cycle check on `parent_uuid`, and the projection only
/// ever reads committed state, so the transient mid-transaction cycle is
/// harmless.
fn reconcile_group_location(
    tx: &Connection,
    peer_group: &Group,
    peer_parent: Uuid,
    outcome: &mut IngestPeerOutcome,
) -> Result<(), EngineError> {
    let uuid_str = peer_group.id.0.to_string();
    let Some((local_parent, local_loc)): Option<(Option<String>, Option<i64>)> = tx
        .query_row(
            "SELECT parent_uuid, location_changed_at FROM \"group\" WHERE uuid = ?1",
            params![uuid_str],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?
    else {
        return Ok(());
    };

    let peer_loc = peer_group
        .times
        .location_changed
        .map(|t| floor_to_second(t).timestamp_millis());
    let local_loc_floored = local_loc.map(|ms| ms - ms.rem_euclid(1000));
    let peer_parent_str = peer_parent.to_string();
    let local_tuple = (local_loc_floored, local_parent);
    let peer_tuple = (peer_loc, Some(peer_parent_str.clone()));
    if peer_tuple <= local_tuple {
        return Ok(());
    }
    // Under the same parent already, the peer's newer stamp is still taken: a
    // later move here is stamped past the one it replaces, so it has to know
    // the newest.

    tx.execute(
        "UPDATE \"group\" SET parent_uuid = ?1, location_changed_at = ?2 WHERE uuid = ?3",
        params![peer_parent_str, peer_loc, uuid_str],
    )?;
    // `<PreviousParentGroup>` belongs to the move that won, as entries'
    // location triple does.
    facets::set_group_previous_parent(
        tx,
        &uuid_str,
        peer_group.previous_parent_group.map(|g| g.0),
    )?;
    outcome.groups_moved.push(peer_group.id.0);
    Ok(())
}

/// Break any cycle the symmetric group-move LWW produced, deterministically,
/// so both replicas resolve to the SAME acyclic tree (Phase 5d).
///
/// A concurrent mutual move leaves the winning-edge map cyclic (e.g.
/// `{X→Y, Y→X}`); both replicas reach the identical map, so re-rooting each
/// cycle's **smallest-uuid member** to the root group is a pure function of
/// that shared map → identical result → convergence. The re-rooted group
/// keeps its `location_changed` (the winning stamp), so its row stays
/// byte-identical across replicas.
///
/// Bounded by the group count: each pass breaks one cycle by re-rooting a
/// member, so a pass count beyond it means the parent map isn't the tree this
/// assumes (the root itself under a group), and the merge is refused rather
/// than spin. Groups are few, so the repeated scan is cheap.
fn break_group_cycles(
    tx: &Connection,
    root_uuid: Uuid,
    outcome: &mut IngestPeerOutcome,
) -> Result<(), EngineError> {
    let root_str = root_uuid.to_string();
    let group_count: i64 = tx.query_row("SELECT COUNT(*) FROM \"group\"", [], |r| r.get(0))?;
    for _ in 0..=group_count {
        // Load the parent map (non-root groups only).
        let parent_of: HashMap<String, String> = {
            let mut stmt = tx
                .prepare("SELECT uuid, parent_uuid FROM \"group\" WHERE parent_uuid IS NOT NULL")?;
            let rows =
                stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
            let mut m = HashMap::new();
            for row in rows {
                let (u, p) = row?;
                m.insert(u, p);
            }
            m
        };

        // Find one cycle: walk parents from each node; a node that revisits
        // a node already on its own path (without reaching root/None) is in
        // a cycle. Collect that cycle's members.
        let Some(cycle) = find_one_cycle(&parent_of) else {
            return Ok(()); // acyclic — done.
        };
        // Re-root the smallest-uuid member (deterministic + replica-symmetric).
        let victim = cycle
            .iter()
            .min()
            .expect("a cycle has at least one member")
            .clone();
        tx.execute(
            "UPDATE \"group\" SET parent_uuid = ?1 WHERE uuid = ?2",
            params![root_str, victim],
        )?;
        if let Ok(u) = Uuid::parse_str(&victim) {
            outcome.groups_moved.push(u);
        }
    }
    Err(EngineError::Projection(ProjectionError::SchemaInvariant(
        "group cycles outlast the group count: the root has a parent".into(),
    )))
}

/// Re-root every group the merged tree puts past
/// [`keepass_core::xml::MAX_GROUP_DEPTH`] levels (the root counting as the
/// first), so the vault still saves: keepass-core refuses to write a deeper
/// tree. Each group that would sit one level past the limit moves, with its
/// subtree, to the top level, and the walk carries on beneath it from
/// there, so a subtree still too tall re-roots again further down.
///
/// Like [`break_group_cycles`], whose acyclic tree this walks, it is a pure
/// function of the merged parent map, so both sides of a merge re-root the
/// same groups and land the same tree; and a re-rooted group keeps its
/// `location_changed`, the winning stamp. (Across three or more replicas,
/// whether a group ends at the top level can depend on the order the merges
/// run in; every order still converges and loses nothing.) keepass-merge's
/// move pass instead skips a move that would nest too deep, keeping the
/// local position; that depends on which side is local, so here it would
/// leave the replicas in different trees.
fn reroot_past_max_depth(
    tx: &Connection,
    root_uuid: Uuid,
    outcome: &mut IngestPeerOutcome,
) -> Result<(), EngineError> {
    const ROOT_LEVEL: usize = 1;
    const TOP_LEVEL: usize = ROOT_LEVEL + 1;
    let max_level = keepass_core::xml::MAX_GROUP_DEPTH as usize;
    let root_str = root_uuid.to_string();
    let mut children_of: HashMap<String, Vec<String>> = HashMap::new();
    {
        let mut stmt =
            tx.prepare("SELECT uuid, parent_uuid FROM \"group\" WHERE parent_uuid IS NOT NULL")?;
        let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
        for row in rows {
            let (uuid, parent) = row?;
            children_of.entry(parent).or_default().push(uuid);
        }
    }
    let mut pending: Vec<(String, usize)> = vec![(root_str.clone(), ROOT_LEVEL)];
    while let Some((group, level)) = pending.pop() {
        for child in children_of.remove(&group).unwrap_or_default() {
            let mut child_level = level + 1;
            if child_level > max_level {
                tx.execute(
                    "UPDATE \"group\" SET parent_uuid = ?1 WHERE uuid = ?2",
                    params![root_str, child],
                )?;
                if let Ok(u) = Uuid::parse_str(&child)
                    && !outcome.groups_moved.contains(&u)
                {
                    outcome.groups_moved.push(u);
                }
                child_level = TOP_LEVEL;
            }
            pending.push((child, child_level));
        }
    }
    Ok(())
}

/// Return the members of one cycle in `parent_of` (uuid → parent uuid), or
/// `None` if the map is acyclic. Walks parents from each node; reaching a
/// node with no parent entry (a root child) ends that walk, while revisiting
/// a node already on the current path means a cycle — the members are the
/// path from that node onward.
fn find_one_cycle(parent_of: &HashMap<String, String>) -> Option<Vec<String>> {
    for start in parent_of.keys() {
        let mut path: Vec<String> = Vec::new();
        let mut cur = start.clone();
        loop {
            if let Some(pos) = path.iter().position(|n| n == &cur) {
                return Some(path[pos..].to_vec());
            }
            path.push(cur.clone());
            match parent_of.get(&cur) {
                Some(parent) => cur = parent.clone(),
                None => break, // reached a root child — no cycle on this walk.
            }
        }
    }
    None
}

/// Location LWW for one shared entry (Phase 5d). Returns `true` if the local
/// entry was relocated to the peer's group.
///
/// The location facet of an entry is the triple `(location_changed,
/// group, previous_parent)` — and ALL THREE feed the convergence digest
/// (`PreviousParentGroup` since keepass-core #223), so all three must
/// converge, not just the group. We pick a winner by a **total order over
/// the whole triple**, identical on both replicas, and adopt the winner's
/// triple **verbatim**:
///
/// 1. floored `location_changed` (the real LWW signal; `None` = −∞, so any
///    real move beats a never-moved side);
/// 2. on a tie, the destination group uuid (the same-second-move tiebreak —
///    concurrent moves floored equal have no temporal winner);
/// 3. on a further tie, the `previous_parent` uuid (purely to converge the
///    digest's prev facet when two sides reached the same group at the same
///    second from different sources — `None` sorts smallest).
///
/// The peer wins iff its triple is strictly greater. Because the comparison
/// is over the same two stable triples on both sides, A-vs-B and B-vs-A pick
/// the same winner → every location field converges. Adopting the peer's
/// prev verbatim (not recomputing our own) is the Finding-#8 "adopt, don't
/// re-derive" lesson extended across the triple. `is_recycled` is recomputed
/// from the destination's bin-subtree membership, mirroring
/// `mutations::move_entry`, so a synced move into/out of the bin keeps the
/// flag honest.
///
/// Crucially this does NOT early-return on equal groups: a move that lands
/// in the same group the peer already holds can still differ in prev / stamp
/// (a self-move, or a move back to a shared group from different sources),
/// and that difference is digest-visible.
///
/// A no-op when the peer's group doesn't exist locally yet (peer-only group
/// adoption is the next 5d slice — the move lands once the group arrives),
/// the entry isn't in the local mirror, or our triple already wins/ties.
fn reconcile_entry_location(
    tx: &Connection,
    uuid: Uuid,
    peer_entry: &Entry,
    peer_parent: GroupId,
) -> Result<bool, EngineError> {
    let uuid_str = uuid.to_string();
    let Some((local_group_str, local_prev, local_loc_ms)) = tx
        .query_row(
            "SELECT group_uuid, previous_parent_uuid, location_changed_at \
             FROM entry WHERE uuid = ?1",
            params![uuid_str],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, Option<String>>(1)?,
                    r.get::<_, Option<i64>>(2)?,
                ))
            },
        )
        .optional()?
    else {
        return Ok(false);
    };

    // Build the comparable triple for each side. `None` location sorts below
    // any real stamp; `None` prev sorts below any uuid — so the ordering is
    // total and replica-symmetric.
    let peer_loc = peer_entry
        .times
        .location_changed
        .map(|t| floor_to_second(t).timestamp_millis());
    let local_loc = local_loc_ms.map(|ms| ms - ms.rem_euclid(1000));
    let peer_group_str = peer_parent.0.to_string();
    let peer_prev = peer_entry.previous_parent_group.map(|g| g.0.to_string());
    let local_triple = (local_loc, local_group_str, local_prev.clone());
    let peer_triple = (peer_loc, peer_group_str.clone(), peer_prev.clone());
    if peer_triple <= local_triple {
        return Ok(false);
    }

    // The destination must exist locally; otherwise defer to group adoption.
    if !group_exists(tx, &peer_group_str)? {
        return Ok(false);
    }

    let dest_in_bin = crate::mutations::group_in_bin_subtree(tx, &peer_group_str)?;
    tx.execute(
        "UPDATE entry SET previous_parent_uuid = ?1, group_uuid = ?2, \
         is_recycled = ?3, location_changed_at = ?4 WHERE uuid = ?5",
        params![
            peer_prev,
            peer_group_str,
            i64::from(dest_in_bin),
            peer_loc,
            uuid_str
        ],
    )?;
    Ok(true)
}

/// Does `entry` carry a history-tombstone `custom_data` record? The cheap
/// pre-check that lets the per-entry history reconcile skip the clone +
/// rewrite for the overwhelmingly common no-tombstone entry.
fn has_history_tombstone(entry: &Entry) -> bool {
    entry
        .custom_data
        .iter()
        .any(|c| c.key == keepass_merge::TOMBSTONE_CUSTOM_DATA_KEY)
}

/// Does `entry` carry a `keys.history_tombstones.v1` list that doesn't parse?
fn has_unreadable_tombstones(entry: &Entry) -> bool {
    keepass_merge::parse_tombstones(&entry.custom_data).is_err()
}

/// Take `entry`'s history tombstone list off it if it doesn't parse.
fn drop_unreadable_tombstones(entry: &mut Entry) {
    if has_unreadable_tombstones(entry) {
        entry
            .custom_data
            .retain(|c| c.key != keepass_merge::TOMBSTONE_CUSTOM_DATA_KEY);
    }
}

/// `vault` with every history tombstone list that doesn't parse left out of
/// its entry, borrowed if there is none. A list that can't be read names no
/// deletion, so the merge goes by the other side's; `keepass_merge` reads one
/// the same way. A version the list recorded as deleted can come back from a
/// copy that still has it, which loses nothing; holding the entry back
/// instead would keep every edit to it from every other copy.
///
/// Only damage should do this. A list of a new shape takes a new key
/// ([`keepass_merge::TOMBSTONE_CUSTOM_DATA_KEY`] ends in its version), or a
/// build that can't read it would drop it here.
fn without_unreadable_tombstones(vault: Cow<'_, Vault>) -> Cow<'_, Vault> {
    fn drop_from(group: &mut Group) {
        group
            .entries
            .iter_mut()
            .for_each(drop_unreadable_tombstones);
        group.groups.iter_mut().for_each(drop_from);
    }
    let damaged = collect_entries(&vault.root)
        .into_iter()
        .any(has_unreadable_tombstones);
    if !damaged {
        return vault;
    }
    let mut vault = vault.into_owned();
    drop_from(&mut vault.root);
    Cow::Owned(vault)
}

/// Reconcile history-snapshot deletions for an entry held in conflict — the
/// non-additive twin of [`fold_entry_history_into_mirror`], for the one case
/// where folding the peer's snapshots in would be wrong (see the history pass
/// in [`ingest_peer`]): the scrubs and quota trims still propagate, the peer's
/// lineage stays out.
///
/// `base` is local's entry (a held conflict leaves the mirror's history equal
/// to local's); `other` is the peer's, and contributes only the deletions of
/// versions local's history holds. Its other tombstones wait for the clash to
/// be resolved: a tombstone also says that this copy of the entry knew the
/// version ([`knows_version`]), and while the clash is held nobody here has
/// seen what the peer knew. Taking them could let an earlier resolution settle
/// a clash with a version its maker never saw.
///
/// Persists by rewriting the entry's `entry_history` rows and its tombstone
/// `entry_custom_data` item. The live `entry` row is never touched, so this is
/// safe regardless of the surrounding classify verdict.
///
/// `base_binaries` is the pool `base.history` references (for the content hash);
/// `base_bin_refs` is that same pool as byte slices (to re-seal the rewritten
/// snapshots), matching whatever pool the verdict arm wrote with.
///
/// Returns `true` iff the local side changed (so the caller records it and the
/// reconcile drives a save); `false` is the converged steady state.
fn reconcile_entry_history_tombstones(
    tx: &Connection,
    base: &Entry,
    other: &Entry,
    base_binaries: &[Binary],
    session_key: &SessionKey,
    base_bin_refs: &[&[u8]],
) -> Result<bool, EngineError> {
    let deleted = keepass_merge::parse_tombstones(&other.custom_data)
        .map_err(|_| EngineError::HistoryTombstonesUnreadable)?;
    // The common case: nothing to look for, so nothing to hash.
    if deleted.is_empty() {
        return Ok(false);
    }
    let mut merged = base.clone();
    let mut changed = false;
    for record in &base.history {
        let id = identify(record, base_binaries)?;
        for tombstone in &deleted {
            if HistoryVersionId::from_tombstone(tombstone) != id {
                continue;
            }
            keepass_merge::add_history_tombstone(
                &mut merged,
                record,
                base_binaries,
                tombstone.reason,
                tombstone.by,
                tombstone.at,
            )
            .map_err(|_| EngineError::HistoryTombstonesUnreadable)?;
            changed = true;
        }
    }
    if changed {
        persist_entry_history(tx, &merged, session_key, base_bin_refs)?;
    }
    Ok(changed)
}

/// Drop `owner`'s conflict row for an entry its copy no longer clashes on.
///
/// Not the vault file's: once a save has written the mirror's version over
/// the file's, the row holds the only copy of the other version, and the
/// file's copy agrees because this mirror wrote it, not because anyone chose.
/// [`drop_rows_chosen_over`] looks for a choice, and the sweep after the
/// ingest ([`crate::reconcile::reconcile_all_conflict_rows`]) goes by whether
/// the two versions still clash given the histories as they now are.
fn drop_settled_row(tx: &Connection, owner: Owner<'_>, uuid: Uuid) -> Result<(), EngineError> {
    match owner {
        Owner::File => Ok(()),
        Owner::Peer(_) => conflict_rows::drop_conflict_rows_for_owner(tx, owner.id(), uuid),
    }
}

/// Drop the versions held from the vault's file that its copy, `theirs`,
/// shows someone chose over ([`file_settles`]).
///
/// Only once that copy's history has been folded into the mirror: where it is
/// left for the other side ([`HistoryFold::LeftForPeer`]) the next save goes
/// over it, and the row is what keeps the version.
fn drop_rows_chosen_over(
    tx: &Connection,
    ours: ResolutionSide<'_>,
    theirs: ResolutionSide<'_>,
    session_key: &SessionKey,
) -> Result<(), EngineError> {
    let uuid = theirs.entry.id.0;
    for id in conflict_rows::conflict_owners_for(tx, uuid)? {
        if !Owner::is_file_id(&id) {
            continue;
        }
        if let Some((_, held)) = HeldVersion::read(tx, &id, uuid, session_key)?
            && file_settles(&held, ours, theirs)?
        {
            conflict_rows::drop_conflict_rows_for_owner(tx, &id, uuid)?;
        }
    }
    Ok(())
}

/// The version a conflict row holds.
struct HeldVersion {
    entry: Entry,
    binaries: Vec<Binary>,
    id: HistoryVersionId,
}

impl HeldVersion {
    fn read(
        tx: &Connection,
        owner: &str,
        uuid: Uuid,
        session_key: &SessionKey,
    ) -> Result<Option<(conflict_rows::ParkedRow, Self)>, EngineError> {
        let Some(row) = conflict_rows::read_peer_row(tx, owner, uuid)? else {
            return Ok(None);
        };
        let mut binaries = Vec::new();
        let entry = conflict_rows::reconstruct_peer_entry(tx, &row, session_key, &mut binaries)?;
        Ok(Some((row, Self::new(entry, binaries)?)))
    }

    fn new(entry: Entry, binaries: Vec<Binary>) -> Result<Self, EngineError> {
        let id = identify(&entry, &binaries)?;
        Ok(Self {
            entry,
            binaries,
            id,
        })
    }

    /// Is `version` this one, its icon included? A version's id leaves the
    /// icon out.
    fn is(&self, version: &Entry, binaries: &[Binary]) -> Result<bool, EngineError> {
        Ok(version.custom_icon_uuid == self.entry.custom_icon_uuid
            && identify(version, binaries)? == self.id)
    }
}

/// Does the vault file's copy, `theirs`, show that someone chose over the
/// version held from it?
///
/// It does with that version in its history. Asked of the file's copy itself,
/// as the mirror's may be trimmed of it at once by a low history cap. Two
/// versions that differ in their icon alone are one version to a history, so
/// there it takes a resolution the mirror doesn't have, no older than the held
/// version, as in [`resolution_winner`].
fn file_settles(
    held: &HeldVersion,
    ours: ResolutionSide<'_>,
    theirs: ResolutionSide<'_>,
) -> Result<bool, EngineError> {
    for record in &theirs.entry.history {
        if held.is(record, theirs.binaries)? {
            return Ok(true);
        }
    }
    let icon_only = same_content(
        (&held.entry, &held.binaries),
        (theirs.entry, theirs.binaries),
    );
    let set_at = held.entry.times.last_modification_time;
    Ok(icon_only
        && theirs.resolved_at > ours.resolved_at
        && set_at.map(floor_to_second) <= theirs.resolved_at)
}

/// Keep the version the vault file's conflict row holds, when the file now
/// brings another that clashes too, under an owner of its own
/// ([`Owner::set_aside`]): the row may hold the only copy (see
/// [`drop_settled_row`]). Not if either of `copies`, the file's and the
/// mirror's, is that version or has it in its history, or it is set aside
/// already.
fn set_aside_unseen_version(
    tx: &Connection,
    copies: [(&Entry, &[Binary]); 2],
    session_key: &SessionKey,
) -> Result<(), EngineError> {
    let uuid = copies[0].0.id.0;
    let Some((row, held)) = HeldVersion::read(tx, Owner::File.id(), uuid, session_key)? else {
        return Ok(());
    };
    for (copy, binaries) in copies {
        for version in std::iter::once(copy).chain(&copy.history) {
            if held.is(version, binaries)? {
                return Ok(());
            }
        }
    }
    for id in conflict_rows::conflict_owners_for(tx, uuid)? {
        if Owner::is_set_aside_id(&id)
            && let Some((_, kept)) = HeldVersion::read(tx, &id, uuid, session_key)?
            && held.is(&kept.entry, &kept.binaries)?
        {
            return Ok(());
        }
    }
    conflict_rows::change_owner(tx, &row, &Owner::set_aside())
}

/// The parts of an entry two versions can differ in, for [`differing_parts`].
#[derive(Debug, PartialEq, Eq, Hash)]
pub(crate) enum EntryPart {
    Title,
    UserName,
    Password,
    Url,
    Notes,
    Tags,
    Icon,
    Field(String),
    Attachment(String),
}

/// What `a` and `b` differ in.
fn differing_parts(a: (&Entry, &[Binary]), b: (&Entry, &[Binary])) -> HashSet<EntryPart> {
    fn fields(e: &Entry) -> HashMap<&str, (&str, bool)> {
        e.custom_fields
            .iter()
            .map(|f| (f.key.as_str(), (f.value.as_str(), f.protected)))
            .collect()
    }
    fn attachments<'e>((e, pool): (&'e Entry, &'e [Binary])) -> HashMap<&'e str, Option<&'e [u8]>> {
        let bytes = |id: u32| pool.get(id as usize).map(|b| b.data.as_slice());
        e.attachments
            .iter()
            .map(|a| (a.name.as_str(), bytes(a.ref_id)))
            .collect()
    }
    fn tags(e: &Entry) -> HashSet<&str> {
        e.tags.iter().map(String::as_str).collect()
    }
    let (x, y) = (a.0, b.0);
    let mut parts: HashSet<_> = [
        (EntryPart::Title, x.title != y.title),
        (EntryPart::UserName, x.username != y.username),
        (EntryPart::Password, x.password != y.password),
        (EntryPart::Url, x.url != y.url),
        (EntryPart::Notes, x.notes != y.notes),
        (EntryPart::Tags, tags(x) != tags(y)),
        (EntryPart::Icon, x.custom_icon_uuid != y.custom_icon_uuid),
    ]
    .into_iter()
    .filter_map(|(part, differs)| differs.then_some(part))
    .collect();
    let (xs, ys) = (fields(x), fields(y));
    parts.extend(
        xs.keys()
            .chain(ys.keys())
            .filter(|k| xs.get(*k) != ys.get(*k))
            .map(|k| EntryPart::Field((*k).to_owned())),
    );
    let (xs, ys) = (attachments(a), attachments(b));
    parts.extend(
        xs.keys()
            .chain(ys.keys())
            .filter(|k| xs.get(*k) != ys.get(*k))
            .map(|k| EntryPart::Attachment((*k).to_owned())),
    );
    parts
}

/// What [`since_shared`] finds.
struct SinceShared<'a> {
    /// The versions local has had since the last one the two share.
    since: Vec<&'a Entry>,
    /// That one as local and as the held version has it, if both histories
    /// still do. The two can differ in what no merge compares.
    shared: Option<(&'a Entry, &'a Entry)>,
}

/// How far `local` has come since the last version it shares with `held`.
fn since_shared<'a>(
    local: (&'a Entry, &[Binary]),
    held: (&'a Entry, &[Binary]),
) -> Result<SinceShared<'a>, EngineError> {
    let mut known = HashMap::new();
    for version in held.0.history.iter().chain([held.0]) {
        known.insert(identify(version, held.1)?.as_str().to_owned(), version);
    }
    // Older ones that only `held` has lost, to a cap say, are no change made
    // since.
    let mut since = Vec::new();
    for version in local.0.history.iter().rev() {
        if let Some(theirs) = known.get(identify(version, local.1)?.as_str()) {
            let shared = Some((version, *theirs));
            return Ok(SinceShared { since, shared });
        }
        since.push(version);
    }
    Ok(SinceShared {
        since,
        shared: None,
    })
}

/// The parts in which landing `merged`, the clean merge of `local` and `held`,
/// would replace a value put back since the two versions parted.
///
/// To the merge, a value changed and then put back was never changed, so the
/// held version's wins. It is the later choice all the same. It shows as a
/// part the merge changes that differs in a version `local` has had since the
/// last one the two share. Not if `held` was given its own value later still:
/// that is then the later choice, as where the putting back was over before
/// the two clashed on something else. Tags aren't among them: they merge one
/// by one.
pub(crate) fn parts_put_back(
    local: (&Entry, &[Binary]),
    held: (&Entry, &[Binary]),
    merged: (&Entry, &[Binary]),
) -> Result<HashSet<EntryPart>, EngineError> {
    let since = since_shared(local, held)?.since;
    let ours = part_changes(local, since);
    let theirs = part_changes(held, held.0.history.iter().rev());
    let mut parts = differing_parts(local, merged);
    parts.retain(|part| {
        *part != EntryPart::Tags
            && ours
                .get(part)
                .is_some_and(|put_back| theirs.get(part).is_none_or(|set| put_back >= set))
    });
    Ok(parts)
}

/// When `live` was last given its value in each part that differs in one of
/// its `earlier` versions, newest first.
fn part_changes<'a>(
    live: (&'a Entry, &[Binary]),
    earlier: impl IntoIterator<Item = &'a Entry>,
) -> HashMap<EntryPart, Option<DateTime<Utc>>> {
    let modified = |e: &Entry| e.times.last_modification_time.map(floor_to_second);
    let mut changes = HashMap::new();
    let mut newer = live.0;
    for version in earlier {
        for part in differing_parts(live, (version, live.1)) {
            changes.entry(part).or_insert(modified(newer));
        }
        newer = version;
    }
    changes
}

/// Give `entry` the values `from` has in `parts`. `entry`'s attachment pool
/// must begin with `from`'s, as a merge into `from`'s vault leaves it.
pub(crate) fn restore_parts(entry: &mut Entry, from: &Entry, parts: &HashSet<EntryPart>) {
    for part in parts {
        match part {
            EntryPart::Title => entry.title.clone_from(&from.title),
            EntryPart::UserName => entry.username.clone_from(&from.username),
            EntryPart::Password => entry.password.clone_from(&from.password),
            EntryPart::Url => entry.url.clone_from(&from.url),
            EntryPart::Notes => entry.notes.clone_from(&from.notes),
            EntryPart::Tags => entry.tags.clone_from(&from.tags),
            EntryPart::Icon => entry.custom_icon_uuid = from.custom_icon_uuid,
            EntryPart::Field(key) => {
                entry.custom_fields.retain(|f| f.key != *key);
                let ours = from.custom_fields.iter().filter(|f| f.key == *key);
                entry.custom_fields.extend(ours.cloned());
            }
            EntryPart::Attachment(name) => {
                entry.attachments.retain(|a| a.name != *name);
                let ours = from.attachments.iter().filter(|a| a.name == *name);
                entry.attachments.extend(ours.cloned());
            }
        }
    }
}

/// `entry` with the versions before `held`, another version of it, in its
/// history. `binaries` is `entry`'s pool, and takes in what it lacks of
/// `held_binaries`. As in a merge, a tombstone list that doesn't parse is left
/// out ([`without_unreadable_tombstones`]).
pub(crate) fn with_history_of(
    entry: &Entry,
    binaries: &mut Vec<Binary>,
    held: &Entry,
    held_binaries: &[Binary],
) -> Result<Entry, EngineError> {
    let (mut entry, mut held) = (entry.clone(), held.clone());
    drop_unreadable_tombstones(&mut entry);
    drop_unreadable_tombstones(&mut held);
    keepass_merge::fold_entry_history(&mut entry, &held, binaries, held_binaries)
        .map_err(|e| EngineError::Serialise(format!("fold_entry_history: {e}")))?;
    Ok(entry)
}

/// [`with_history_of`] `held`, a version not chosen, and `held` itself. It
/// goes last, as a resolution puts the version it replaces.
pub(crate) fn keep_in_history(
    entry: &Entry,
    binaries: &mut Vec<Binary>,
    held: &Entry,
    held_binaries: &[Binary],
) -> Result<Entry, EngineError> {
    let mut entry = with_history_of(entry, binaries, held, held_binaries)?;
    let mut held = held.clone();
    drop_unreadable_tombstones(&mut held);
    held.history.clear();
    if !knows_version(&entry, binaries, &identify(&held, held_binaries)?)? {
        rebind_attachments(&mut held, held_binaries, binaries)?;
        entry.history.push(held);
    }
    Ok(entry)
}

/// Drop the last version in `entry`'s history if the live one is no different.
/// A merge archives local's version there, which a value restored can make live
/// again. An older one like it stays: it may be the version both sides started
/// from.
pub(crate) fn drop_archived_copy_of_live(
    entry: &mut Entry,
    binaries: &[Binary],
) -> Result<(), EngineError> {
    let Some(last) = entry.history.last() else {
        return Ok(());
    };
    if last.custom_icon_uuid == entry.custom_icon_uuid
        && identify(last, binaries)? == identify(entry, binaries)?
    {
        entry.history.pop();
    }
    Ok(())
}

/// Point `entry`'s attachments, which index `from`, at `pool`, adding what it
/// lacks. One that indexes nothing is dropped, as a merge does.
pub(crate) fn rebind_attachments(
    entry: &mut Entry,
    from: &[Binary],
    pool: &mut Vec<Binary>,
) -> Result<(), EngineError> {
    let mut rebound = Vec::with_capacity(entry.attachments.len());
    for mut attachment in std::mem::take(&mut entry.attachments) {
        let Some(binary) = from.get(attachment.ref_id as usize) else {
            continue;
        };
        let index = pool.iter().position(|b| b == binary).unwrap_or_else(|| {
            pool.push(binary.clone());
            pool.len() - 1
        });
        attachment.ref_id = u32::try_from(index)
            .map_err(|_| EngineError::Serialise("attachment pool index over u32".into()))?;
        rebound.push(attachment);
    }
    entry.attachments = rebound;
    Ok(())
}

/// Converge one shared entry's facet bundle once its fields have settled.
///
/// The bundle (`AutoType`, colours, `OverrideURL`, unknown XML, ...) is left out
/// of keepass-merge's field merge: it has no conflict UI, and a facet
/// difference must never park a conflict. [`EntryFacets::settle`] decides it
/// on each side's modification time from BEFORE the verdict arm ran (an
/// auto-merge restamps local's), against the bundle the arm left in the
/// mirror.
///
/// Returns whether the mirror's bundle changed.
fn adopt_later_entry_facets(
    tx: &Connection,
    local: &Entry,
    peer: &Entry,
) -> Result<bool, EngineError> {
    let uuid_str = local.id.0.to_string();
    let current = facets::read_entry_facets(tx, &uuid_str)?;
    let settled = EntryFacets::settle(
        &current,
        &EntryFacets::from_entry(peer),
        dt_to_ms(local.times.last_modification_time),
        dt_to_ms(peer.times.last_modification_time),
    )?;
    if settled == current {
        return Ok(false);
    }
    facets::write_entry_facets(tx, &uuid_str, &settled)?;
    Ok(true)
}

/// Was the vault file's copy of an entry edited from the version the mirror
/// holds? It was if the file's history has that version: whoever wrote the file
/// had it, so what the copy says otherwise is their change.
///
/// Not having it proves nothing, so the mirror's stands: this device may have
/// changed the entry since, or another device sharing the file may have written
/// its own version over ours without taking what this one holds.
fn edited_from_ours(local: &Entry, file: &Entry) -> bool {
    let version = |e: &Entry| {
        let modified = facets::whole_seconds(dt_to_ms(e.times.last_modification_time));
        let expiry = expiry_ms(&e.times).map(facets::whole_seconds);
        (modified, expiry, e.icon_id)
    };
    file.history.iter().any(|v| version(v) == version(local))
}

/// Take from the vault's own file what the field merge doesn't compare and no
/// conflict can show: the expiry, the built-in icon, the content facets and
/// the `<CustomData>`, a value cleared there included. A save rebuilds the
/// file from the mirror, so whatever is left behind here is wiped by the next.
///
/// Only where [`edited_from_ours`]. `local` is the mirror's entry from
/// before this pass. Returns whether anything changed.
fn take_uncompared_from_file(
    tx: &Connection,
    local: &Entry,
    file: &Entry,
) -> Result<bool, EngineError> {
    let uuid_str = file.id.0.to_string();
    let mut changed = false;

    let columns = |e: &Entry| (expiry_ms(&e.times).map(facets::whole_seconds), e.icon_id);
    if columns(local) != columns(file) {
        tx.execute(
            "UPDATE entry SET expires_at = ?1, icon_index = ?2 WHERE uuid = ?3",
            params![expiry_ms(&file.times), i64::from(file.icon_id), uuid_str],
        )?;
        changed = true;
    }

    let current = facets::read_entry_facets(tx, &uuid_str)?;
    let taken = current.with_content_of(&EntryFacets::from_entry(file));
    if taken != current {
        facets::write_entry_facets(tx, &uuid_str, &taken)?;
        changed = true;
    }

    let (ours, theirs) = (uncompared_custom_data(local), uncompared_custom_data(file));
    if ours != theirs {
        for key in ours.keys().filter(|key| !theirs.contains_key(*key)) {
            tx.execute(
                "DELETE FROM entry_custom_data WHERE entry_uuid = ?1 AND key = ?2",
                params![uuid_str, key],
            )?;
        }
        for (key, (value, modified)) in &theirs {
            tx.execute(
                "INSERT OR REPLACE INTO entry_custom_data \
                 (entry_uuid, key, value, last_modified_at) VALUES (?1, ?2, ?3, ?4)",
                params![uuid_str, key, value, modified],
            )?;
        }
        changed = true;
    }
    Ok(changed)
}

/// Is this `<CustomData>` item any but the lists keepass-merge keeps there,
/// which are its to merge?
fn is_uncompared(item: &CustomDataItem) -> bool {
    const MERGED: [&str; 3] = [
        keepass_merge::TOMBSTONE_CUSTOM_DATA_KEY,
        keepass_merge::ATTACHMENT_TOMBSTONE_CUSTOM_DATA_KEY,
        keepass_merge::TAG_STATE_CUSTOM_DATA_KEY,
    ];
    !MERGED.contains(&item.key.as_str())
}

/// Settle what `landed`, a merge of `local` with `held`, has of what
/// [`take_uncompared_from_file`] takes, each setting apart (see
/// [`Versions::source`]).
pub(crate) fn settle_uncompared(
    landed: &mut Entry,
    local: (&Entry, &[Binary]),
    held: (&Entry, &[Binary]),
) -> Result<(), EngineError> {
    let modified = |e: &Entry| e.times.last_modification_time.map(floor_to_second);
    let versions = Versions {
        ours: local.0,
        held: held.0,
        parted: since_shared(local, held)?,
        held_is_later: modified(local.0) < modified(held.0),
        unset: &Entry::empty(landed.id),
    };
    if let Some(from) = versions.source(|e| e.icon_id) {
        landed.icon_id = from.icon_id;
    }
    if let Some(from) = versions.source(|e| expiry_ms(&e.times).map(facets::whole_seconds)) {
        landed.times.expires = from.times.expires;
        landed.times.expiry_time = from.times.expiry_time;
    }
    let content = |e: &Entry| EntryFacets::default().with_content_of(&EntryFacets::from_entry(e));
    if let Some(from) = versions.source(content) {
        EntryFacets::from_entry(landed)
            .with_content_of(&content(from))
            .apply_to(landed)
            .map_err(EngineError::Serialise)?;
    }
    if let Some(from) = versions.source(uncompared_custom_data) {
        landed.custom_data.retain(|item| !is_uncompared(item));
        let items = from.custom_data.iter().filter(|item| is_uncompared(item));
        landed.custom_data.extend(items.cloned());
    }
    Ok(())
}

/// Two versions of an entry since they parted, for [`settle_uncompared`].
struct Versions<'a> {
    ours: &'a Entry,
    held: &'a Entry,
    parted: SinceShared<'a>,
    held_is_later: bool,
    /// An entry with nothing set.
    unset: &'a Entry,
}

impl<'a> Versions<'a> {
    /// The version whose `setting` stands: the one that changed it since the
    /// two parted. If both did, or no shared version says, ours stands unless
    /// the held one is later; then `None`, for what the merge gave. If neither
    /// did and they differ all the same, a merge once left it behind, so the
    /// one that has it set stands.
    fn source<T: PartialEq>(&self, setting: impl Fn(&'a Entry) -> T) -> Option<&'a Entry> {
        let ours = setting(self.ours);
        let (we_did, they_did) = match self.parted.shared {
            Some((our_copy, their_copy)) => (
                self.parted
                    .since
                    .iter()
                    .chain([&our_copy])
                    .any(|version| setting(version) != ours),
                setting(their_copy) != setting(self.held),
            ),
            None => (true, true),
        };
        if we_did && they_did {
            return (!self.held_is_later).then_some(self.ours);
        }
        let theirs = !we_did && (they_did || ours == setting(self.unset));
        Some(if theirs { self.held } else { self.ours })
    }
}

/// An entry's `<CustomData>` as key to value and modification time, but for
/// the lists that are keepass-merge's ([`is_uncompared`]).
fn uncompared_custom_data(entry: &Entry) -> BTreeMap<&str, (&str, Option<i64>)> {
    entry
        .custom_data
        .iter()
        .filter(|c| is_uncompared(c))
        .map(|c| {
            let modified = c
                .last_modified
                .map(|d| facets::whole_seconds(d.timestamp_millis()));
            (c.key.as_str(), (c.value.as_str(), modified))
        })
        .collect()
}

/// Bring the mirror's entry up to the later of the times `local` (as it was
/// before this pull) and `peer` give it. For an entry that now has all that
/// `peer`'s copy has. A verdict that found nothing to take from the peer (a
/// move, a change made and undone) leaves an older time in place, and one
/// that adopts the peer's version brings an older time with it when local's
/// was only moved since.
///
/// A later local change is stamped past the time it replaces
/// ([`stamp_over`](crate::util::sql::stamp_over)), so the mirror has to know
/// the newest. Otherwise deleting an entry that a peer with a fast clock had
/// moved would be stamped before that move, and the entry would come back.
///
/// Returns whether the time changed.
fn take_later_modified_time(
    tx: &Connection,
    local: &Entry,
    peer: &Entry,
) -> Result<bool, EngineError> {
    let latest = local
        .times
        .last_modification_time
        .max(peer.times.last_modification_time);
    let changed = tx.execute(
        "UPDATE entry SET modified_at = ?1 WHERE uuid = ?2 AND modified_at < ?1",
        params![dt_to_ms(latest), peer.id.0.to_string()],
    )?;
    Ok(changed > 0)
}

/// Is `verdict` an auto-merge whose result is exactly `local`, with no adopted
/// attachment change riding beside it? That is the shape of a peer that is
/// merely behind (local's one-sided edit "merges" to local itself). A merge
/// that differs from local in anything, the icon included, is not this.
fn merge_leaves_local_unchanged(verdict: &Classification, local: &Entry) -> bool {
    matches!(
        verdict,
        Classification::AutoMerged { merged, attachment_changes }
            if attachment_changes.is_empty() && **merged == *local
    )
}

/// Which history a verdict arm of [`ingest_peer`] left in the mirror for an
/// entry, and so how the history pass reconciles it.
enum HistoryBase {
    /// A held conflict: local's history,
    /// and the peer's lineage stays out: only its deletions of versions local
    /// holds are taken.
    Held,
    /// `InSync`: local's history, unchanged by the arm.
    Local,
    /// The peer is merely behind: local's history, folded only if the peer
    /// then still takes local's version (see [`peer_would_take`]).
    Ahead,
    /// Our side settled the clash. The peer has yet to pull that, and must
    /// decide it over the pair of copies we did, so nothing of the entry's
    /// content or history changes here. The next pull after it has folds.
    Untouched,
    /// Auto-merged: this entry (local's history plus, when the merge made a
    /// new version, local's pre-merge snapshot).
    AutoMerged(Box<Entry>),
    /// The conflict adopt-peer arm rebuilt the entry from the peer's copy:
    /// the peer's history, folded with local's.
    Peer,
}

/// What reconciling one entry's history did.
enum HistoryFold {
    Unchanged,
    Changed,
    /// Nothing written: the peer must first take our version, and folding now
    /// could stop it.
    LeftForPeer,
}

impl HistoryFold {
    fn changed(wrote: bool) -> Self {
        if wrote {
            Self::Changed
        } else {
            Self::Unchanged
        }
    }
}

/// What every history fold in one [`ingest_peer`] pass shares: the session key
/// the rewritten snapshots are sealed under, the converged history caps the
/// union is trimmed to, whether that trim tombstones what it drops, and the
/// instant that stamps any `quota_trim` tombstone it writes.
struct HistoryFoldContext<'a> {
    session_key: &'a SessionKey,
    max_items: i32,
    max_size: i64,
    /// Only a merge with another copy tombstones its trim. History tombstones
    /// are grow-only and every copy applies them whatever its own cap, so a
    /// trim to caps that are only this copy's (its merge with its own vault
    /// file) must stay local, like the edit-path trim.
    tombstone_trims: bool,
    now: DateTime<Utc>,
}

/// How far past the later of two contributing versions a merge both sides
/// contributed to is stamped: one tick of KDBX 4's whole-second time
/// resolution, so the merged version is strictly newer than either input.
const MERGED_VERSION_STEP_SECS: i64 = 1;

/// `merged` (an auto-merge result) stamped with the version it now is.
/// keepass-merge's auto-merge inherits local's timestamps unchanged; left
/// so, a merge that moves local to a new version (`moves_local`) dates the
/// new content to the version it replaced, and a time-based merge by another
/// client (which keeps the newer `LastModificationTime`) can prefer a stale
/// copy. So:
///
/// - only the peer is behind (`!moves_local`): local's time stays (a later
///   one of the peer's is taken by [`take_later_modified_time`]);
/// - the merge adopts the peer's version (same fields and tags): the peer's
///   time, so both replicas hold that version under the same time (local's
///   goes back on if it was later, by [`take_later_modified_time`]);
/// - both sides contributed: one step past the later of the two times —
///   newer than either input, and the same on both replicas (each computes
///   it from the same pair), so the pair converges instead of each stamping
///   its own merge. Saturates rather than overflow on a peer's extreme time.
fn with_advanced_mtime(mut merged: Entry, moves_local: bool, local: &Entry, peer: &Entry) -> Entry {
    if !moves_local {
        return merged;
    }
    let local_time = local.times.last_modification_time;
    let peer_time = peer.times.last_modification_time;
    merged.times.last_modification_time = if same_version(&merged, peer) {
        peer_time.or(local_time)
    } else {
        local_time.max(peer_time).map(|t| {
            t.checked_add_signed(chrono::TimeDelta::seconds(MERGED_VERSION_STEP_SECS))
                .unwrap_or(t)
        })
    };
    merged
}

/// `merged` (an auto-merge result, which carries local's history) with
/// local's pre-merge live state appended as a history snapshot — the version
/// the merge overwrites, history stripped (KDBX never nests history). Mirrors
/// the loser snapshot keepass-merge's own apply path records.
///
/// Skipped when the merge doesn't move local to a new version (`moves_local`:
/// no field or tag change, see [`same_version`], and no adopted attachment
/// change — those ride beside `merged`, which keeps local's attachments) —
/// and when either side's history already holds local's version (e.g. local
/// only changed the icon since the peer snapshotted it; see
/// [`live_snapshot_unless_recorded`]). The fold drops the snapshot if a
/// tombstone covers it.
fn with_pre_merge_snapshot(
    mut merged: Entry,
    moves_local: bool,
    (local, local_binaries): (&Entry, &[Binary]),
    (peer, peer_binaries): (&Entry, &[Binary]),
) -> Entry {
    if moves_local {
        merged.history.extend(live_snapshot_unless_recorded(
            (local, local_binaries),
            (peer, peer_binaries),
        ));
    }
    merged
}

/// `losing`'s live version as a history snapshot (its own history stripped:
/// KDBX never nests history), for a reconcile with the `other` side that
/// replaces that version. `None` when either side's history already holds it,
/// perhaps under another mtime (the fold dedups by `(second, content)`, so
/// that would land as a second copy of the same version), and when it is
/// `other`'s live version too (they differ only in the icon, which
/// [`same_content`] ignores): a record of the live version would read to
/// `classify` as an ancestor of it, and hide a genuine conflict with it.
fn live_snapshot_unless_recorded(
    (losing, losing_binaries): (&Entry, &[Binary]),
    (other, other_binaries): (&Entry, &[Binary]),
) -> Option<Entry> {
    let recorded = same_content((other, other_binaries), (losing, losing_binaries))
        || losing
            .history
            .iter()
            .any(|h| same_content((h, losing_binaries), (losing, losing_binaries)))
        || other
            .history
            .iter()
            .any(|h| same_content((h, other_binaries), (losing, losing_binaries)));
    (!recorded).then(|| {
        let mut snapshot = losing.clone();
        snapshot.history.clear();
        snapshot
    })
}

/// Are `a` and `b` the same *version* in what a history record's identity
/// covers for classify's ancestor search: standard fields, custom fields and
/// tags? (Attachments are the rest of that identity; see [`same_content`].)
/// The icon is deliberately excluded, as it is from version identity.
///
/// An auto-merge can leave all of these equal: `merged` is `local` itself when
/// only the peer is behind, and differs only in the icon when the peer set a
/// favicon. Snapshotting local then would record a copy of the LIVE version as
/// history; once that reached a peer, classify there would read this replica's
/// current version as an ancestor and silently drop a genuine conflict with it.
///
/// This mirrors the scope of keepass-merge's (crate-private) content hash, so
/// a facet added to that identity must be added here too.
fn same_version(a: &Entry, b: &Entry) -> bool {
    fn sorted_custom(e: &Entry) -> Vec<(&str, &str, bool)> {
        let mut fields: Vec<(&str, &str, bool)> = e
            .custom_fields
            .iter()
            .map(|f| (f.key.as_str(), f.value.as_str(), f.protected))
            .collect();
        fields.sort_unstable();
        fields
    }
    fn sorted_tags(e: &Entry) -> Vec<&str> {
        let mut tags: Vec<&str> = e.tags.iter().map(String::as_str).collect();
        tags.sort_unstable();
        tags
    }
    a.title == b.title
        && a.username == b.username
        && a.password == b.password
        && a.url == b.url
        && a.notes == b.notes
        && sorted_custom(a) == sorted_custom(b)
        && sorted_tags(a) == sorted_tags(b)
}

/// [`same_version`] plus equal attachments (name, bytes and protected flag,
/// each side dereferencing its own pool). Conservative: an entry carrying a
/// duplicate attachment name or a dangling `ref_id` compares unequal, which
/// only ever costs a skipped shortcut.
fn same_content(a: (&Entry, &[Binary]), b: (&Entry, &[Binary])) -> bool {
    fn sorted_attachments<'e>(
        e: &'e Entry,
        binaries: &'e [Binary],
    ) -> Option<Vec<(&'e str, &'e [u8], bool)>> {
        let mut atts = e
            .attachments
            .iter()
            .map(|att| {
                binaries
                    .get(att.ref_id as usize)
                    .map(|bin| (att.name.as_str(), bin.data.as_slice(), bin.protected))
            })
            .collect::<Option<Vec<_>>>()?;
        atts.sort_unstable();
        Some(atts)
    }
    same_version(a.0, b.0)
        && matches!(
            (sorted_attachments(a.0, a.1), sorted_attachments(b.0, b.1)),
            (Some(x), Some(y)) if x == y
        )
}

/// Lossless history fold for one shared entry: make the mirror's persisted
/// history the set-union of `base`'s and `other`'s (minus both sides'
/// `keys.history_tombstones.v1`), trimmed to the converged caps.
///
/// `base` is the entry whose history the verdict arm just persisted — local
/// (plus its pre-merge snapshot after an auto-merge), or the **peer** after the
/// conflict adopt-peer arm rebuilt the entry from the peer's resolved copy —
/// with the pool its history references and the pass's growable copy of that
/// pool. `other` is the opposite side with its pool. Basing on the wrong side
/// would clobber the just-persisted history with a stale one.
///
/// Delegates the union + tombstone CRDT to [`keepass_merge::fold_entry_history`]
/// (so this can't drift from the disk-merge apply path), then trims the union
/// by the save path's budget rule. In a merge with another copy, each dropped
/// record this copy held is tombstoned with reason `quota_trim`, so a third
/// copy that still holds it can't re-add it. A dropped record only the other
/// side offered gets no tombstone: this copy never held it, and the other side
/// drops it under the same merged cap when it merges with this copy. "This
/// copy held" means `base`'s history, the one the verdict arm just left in
/// the mirror. After the adopt-peer arm that is the peer's history, so a
/// dropped record that only this copy's overwritten version held is treated
/// like one only the other side offered: dropped, not tombstoned. Both
/// replicas trim the same union by the same converged caps, so they drop the
/// same records. A pass whose union the trim cuts back to exactly the history
/// and tombstone list the mirror already held (what a copy that is merely
/// behind offers) is no change and writes nothing. A merge with this copy's
/// own vault file trims without
/// tombstones (see [`HistoryFoldContext::tombstone_trims`]). That pass marks
/// nothing dirty, so the file keeps its longer history until this copy's next
/// save writes the trimmed one; until then each further external change to
/// the file re-adds and re-trims the same records. Nothing is lost and nothing
/// loops: the next save settles it.
///
/// The fold **grows** the pool copy to import the other side's history
/// attachment bytes, and the rewritten snapshots are sealed against the grown
/// pool so a folded record's attachment `ref_id`s stay valid. The copy is made
/// on first use; the converged steady state (identical histories, no
/// tombstones, within the caps) returns before touching it.
///
/// Persists by rewriting the entry's `entry_history` rows and its tombstone
/// `entry_custom_data` item — the live `entry` row is never touched — and only
/// when something changed. `Changed` iff it wrote (the caller records it so
/// the reconcile drives a save); `Unchanged` is the converged steady state.
/// With `other_must_take_base`, `LeftForPeer` when the result could stop
/// `other`'s side taking `base`'s version (see [`peer_would_take`]).
///
/// Known limitation (eventually-consistent): a tombstone matches a record by
/// its content hash, which for an attachment-bearing snapshot includes the
/// attachment bytes. A side that doesn't hold those bytes hashes the same
/// record *without* them, so the prune no-ops there until the bytes arrive.
/// The tombstone still propagates, so the scrub is delayed, never lost.
///
/// Known limitation (eventually-consistent): a peer copy this mirror has
/// fully merged is skipped while its bytes are unchanged (the peer-head memo,
/// `peer_applied_head`), so this fold never re-runs on it. A version that copy
/// offered and the trim dropped (without a tombstone, as above) stays dropped
/// in a warm mirror even once there is room for it (the caps rise, or a
/// history record deleted here makes room under them), while a mirror rebuilt
/// from the vault file has no memo, re-merges that copy, and takes the version
/// back. The two agree again once the peer's bytes change and the warm mirror
/// folds them anew.
fn fold_entry_history_into_mirror(
    tx: &Connection,
    ctx: &HistoryFoldContext<'_>,
    (base, base_binaries, base_pool): (&Entry, &[Binary], &mut Option<Vec<Binary>>),
    (other, other_binaries): (&Entry, &[Binary]),
    other_must_take_base: bool,
) -> Result<HistoryFold, EngineError> {
    if !has_history_tombstone(base)
        && !has_history_tombstone(other)
        && histories_identical((base, base_binaries), (other, other_binaries))
        && compute_history_drop_count(&base.history, ctx.max_items, ctx.max_size) == 0
    {
        return Ok(HistoryFold::Unchanged);
    }
    let pool = base_pool.get_or_insert_with(|| base_binaries.to_vec());
    let mut merged = base.clone();
    let folded = keepass_merge::fold_entry_history(&mut merged, other, pool, other_binaries)
        .map_err(|e| EngineError::Serialise(format!("fold_entry_history: {e}")))?;
    // Trim the union to the converged caps (the same budget rule the save
    // path applies). A version this copy held is tombstoned as it goes, in a
    // merge with another copy. One only the other side offered is dropped
    // without a tombstone: this copy already doesn't hold it, and the other
    // side drops it at the same merged cap when it merges with this copy.
    let dropped =
        keepass_merge::drain_history_over_budget(&mut merged.history, ctx.max_items, ctx.max_size);
    if ctx.tombstone_trims {
        for record in dropped.iter().filter(|r| {
            base.history
                .iter()
                .any(|h| same_record((h, base_binaries), (r, pool)))
        }) {
            keepass_merge::add_history_tombstone(
                &mut merged,
                record,
                pool,
                keepass_merge::TombstoneReason::QuotaTrim,
                None,
                ctx.now,
            )
            .map_err(|e| EngineError::Serialise(format!("add_history_tombstone: {e}")))?;
        }
    }
    // `fold_entry_history` compares the record sequence, so a record added,
    // pruned, collapsed as a duplicate, or moved all read as changed. The
    // length check keeps a collapsed duplicate counted here whatever the fold
    // reports. A union whose additions the trim dropped again, leaving the
    // history and tombstone list just as the mirror held them, is no change
    // (a copy that is merely behind offers exactly that).
    let changed = folded || !dropped.is_empty() || merged.history.len() != base.history.len();
    let unchanged = tombstone_slot_value(&merged) == tombstone_slot_value(base)
        && histories_identical((&merged, pool), (base, base_binaries));
    if !changed || unchanged {
        return Ok(HistoryFold::Unchanged);
    }
    if other_must_take_base && !peer_would_take((&merged, pool), (other, other_binaries))? {
        return Ok(HistoryFold::LeftForPeer);
    }
    let pool_refs: Vec<&[u8]> = pool.iter().map(|b| b.data.as_slice()).collect();
    persist_entry_history(tx, &merged, ctx.session_key, &pool_refs)?;
    Ok(HistoryFold::Changed)
}

/// Pulling `ours`, does a peer holding `theirs` end on our version?
///
/// [`classify`] merges against the shared version it finds latest in the two
/// histories. When two devices each replaced the other's version there is
/// more than one candidate, and folding histories moves their places: we
/// could merge against one and stay as we are, and the peer then merge what
/// we wrote against the other and stay as it is, each keeping its own value
/// with nothing left to pull. `classify` gives both sides of a pair the same
/// answer, so asking it about the pair from here is asking it for the peer.
///
/// `false` as well when the two would count as having replaced each other
/// ([`each_replaced_the_other`]), as the peer then asks the resolutions first.
fn peer_would_take(
    ours: (&Entry, &[Binary]),
    theirs: (&Entry, &[Binary]),
) -> Result<bool, EngineError> {
    let verdict = classify(ours.0, theirs.0, ours.1, theirs.1, Granularity::Field);
    Ok(merge_leaves_local_unchanged(&verdict, ours.0) && !each_replaced_the_other(ours, theirs)?)
}

/// Do the two sides hold the same history — the same records (same
/// whole-second mtime and [`same_content`]) in the same order? The fold's cheap
/// steady-state test: it never hashes. Order counts, because it is what tells
/// classify which version came first, and the fold settles both replicas on
/// one order; a reorder must reach the fold to be persisted. Any doubt reads
/// as "different", which only costs running the fold.
fn histories_identical(a: (&Entry, &[Binary]), b: (&Entry, &[Binary])) -> bool {
    a.0.history.len() == b.0.history.len()
        && a.0
            .history
            .iter()
            .zip(&b.0.history)
            .all(|(x, y)| same_record((x, a.1), (y, b.1)))
}

/// The entries both vaults hold, as `mirror`'s and `file`'s.
fn shared_entries<'a>(
    mirror: &'a Vault,
    file: &'a Vault,
) -> impl Iterator<Item = (&'a Entry, &'a Entry)> {
    let in_file: std::collections::HashMap<Uuid, &Entry> =
        crate::util::tree::collect_entries(&file.root)
            .into_iter()
            .map(|e| (e.id.0, e))
            .collect();
    crate::util::tree::collect_entries(&mirror.root)
        .into_iter()
        .filter_map(move |ours| Some((ours, *in_file.get(&ours.id.0)?)))
}

/// Do two copies of an entry differ in what no merge compares: the expiry,
/// the built-in icon or the custom data?
fn uncompared_differs(a: &Entry, b: &Entry) -> bool {
    let columns = |e: &Entry| (expiry_ms(&e.times).map(facets::whole_seconds), e.icon_id);
    columns(a) != columns(b) || uncompared_custom_data(a) != uncompared_custom_data(b)
}

/// Does `landed` lack something of `held`'s that no merge compares: what
/// [`uncompared_differs`] looks at, or the content facets?
pub(crate) fn lacks_uncompared_of(landed: &Entry, held: &Entry) -> bool {
    let facets = EntryFacets::from_entry(landed);
    uncompared_differs(landed, held)
        || facets.with_content_of(&EntryFacets::from_entry(held)) != facets
}

/// The entries both vaults hold of which `file` lacks something the digest
/// doesn't see: an old version `mirror` has, or its expiry, built-in icon or
/// custom data.
pub(crate) fn held_in_part(mirror: &Vault, file: &Vault) -> Vec<Uuid> {
    shared_entries(mirror, file)
        .filter(|(ours, theirs)| {
            uncompared_differs(ours, theirs)
                || ours.history.iter().any(|old| {
                    !theirs
                        .history
                        .iter()
                        .any(|h| same_record((old, &mirror.binaries), (h, &file.binaries)))
                })
        })
        .map(|(ours, _)| ours.id.0)
        .collect()
}

/// Are `a` and `b` the same history record: the same whole-second mtime and
/// [`same_content`]? Conservative like [`same_content`].
fn same_record(a: (&Entry, &[Binary]), b: (&Entry, &[Binary])) -> bool {
    a.0.times.last_modification_time.map(floor_to_second)
        == b.0.times.last_modification_time.map(floor_to_second)
        && same_content(a, b)
}

/// `entry`'s `keys.history_tombstones.v1` value, if it has one.
fn tombstone_slot_value(entry: &Entry) -> Option<&str> {
    entry
        .custom_data
        .iter()
        .find(|c| c.key == keepass_merge::TOMBSTONE_CUSTOM_DATA_KEY)
        .map(|c| c.value.as_str())
}

/// Persist `merged`'s history to the mirror: its `entry_history` rows and its
/// `keys.history_tombstones.v1` custom-data item. `binaries` is the pool its
/// history's attachment `ref_id`s index.
fn persist_entry_history(
    tx: &Connection,
    merged: &Entry,
    session_key: &SessionKey,
    binaries: &[&[u8]],
) -> Result<(), EngineError> {
    let uuid_str = merged.id.0.to_string();
    rewrite_entry_history(tx, &uuid_str, &merged.history, session_key, binaries)?;
    let tombstone_item = merged
        .custom_data
        .iter()
        .find(|c| c.key == keepass_merge::TOMBSTONE_CUSTOM_DATA_KEY);
    write_entry_tombstone_custom_data(tx, &uuid_str, tombstone_item)
}

/// Replace an entry's `entry_history` rows with `history` (oldest-first),
/// re-sealing each snapshot exactly as [`insert_entry`] does. The per-entry
/// twin of the full clear+reinsert ingest does — there was no per-entry
/// history-rewrite helper before the history-tombstone reconcile needed one.
fn rewrite_entry_history(
    tx: &Connection,
    uuid_str: &str,
    history: &[Entry],
    session_key: &SessionKey,
    binaries: &[&[u8]],
) -> Result<(), EngineError> {
    tx.execute(
        "DELETE FROM entry_history WHERE entry_uuid = ?1",
        params![uuid_str],
    )?;
    for (idx, hist) in history.iter().enumerate() {
        insert_history_snapshot(tx, uuid_str, idx, hist, session_key, binaries)?;
    }
    Ok(())
}

/// Write one `entry_history` row (snapshot sealed, as JSON) at
/// `history_index = idx`, and store the bytes of every attachment it
/// references. The snapshot keeps only each attachment's SHA-256, and
/// projection resolves that against `attachment_blob`, so a snapshot whose
/// bytes no live attachment shares (a peer's history folded in, or a version
/// whose attachment was since replaced or removed) would otherwise project
/// without its attachment: it would no longer content-hash-match its twin on
/// the peer, and the history fold would re-add it on every pull.
fn insert_history_snapshot(
    conn: &Connection,
    uuid_str: &str,
    idx: usize,
    hist: &Entry,
    session_key: &SessionKey,
    binaries: &[&[u8]],
) -> Result<(), EngineError> {
    let snapshot = HistorySnapshotIo::from_entry(hist, session_key, binaries)?;
    let json =
        serde_json::to_string(&snapshot).map_err(|e| EngineError::Ingest(IngestError::Json(e)))?;
    conn.execute(
        "INSERT INTO entry_history (entry_uuid, history_index, snapshot_json) \
         VALUES (?1, ?2, ?3)",
        params![uuid_str, i64::try_from(idx).unwrap_or(i64::MAX), json],
    )?;
    store_attachment_blobs(conn, &hist.attachments, binaries)?;
    Ok(())
}

/// Store the bytes of each of `attachments` in the shared `attachment_blob`
/// pool and return their shas. `binaries` is the pool the attachments'
/// `ref_id`s index; a dangling ref stores nothing, matching the snapshot
/// shape, which skips it too.
pub(crate) fn store_attachment_blobs<'a>(
    conn: &Connection,
    attachments: impl IntoIterator<Item = &'a keepass_core::model::Attachment>,
    binaries: &[&[u8]],
) -> Result<Vec<[u8; 32]>, rusqlite::Error> {
    attachments
        .into_iter()
        .filter_map(|att| binaries.get(att.ref_id as usize).copied())
        .map(|bytes| upsert_attachment_blob(conn, bytes))
        .collect()
}

/// Upsert (or, when `tombstone_item` is `None`, clear) an entry's
/// `keys.history_tombstones.v1` row in `entry_custom_data`. Only the
/// tombstone key is touched — other `custom_data` rows are left alone.
fn write_entry_tombstone_custom_data(
    tx: &Connection,
    uuid_str: &str,
    tombstone_item: Option<&keepass_core::model::CustomDataItem>,
) -> Result<(), EngineError> {
    tx.execute(
        "DELETE FROM entry_custom_data WHERE entry_uuid = ?1 AND key = ?2",
        params![uuid_str, keepass_merge::TOMBSTONE_CUSTOM_DATA_KEY],
    )?;
    if let Some(item) = tombstone_item {
        tx.execute(
            "INSERT INTO entry_custom_data (entry_uuid, key, value, last_modified_at) \
             VALUES (?1, ?2, ?3, ?4)",
            params![
                uuid_str,
                item.key,
                item.value,
                item.last_modified.map(|d| d.timestamp_millis()),
            ],
        )?;
    }
    Ok(())
}

/// Truncate sub-second precision (toward negative infinity, so pre-1970
/// values floor consistently too).
fn floor_to_second(t: DateTime<Utc>) -> DateTime<Utc> {
    let ms = t.timestamp_millis();
    chrono::TimeZone::timestamp_millis_opt(&Utc, ms - ms.rem_euclid(1000))
        .single()
        .unwrap_or(t)
}

/// `KEYS_DEBUG_ADOPTION=1` diagnostics: dump every resolution record riding
/// the peer vault. Uuids + timestamps + the conflict *kind* only — never
/// field values, and never the field/attachment *name* either: custom-field
/// names are user-authored and can themselves be sensitive, and stderr may
/// be captured into persistent logs. Proven necessary by the
/// fuzz-convergence investigation (keyhole DESIGN.md Finding #4): replaying
/// a preserved failure mutates the mirror, so the only honest view of an
/// adoption decision is logging it live.
fn debug_adoption_records(peer: &Vault) {
    if std::env::var_os("KEYS_DEBUG_ADOPTION").is_none() {
        return;
    }
    for r in keepass_merge::parse_conflict_resolutions(&peer.meta.custom_data).unwrap_or_default() {
        eprintln!(
            "ADOPTION-DEBUG peer record: entry={} kind={:?} resolved_at={:?}",
            r.entry, r.kind, r.resolved_at
        );
    }
}

/// One side of a clash, for [`resolution_winner`].
#[derive(Clone, Copy)]
struct ResolutionSide<'a> {
    entry: &'a Entry,
    binaries: &'a [Binary],
    /// The latest resolution of this entry on record in this side's vault,
    /// whichever clash it settled (see [`resolution_times`]).
    resolved_at: Option<DateTime<Utc>>,
}

/// The side whose version a resolution settles a clash on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ResolutionWinner {
    Local,
    Peer,
}

/// Which side, if either, has already resolved this clash.
///
/// A resolution record names an entry, not the versions it chose between, so
/// on its own it can't tell the clash it settled from one with a version the
/// resolver never saw. What the resolver saw is in its copy of the entry:
/// resolving puts the losing version in the entry's history, and a version
/// deleted or trimmed from there leaves a tombstone that names it. So a side
/// settles the clash only when it has a resolution on record *and* its copy
/// knows the other side's live version. `None` otherwise: the clash is held
/// for the user, and nobody's edit is silently replaced.
///
/// Each side can know the other's version, when each device resolved the clash
/// its own way. The later resolution then wins; an arbitrary order that is the
/// same everywhere (the versions' identities as text, then the icon) breaks a
/// tie. Both replicas compare the same pair, so they pick the same winner;
/// were each to keep its own, they would differ for ever unnoticed.
///
/// That takes a clash of edits made in the same second. Resolving dates the
/// entry no earlier than either version, so with edits of different seconds
/// the device that keeps the earlier one gives it a new date, and so a new
/// identity, which the other device doesn't know. Its version then wins
/// whichever resolution was later.
fn resolution_winner(
    local: ResolutionSide<'_>,
    peer: ResolutionSide<'_>,
) -> Result<Option<ResolutionWinner>, EngineError> {
    let local_id = identify(local.entry, local.binaries)?;
    let peer_id = identify(peer.entry, peer.binaries)?;
    // The icon is no part of a version's identity, so no history record can
    // say the resolver saw the other icon. No content is at stake either, so
    // there the times decide: a resolution covers what was set before it.
    let icon_only = same_content((local.entry, local.binaries), (peer.entry, peer.binaries));
    let settles = |side: ResolutionSide<'_>, other: ResolutionSide<'_>, other_id| {
        let Some(resolved_at) = side.resolved_at else {
            return Ok(false);
        };
        if icon_only {
            let set_at = other.entry.times.last_modification_time;
            return Ok(set_at.is_none_or(|t| t <= resolved_at));
        }
        knows_version(side.entry, side.binaries, other_id)
    };
    let winner = match (
        settles(local, peer, &peer_id)?,
        settles(peer, local, &local_id)?,
    ) {
        (false, false) => None,
        (true, false) => Some(ResolutionWinner::Local),
        (false, true) => Some(ResolutionWinner::Peer),
        (true, true) => {
            let key = |side: ResolutionSide<'_>, id: &HistoryVersionId| {
                (
                    side.resolved_at,
                    id.as_str().to_owned(),
                    side.entry.custom_icon_uuid,
                    side.entry.icon_id,
                )
            };
            Some(if key(local, &local_id) >= key(peer, &peer_id) {
                ResolutionWinner::Local
            } else {
                ResolutionWinner::Peer
            })
        }
    };
    debug_adoption_decision(local, peer, winner);
    Ok(winner)
}

/// Do two differing versions each sit in the other side's history, or did
/// they until they were deleted from it? Each device resolved the same clash
/// its own way, so each version was replaced by the other. Both are then
/// shared ancestors, and `classify` goes by the one that sits later in the
/// two histories, which says nothing of what either user chose. A resolution
/// does, so it is asked first.
///
/// # Errors
///
/// As [`knows_version`].
fn each_replaced_the_other(
    a: (&Entry, &[Binary]),
    b: (&Entry, &[Binary]),
) -> Result<bool, EngineError> {
    let replaced_by = |old: (&Entry, &[Binary]), new: (&Entry, &[Binary])| {
        if new.0.history.iter().any(|h| same_content((h, new.1), old)) {
            return Ok(true);
        }
        knows_version(new.0, new.1, &identify(old.0, old.1)?)
    };
    Ok(!same_content(a, b) && replaced_by(a, b)? && replaced_by(b, a)?)
}

/// `KEYS_DEBUG_ADOPTION=1` diagnostics: one line per adoption decision, with
/// each side's times and the side that settled it. See
/// [`debug_adoption_records`].
fn debug_adoption_decision(
    local: ResolutionSide<'_>,
    peer: ResolutionSide<'_>,
    winner: Option<ResolutionWinner>,
) {
    if std::env::var_os("KEYS_DEBUG_ADOPTION").is_none() {
        return;
    }
    eprintln!(
        "ADOPTION-DEBUG {}: local_mtime={:?} peer_mtime={:?} peer_res={:?} local_res={:?} \
         winner={winner:?}",
        local.entry.id.0,
        local.entry.times.last_modification_time,
        peer.entry.times.last_modification_time,
        peer.resolved_at,
        local.resolved_at,
    );
}

/// `entry-uuid → &Entry` index for the local side, so the per-peer walk can
/// pair each peer entry with our own in O(1).
/// `local` and `peer` with every payload's `Protected` flag set when either
/// side sets it for the same bytes, and the indexes into `local`'s pool whose
/// flag that raised. Borrows both unchanged when no payload is protected or
/// none differs, so the common pass hashes nothing.
fn share_protected_flags<'a>(
    local: &'a Vault,
    peer: &'a Vault,
) -> (Cow<'a, Vault>, Cow<'a, Vault>, HashSet<u32>) {
    let sha = |b: &Binary| -> [u8; 32] { Sha256::digest(&b.data).into() };
    let protected: HashSet<[u8; 32]> = local
        .binaries
        .iter()
        .chain(&peer.binaries)
        .filter(|b| b.protected)
        .map(sha)
        .collect();
    let to_raise = |v: &Vault| -> Vec<usize> {
        if protected.is_empty() {
            return Vec::new();
        }
        v.binaries
            .iter()
            .enumerate()
            .filter(|(_, b)| !b.protected && protected.contains(&sha(b)))
            .map(|(i, _)| i)
            .collect()
    };
    let raise = |v: &'a Vault, at: &[usize]| -> Cow<'a, Vault> {
        if at.is_empty() {
            return Cow::Borrowed(v);
        }
        let mut owned = v.clone();
        for &i in at {
            owned.binaries[i].protected = true;
        }
        Cow::Owned(owned)
    };
    let (local_at, peer_at) = (to_raise(local), to_raise(peer));
    let raised = local_at
        .iter()
        .filter_map(|&i| u32::try_from(i).ok())
        .collect();
    (raise(local, &local_at), raise(peer, &peer_at), raised)
}

/// Entries under `root` whose live version or history references one of the
/// pool indexes in `refs`.
fn entries_using_binaries(root: &Group, refs: &HashSet<u32>) -> Vec<Uuid> {
    if refs.is_empty() {
        return Vec::new();
    }
    collect_entries(root)
        .into_iter()
        .filter(|e| {
            std::iter::once(*e)
                .chain(&e.history)
                .any(|v| v.attachments.iter().any(|a| refs.contains(&a.ref_id)))
        })
        .map(|e| e.id.0)
        .collect()
}

fn index_entries(root: &Group) -> HashMap<Uuid, &Entry> {
    collect_entries(root)
        .into_iter()
        .map(|e| (e.id.0, e))
        .collect()
}

/// Advance the local mirror's entry to `merged` (an auto-merge result).
///
/// `merged` keeps the entry's existing group and recycle state (classify
/// never moves entries), so we read those from the current row, drop the
/// entry (its child rows cascade), and re-insert via the canonical
/// [`insert_entry`] so every derived column / sealed field / history row is
/// rebuilt exactly as a normal ingest would. `merged`'s attachments and
/// history are inherited from local, so they index into the local binary
/// pool (`binaries`).
fn advance_local_entry(
    tx: &Connection,
    local_vault: &Vault,
    merged: &Entry,
    fingerprint_key: &[u8; 32],
    session_key: &SessionKey,
    binaries: &[&[u8]],
) -> Result<(), EngineError> {
    let uuid_str = merged.id.0.to_string();
    let (group_uuid_str, is_recycled): (String, bool) = tx.query_row(
        "SELECT group_uuid, is_recycled FROM entry WHERE uuid = ?1",
        params![uuid_str],
        |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)? != 0)),
    )?;
    let group_id =
        GroupId(Uuid::parse_str(&group_uuid_str).map_err(|e| {
            EngineError::Sqlite(rusqlite::Error::ToSqlConversionFailure(Box::new(e)))
        })?);
    // Child tables (entry_protected/attachment/history/tag/custom_field/
    // custom_data) cascade off entry(uuid) ON DELETE — same posture as
    // `mutations::delete_entry`.
    tx.execute("DELETE FROM entry WHERE uuid = ?1", params![uuid_str])?;
    insert_entry(
        tx,
        local_vault,
        merged,
        group_id,
        is_recycled,
        fingerprint_key,
        session_key,
        binaries,
    )?;
    Ok(())
}

// ── Phase 5b: cross-peer delete / tombstone helpers ─────────────────────────

/// Does a live edit beat a tombstone? The single rule behind both directions of
/// the Phase 5b edit-vs-delete reconciliation, applied symmetrically:
///
/// - **Direction 1** (our live entry vs the peer's tombstone): keep our entry
///   iff the edit wins; otherwise propagate the peer's delete.
/// - **Direction 2** (the peer's live entry vs our tombstone): resurrect the
///   peer's entry iff its edit wins; otherwise keep the entry deleted.
///
/// Conservative for a password manager — never drop a live edit without proof
/// the deletion is at least as recent:
/// - both times known → the edit wins iff *strictly* newer than the deletion
///   (ties go to the delete — "we didn't edit *after* it");
/// - deletion time unknown → the edit wins (can't justify dropping live data
///   against an undated tombstone);
/// - edit time unknown but the deletion is dated → the delete wins.
fn live_edit_wins(edit: Option<DateTime<Utc>>, delete: Option<DateTime<Utc>>) -> bool {
    match (edit, delete) {
        (Some(e), Some(d)) => e > d,
        (_, None) => true,
        (None, Some(_)) => false,
    }
}

/// Index a vault's `<DeletedObjects>` by uuid. On a duplicate uuid the
/// **earliest** deletion time wins (grow-only-set provenance), preferring a
/// known time over `None`.
fn tombstone_map(
    deleted: &[keepass_core::model::DeletedObject],
) -> HashMap<Uuid, Option<DateTime<Utc>>> {
    let mut out: HashMap<Uuid, Option<DateTime<Utc>>> = HashMap::new();
    for t in deleted {
        out.entry(t.uuid)
            .and_modify(|cur| *cur = earliest(*cur, t.deleted_at))
            .or_insert(t.deleted_at);
    }
    out
}

/// The earlier of two optional deletion times, preferring a known time over an
/// undated (`None`) one.
fn earliest(a: Option<DateTime<Utc>>, b: Option<DateTime<Utc>>) -> Option<DateTime<Utc>> {
    match (a, b) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (Some(a), None) => Some(a),
        (None, b) => b,
    }
}

/// Remove an entry from the local mirror (Phase 5b delete propagation). Child
/// rows cascade off `entry(uuid) ON DELETE`; the orphan-tag sweep mirrors
/// `mutations::delete_entry` so a tag whose last referencing entry just went
/// away doesn't linger.
fn delete_local_entry(tx: &Connection, uuid: &str) -> Result<(), rusqlite::Error> {
    tx.execute("DELETE FROM entry WHERE uuid = ?1", params![uuid])?;
    tx.execute(
        "DELETE FROM tag WHERE id NOT IN (SELECT DISTINCT tag_id FROM entry_tag)",
        [],
    )?;
    Ok(())
}

/// Drop a `<DeletedObjects>` tombstone for `uuid` from the local mirror. Used on
/// edit-wins resurrection — a restored live entry must never coexist with its
/// own tombstone (cross-client re-delete hazard).
fn remove_tombstone(tx: &Connection, uuid: &str) -> Result<(), rusqlite::Error> {
    tx.execute(
        "DELETE FROM meta_deleted_object WHERE uuid = ?1",
        params![uuid],
    )?;
    Ok(())
}

/// Union one peer tombstone into the local mirror's `<DeletedObjects>`, keeping
/// the **earliest** deletion time on a uuid collision (grow-only set). The
/// caller guarantees `uuid` is not a live local object.
fn union_tombstone(
    tx: &Connection,
    uuid: &str,
    deleted_at: Option<DateTime<Utc>>,
) -> Result<(), rusqlite::Error> {
    let new_ms = deleted_at.map(|d| d.timestamp_millis());
    let existing: Option<Option<i64>> = tx
        .query_row(
            "SELECT deleted_at FROM meta_deleted_object WHERE uuid = ?1",
            params![uuid],
            |r| r.get::<_, Option<i64>>(0),
        )
        .optional()?;
    match existing {
        None => {
            tx.execute(
                "INSERT INTO meta_deleted_object (uuid, deleted_at) VALUES (?1, ?2)",
                params![uuid, new_ms],
            )?;
        }
        Some(existing_ms) => {
            let merged = earliest_ms(existing_ms, new_ms);
            if merged != existing_ms {
                tx.execute(
                    "UPDATE meta_deleted_object SET deleted_at = ?2 WHERE uuid = ?1",
                    params![uuid, merged],
                )?;
            }
        }
    }
    Ok(())
}

/// The earlier of two optional epoch-millis deletion times, preferring a known
/// time over an undated (`None`) one.
fn earliest_ms(a: Option<i64>, b: Option<i64>) -> Option<i64> {
    match (a, b) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (Some(a), None) => Some(a),
        (None, b) => b,
    }
}

#[cfg(test)]
mod ingest_peer_tests {
    //! Owner-tagged peer ingest (Phase 2). In-memory migrated connection +
    //! hand-built vaults (explicit `<History>` so classify finds the LCA, the
    //! same posture as the keepass-merge `classify` unit tests) + raw-SQL
    //! inspection of the `conflict_*` rows. Logic-level — the real-KDBX
    //! history-identity soak is the Phase-4 gate.

    use super::{
        IngestPeerOutcome, PeerIngest, ProjectedIngest, ProjectedLocal, ingest_peer,
        ingest_projected_vault,
    };
    use crate::conflict_rows;
    use crate::migrations;
    use crate::reconcile::{Owner, PeerOwner};
    use keepass_core::model::{
        Attachment, Binary, CustomField, DeletedObject, Entry, EntryId, GroupId, Timestamps, Vault,
    };
    use keepass_core::protector::{FieldProtector, ProtectorError, SessionKey};
    use keepass_merge::{ConflictKind, ConflictResolution, add_conflict_resolution};
    use rusqlite::{Connection, OptionalExtension, params};
    use uuid::Uuid;

    const FP_KEY: [u8; 32] = [0x11; 32];
    const SK: [u8; 32] = [0x9c; 32];

    #[derive(Debug)]
    struct TestProtector;
    impl FieldProtector for TestProtector {
        fn acquire_session_key(&self) -> Result<SessionKey, ProtectorError> {
            Ok(SessionKey::from_bytes(SK))
        }
    }

    fn mem_conn() -> Connection {
        let mut c = Connection::open_in_memory().expect("open in-memory db");
        migrations::apply_pending(&mut c).expect("apply migrations");
        // Mirror production (`Engine::open`): cascade child rows on entry delete
        // so `delete_local_entry` behaves the same here as on a live engine.
        c.execute_batch("PRAGMA foreign_keys = ON")
            .expect("enable foreign keys");
        c
    }

    fn ts(secs: i64) -> Timestamps {
        let mut t = Timestamps::default();
        t.last_modification_time = chrono::DateTime::<chrono::Utc>::from_timestamp(secs, 0);
        t
    }

    /// An entry sharing uuid `id` whose CURRENT `(title, password)` is
    /// `current` and whose `<History>` holds one ancestor snapshot `base`
    /// stamped `base_secs` — the LCA the local + peer forks share. `current
    /// == base` models an untouched side (current is the LCA).
    fn forked(id: Uuid, base: (&str, &str), base_secs: i64, current: (&str, &str)) -> Entry {
        let mut snap = Entry::empty(EntryId(id));
        snap.title = base.0.into();
        snap.password = base.1.into();
        snap.times = ts(base_secs);

        let mut e = Entry::empty(EntryId(id));
        e.title = current.0.into();
        e.password = current.1.into();
        e.history = vec![snap];
        e
    }

    /// Like [`forked`] but the diverging facet is a non-protected custom
    /// field `note` (base value vs current value).
    fn forked_note(id: Uuid, base_note: &str, base_secs: i64, current_note: &str) -> Entry {
        let mut snap = Entry::empty(EntryId(id));
        snap.custom_fields = vec![CustomField::new("note", base_note, false)];
        snap.times = ts(base_secs);

        let mut e = Entry::empty(EntryId(id));
        e.custom_fields = vec![CustomField::new("note", current_note, false)];
        e.history = vec![snap];
        e
    }

    fn vault_of(entries: Vec<Entry>) -> Vault {
        let mut v = Vault::empty(GroupId(Uuid::new_v4()));
        v.root.entries = entries;
        v
    }

    /// Stamp a `keys.conflict_resolutions.v1` record for `entry`'s `field` onto
    /// the vault's Meta — i.e. "this side resolved that conflict".
    fn with_resolution(mut v: Vault, entry: Uuid, field: &str, resolved_secs: i64) -> Vault {
        let at = chrono::DateTime::<chrono::Utc>::from_timestamp(resolved_secs, 0).expect("ts");
        let record = ConflictResolution::new(
            entry,
            ConflictKind::Field,
            Some(field.to_string()),
            at,
            None,
        );
        add_conflict_resolution(&mut v.meta.custom_data, &record).expect("add resolution record");
        v
    }

    /// `holder`, whose history once held `version` and had it deleted: the
    /// tombstone still names it, and `classify` can't use it as an ancestor.
    fn knowing_a_deleted(mut holder: Entry, version: &Entry) -> Entry {
        keepass_merge::add_history_tombstone(
            &mut holder,
            version,
            &[],
            keepass_merge::TombstoneReason::UserDelete,
            None,
            chrono::DateTime::UNIX_EPOCH,
        )
        .expect("add tombstone");
        holder
    }

    /// A plain entry with uuid `id`, `title`, and a `last_modification_time` of
    /// `mtime_secs` — the knob the Phase 5b delete reconciliation compares
    /// against a tombstone. No `<History>`: the delete path never calls
    /// `classify`.
    fn entry_at(id: Uuid, title: &str, mtime_secs: i64) -> Entry {
        let mut e = Entry::empty(EntryId(id));
        e.title = title.into();
        e.times = ts(mtime_secs);
        e
    }

    /// A `<DeletedObjects>` tombstone for `id` stamped at `secs`.
    fn tombstone(id: Uuid, secs: i64) -> DeletedObject {
        DeletedObject::new(
            id,
            Some(chrono::DateTime::<chrono::Utc>::from_timestamp(secs, 0).expect("ts")),
        )
    }

    /// [`vault_of`] plus `<DeletedObjects>` tombstones.
    fn vault_with_tombstones(entries: Vec<Entry>, tombs: Vec<DeletedObject>) -> Vault {
        let mut v = vault_of(entries);
        v.deleted_objects = tombs;
        v
    }

    /// Count `meta_deleted_object` rows for `uuid` (0 or 1).
    fn tombstone_rows(conn: &Connection, uuid: Uuid) -> i64 {
        conn.query_row(
            "SELECT COUNT(*) FROM meta_deleted_object WHERE uuid = ?1",
            params![uuid.to_string()],
            |r| r.get(0),
        )
        .expect("count tombstones")
    }

    /// A projection's ingest lands only if nothing else wrote since the
    /// projection, however that write reached the mirror: another connection,
    /// such as a credential provider's, can land one at any moment.
    #[test]
    fn ingest_projected_vault_refuses_a_mirror_that_moved() {
        let id = Uuid::new_v4();
        let vault = vault_of(vec![entry_at(id, "projected", 1)]);
        let mut conn = seeded(&vault);
        let at = super::PersistenceState::read(&conn)
            .expect("state")
            .mutation_seq;

        conn.execute(
            "UPDATE entry SET title = 'saved meanwhile' WHERE uuid = ?1",
            params![id.to_string()],
        )
        .expect("another write");
        let refused = ingest_projected_vault(&mut conn, &FP_KEY, &TestProtector, &vault, at, &[])
            .expect("ingest");
        assert!(
            matches!(refused, ProjectedIngest::MirrorMoved),
            "{refused:?}"
        );
        let title: String = conn
            .query_row(
                "SELECT title FROM entry WHERE uuid = ?1",
                params![id.to_string()],
                |r| r.get(0),
            )
            .expect("read title");
        assert_eq!(
            title, "saved meanwhile",
            "the refused ingest changed nothing"
        );

        let now = super::PersistenceState::read(&conn)
            .expect("state")
            .mutation_seq;
        let landed = ingest_projected_vault(&mut conn, &FP_KEY, &TestProtector, &vault, now, &[])
            .expect("ingest");
        assert!(
            matches!(landed, ProjectedIngest::Landed),
            "an unmoved mirror takes the ingest: {landed:?}"
        );
    }

    /// The merge path's guard: `ingest_peer` projects the mirror outside the
    /// write lock, so if another writer commits between that projection and
    /// the lock, merging the stale projection would rebuild entries from it
    /// and erase the other writer's change. Given a `projected_at_seq` that no
    /// longer matches the mirror, it must refuse (`MirrorMoved`) and write
    /// nothing, never merge. Without the guard this merge would clobber the
    /// `saved meanwhile` title; the final assertion is what fails pre-fix.
    #[test]
    fn ingest_peer_refuses_a_mirror_that_moved() {
        let id = Uuid::new_v4();
        let local = vault_of(vec![entry_at(id, "local", 1)]);
        let mut conn = seeded(&local);
        let at = super::PersistenceState::read(&conn)
            .expect("state")
            .mutation_seq;

        // Another writer commits to the same entry after `at` was captured.
        conn.execute(
            "UPDATE entry SET title = 'saved meanwhile' WHERE uuid = ?1",
            params![id.to_string()],
        )
        .expect("another write");

        // A peer carrying its own newer edit to that same entry.
        let peer = vault_of(vec![entry_at(id, "peer", 2)]);
        let refused = ingest_peer(
            &mut conn,
            &FP_KEY,
            &TestProtector,
            Owner::Peer(PeerOwner::new("p").expect("a peer's id")),
            &ProjectedLocal {
                at_seq: at,
                vault: &local,
            },
            &peer,
            ingest_now(),
        )
        .expect("ingest_peer");
        assert!(matches!(refused, PeerIngest::MirrorMoved), "{refused:?}");

        let title: String = conn
            .query_row(
                "SELECT title FROM entry WHERE uuid = ?1",
                params![id.to_string()],
                |r| r.get(0),
            )
            .expect("read title");
        assert_eq!(
            title, "saved meanwhile",
            "the refused merge changed nothing"
        );

        // With the current seq, the same merge proceeds.
        let now = super::PersistenceState::read(&conn)
            .expect("state")
            .mutation_seq;
        let landed = ingest_peer(
            &mut conn,
            &FP_KEY,
            &TestProtector,
            Owner::Peer(PeerOwner::new("p").expect("a peer's id")),
            &ProjectedLocal {
                at_seq: now,
                vault: &local,
            },
            &peer,
            ingest_now(),
        )
        .expect("ingest_peer");
        assert!(
            matches!(landed, PeerIngest::Ingested(_)),
            "an unmoved mirror merges: {landed:?}"
        );
    }

    /// The history-version guard: `restore_history_version` /
    /// `delete_history_version` resolve a version to an index from the history
    /// list read before the write lock, then act on that index under it. If
    /// another writer renumbered the history meanwhile, the index now names a
    /// different snapshot — and deleting the wrong one is permanent. Given a
    /// `projected_at_seq` that no longer matches, both free fns refuse
    /// (`MirrorChangedMeanwhile`) as the first thing in their transaction,
    /// before touching any history row. Without the guard they would act on
    /// the stale index; the refusal assertions are what fail pre-fix.
    #[test]
    fn history_version_ops_refuse_a_mirror_that_moved() {
        let id = Uuid::new_v4();
        let vault = vault_of(vec![entry_at(id, "local", 1)]);
        let mut conn = seeded(&vault);
        let at = super::PersistenceState::read(&conn)
            .expect("state")
            .mutation_seq;

        // Another writer commits to the same entry after `at` was captured.
        conn.execute(
            "UPDATE entry SET title = 'saved meanwhile' WHERE uuid = ?1",
            params![id.to_string()],
        )
        .expect("another write");

        let del = crate::mutations::delete_history_versions(&mut conn, id, at, &[0], &[])
            .expect_err("a moved mirror must refuse a history delete");
        assert!(
            matches!(del, crate::EngineError::MirrorChangedMeanwhile),
            "{del:?}"
        );

        let restore = crate::mutations::restore_entry_from_history(
            &mut conn,
            &FP_KEY,
            &TestProtector,
            id,
            at,
            0,
            1,
            0,
        )
        .expect_err("a moved mirror must refuse a history restore");
        assert!(
            matches!(restore, crate::EngineError::MirrorChangedMeanwhile),
            "{restore:?}"
        );

        // Both refused before touching a row: the meanwhile-save is intact.
        let title: String = conn
            .query_row(
                "SELECT title FROM entry WHERE uuid = ?1",
                params![id.to_string()],
                |r| r.get(0),
            )
            .expect("read title");
        assert_eq!(
            title, "saved meanwhile",
            "the refused history ops changed nothing"
        );
    }

    /// A settle's conflict-row drops share its landing's guard: none over a
    /// mirror that moved since the projection they were decided on, and
    /// over an unmoved one only rows still as read, so a newer version
    /// re-parked meanwhile (which moves no `mutation_seq`) stays.
    #[test]
    fn drop_projected_rows_drops_only_rows_as_read_over_an_unmoved_mirror() {
        let id = Uuid::new_v4();
        let mut conn = seeded(&vault_of(vec![entry_at(id, "local", 1)]));
        let seq = |conn: &Connection| {
            super::PersistenceState::read(conn)
                .expect("state")
                .mutation_seq
        };
        let park = |conn: &Connection, title: &str| {
            conflict_rows::write_peer_entry(
                conn,
                "peerB",
                &entry_at(id, title, 2),
                &SessionKey::from_bytes(SK),
                &[],
            )
            .expect("park");
        };
        park(&conn, "older");
        let older = conflict_rows::read_peer_row(&conn, "peerB", id)
            .expect("read row")
            .expect("row");

        let at = seq(&conn);
        conn.execute(
            "UPDATE entry SET title = 'saved meanwhile' WHERE uuid = ?1",
            params![id.to_string()],
        )
        .expect("another write");
        let refused =
            super::drop_projected_rows(&mut conn, at, std::slice::from_ref(&older)).expect("drop");
        assert!(
            matches!(refused, ProjectedIngest::MirrorMoved),
            "{refused:?}"
        );
        assert_eq!(
            conflict_rows::conflict_owners_for(&conn, id).expect("owners"),
            vec!["peerB".to_owned()],
            "a decision made on a stale projection dropped a row"
        );

        let at = seq(&conn);
        conflict_rows::drop_conflict_rows_for_owner(&conn, "peerB", id).expect("unpark");
        park(&conn, "newer");
        let kept =
            super::drop_projected_rows(&mut conn, at, std::slice::from_ref(&older)).expect("drop");
        assert!(matches!(kept, ProjectedIngest::Landed), "{kept:?}");
        assert_eq!(
            peer_entry(&conn, "peerB", id).title,
            "newer",
            "the row re-parked since the read was dropped"
        );

        let newer = conflict_rows::read_peer_row(&conn, "peerB", id)
            .expect("read row")
            .expect("row");
        let dropped = super::drop_projected_rows(&mut conn, at, &[newer]).expect("drop");
        assert!(matches!(dropped, ProjectedIngest::Landed), "{dropped:?}");
        assert_eq!(
            conflict_rows::parked_conflict_uuids(&conn).expect("badge"),
            Vec::<uuid::Uuid>::new()
        );
    }

    /// Seed the local mirror from `local`.
    fn seeded(local: &Vault) -> Connection {
        let mut conn = mem_conn();
        let at = super::PersistenceState::read(&conn)
            .expect("state")
            .mutation_seq;
        let seeded = ingest_projected_vault(&mut conn, &FP_KEY, &TestProtector, local, at, &[])
            .expect("seed local");
        assert!(matches!(seeded, ProjectedIngest::Landed), "{seeded:?}");
        conn
    }

    fn peer_into(
        conn: &mut Connection,
        owner: &str,
        local: &Vault,
        peer: &Vault,
    ) -> IngestPeerOutcome {
        let at = super::PersistenceState::read(conn)
            .expect("state")
            .mutation_seq;
        match ingest_peer(
            conn,
            &FP_KEY,
            &TestProtector,
            Owner::Peer(PeerOwner::new(owner).expect("a peer's id")),
            &ProjectedLocal {
                at_seq: at,
                vault: local,
            },
            peer,
            ingest_now(),
        )
        .expect("ingest_peer")
        {
            PeerIngest::Ingested(outcome) => outcome,
            PeerIngest::MirrorMoved => panic!("mirror moved in a single-threaded test"),
        }
    }

    /// The fixed "now" every test ingest stamps its `quota_trim` tombstones with.
    fn ingest_now() -> chrono::DateTime<chrono::Utc> {
        chrono::DateTime::<chrono::Utc>::from_timestamp(10_000, 0).expect("ts")
    }

    /// Seed `local`, ingest one `peer` as `owner`, return (conn, outcome).
    fn run(local: &Vault, owner: &str, peer: &Vault) -> (Connection, IngestPeerOutcome) {
        let mut conn = seeded(local);
        let outcome = peer_into(&mut conn, owner, local, peer);
        (conn, outcome)
    }

    fn conflict_rows_for(conn: &Connection, uuid: Uuid) -> i64 {
        conn.query_row(
            "SELECT COUNT(*) FROM conflict_entry WHERE entry_uuid = ?1",
            params![uuid.to_string()],
            |r| r.get(0),
        )
        .expect("count conflict rows")
    }

    fn local_entry_exists(conn: &Connection, uuid: Uuid) -> bool {
        conn.query_row(
            "SELECT COUNT(*) FROM entry WHERE uuid = ?1",
            params![uuid.to_string()],
            |r| r.get::<_, i64>(0),
        )
        .expect("count entry")
            > 0
    }

    fn local_title(conn: &Connection, uuid: Uuid) -> String {
        conn.query_row(
            "SELECT title FROM entry WHERE uuid = ?1",
            params![uuid.to_string()],
            |r| r.get(0),
        )
        .expect("local title")
    }

    /// Rebuild `owner`'s parked entry for `uuid` through the one reader,
    /// protected values unsealed.
    fn peer_entry(conn: &Connection, owner: &str, uuid: Uuid) -> Entry {
        let row = conflict_rows::read_peer_row(conn, owner, uuid)
            .expect("read row")
            .expect("peer row");
        conflict_rows::reconstruct_peer_entry(
            conn,
            &row,
            &SessionKey::from_bytes(SK),
            &mut Vec::new(),
        )
        .expect("reconstruct")
    }

    #[test]
    fn in_sync_peer_writes_nothing() {
        let id = Uuid::new_v4();
        let local = vault_of(vec![forked(id, ("T", "p0"), 1000, ("T", "p0"))]);
        let peer = vault_of(vec![forked(id, ("T", "p0"), 1000, ("T", "p0"))]);
        let (conn, outcome) = run(&local, "peerB", &peer);
        assert_eq!(outcome.in_sync, 1);
        assert!(
            outcome.conflicted.is_empty(),
            "got {:?}",
            outcome.conflicted
        );
        assert!(
            outcome.auto_merged.is_empty(),
            "got {:?}",
            outcome.auto_merged
        );
        assert_eq!(conflict_rows_for(&conn, id), 0);
    }

    #[test]
    fn one_sided_peer_edit_advances_local() {
        let id = Uuid::new_v4();
        // Local untouched (current == LCA); peer changed the title.
        let local = vault_of(vec![forked(id, ("T", "p0"), 1000, ("T", "p0"))]);
        let peer = vault_of(vec![forked(id, ("T", "p0"), 1000, ("T-PEER", "p0"))]);
        let (conn, outcome) = run(&local, "peerB", &peer);
        assert_eq!(outcome.auto_merged, vec![id]);
        assert!(
            outcome.conflicted.is_empty(),
            "got {:?}",
            outcome.conflicted
        );
        assert_eq!(
            local_title(&conn, id),
            "T-PEER",
            "peer's edit adopted locally"
        );
        assert_eq!(
            conflict_rows_for(&conn, id),
            0,
            "auto-merge stores no peer row"
        );
    }

    #[test]
    fn both_sided_same_field_holds_local_and_stores_peer_row() {
        let id = Uuid::new_v4();
        // Both moved Password off the LCA, differently → genuine conflict.
        let local = vault_of(vec![forked(id, ("T", "p0"), 1000, ("T", "p-MINE"))]);
        let peer = vault_of(vec![forked(id, ("T", "p0"), 1000, ("T", "p-THEIRS"))]);
        let (conn, outcome) = run(&local, "peerB", &peer);
        assert_eq!(outcome.conflicted, vec![id]);
        assert!(
            outcome.auto_merged.is_empty(),
            "hold-open: local not advanced"
        );
        assert_eq!(conflict_rows_for(&conn, id), 1);
        // Local untouched; peer's password stored (sealed) as theirs.
        assert_eq!(local_title(&conn, id), "T");
        assert_eq!(peer_entry(&conn, "peerB", id).password, "p-THEIRS");
    }

    #[test]
    fn field_granularity_different_fields_auto_merge() {
        let id = Uuid::new_v4();
        // Local changed Title, peer changed Password — disjoint fields. Under
        // field granularity (what ingest now uses) these non-overlapping edits
        // auto-merge into one combined entry; no conflict is parked. (Item
        // granularity, the prior choice, would have parked the whole entry.)
        let local = vault_of(vec![forked(id, ("T", "p0"), 1000, ("T-MINE", "p0"))]);
        let peer = vault_of(vec![forked(id, ("T", "p0"), 1000, ("T", "p-PEER"))]);
        let (conn, outcome) = run(&local, "peerB", &peer);
        assert_eq!(outcome.auto_merged, vec![id]);
        assert!(
            outcome.conflicted.is_empty(),
            "disjoint-field edits auto-merge, no conflict parked"
        );
        assert_eq!(conflict_rows_for(&conn, id), 0);
        // Local advanced to the combined entry — local's title edit survives
        // (peer's password edit rides in too, from the LCA-unchanged side).
        assert_eq!(local_title(&conn, id), "T-MINE");
    }

    #[test]
    fn peer_password_is_sealed_not_plaintext() {
        let id = Uuid::new_v4();
        let local = vault_of(vec![forked(id, ("T", "p0"), 1000, ("T", "mine"))]);
        let peer = vault_of(vec![forked(id, ("T", "p0"), 1000, ("T", "theirs"))]);
        let (conn, _) = run(&local, "peerB", &peer);
        let json: String = conn
            .query_row(
                "SELECT entry_json FROM conflict_entry \
                 WHERE owner = 'peerB' AND entry_uuid = ?1",
                params![id.to_string()],
                |r| r.get(0),
            )
            .expect("peer row");
        assert!(!json.contains("theirs"), "stored sealed, not plaintext");
        let record: serde_json::Value = serde_json::from_str(&json).expect("json");
        let wrapped = crate::util::codec::b64_decode(
            record["entry"]["password"].as_str().expect("password slot"),
        )
        .expect("base64");
        // AES-GCM: 12-byte nonce + ciphertext(=plaintext len) + 16-byte tag.
        assert_eq!(wrapped.len(), 12 + "theirs".len() + 16);
        // ...and it round-trips back to the peer value under the session key.
        assert_eq!(peer_entry(&conn, "peerB", id).password, "theirs");
    }

    #[test]
    fn repull_refreshes_peer_row_in_place() {
        let id = Uuid::new_v4();
        let local = vault_of(vec![forked(id, ("T", "p0"), 1000, ("T", "mine"))]);
        let mut conn = seeded(&local);

        let peer_v1 = vault_of(vec![forked(id, ("T", "p0"), 1000, ("T", "theirs-1"))]);
        peer_into(&mut conn, "peerB", &local, &peer_v1);
        assert_eq!(peer_entry(&conn, "peerB", id).password, "theirs-1");

        // Same peer pulls again with a newer value → one row, refreshed.
        let peer_v2 = vault_of(vec![forked(id, ("T", "p0"), 1000, ("T", "theirs-2"))]);
        peer_into(&mut conn, "peerB", &local, &peer_v2);
        let owner_rows: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM conflict_entry WHERE owner = 'peerB' AND entry_uuid = ?1",
                params![id.to_string()],
                |r| r.get(0),
            )
            .expect("count");
        assert_eq!(owner_rows, 1, "refresh in place, no accumulation");
        assert_eq!(peer_entry(&conn, "peerB", id).password, "theirs-2");
    }

    #[test]
    fn multiple_peers_store_distinct_rows() {
        let id = Uuid::new_v4();
        let local = vault_of(vec![forked(id, ("T", "p0"), 1000, ("T", "mine"))]);
        let mut conn = seeded(&local);

        peer_into(
            &mut conn,
            "peerB",
            &local,
            &vault_of(vec![forked(id, ("T", "p0"), 1000, ("T", "from-B"))]),
        );
        peer_into(
            &mut conn,
            "peerC",
            &local,
            &vault_of(vec![forked(id, ("T", "p0"), 1000, ("T", "from-C"))]),
        );

        assert_eq!(
            conflict_rows_for(&conn, id),
            2,
            "one row per peer — native multi-peer"
        );
        assert_eq!(peer_entry(&conn, "peerB", id).password, "from-B");
        assert_eq!(peer_entry(&conn, "peerC", id).password, "from-C");
    }

    #[test]
    fn peer_only_entry_is_added_locally() {
        let local_id = Uuid::new_v4();
        let peer_only_id = Uuid::new_v4();
        let local = vault_of(vec![forked(local_id, ("T", "p0"), 1000, ("T", "p0"))]);
        // Peer carries an extra entry we've never seen — a peer-side add.
        let peer = vault_of(vec![
            forked(local_id, ("T", "p0"), 1000, ("T", "p0")),
            forked(peer_only_id, ("X", "x0"), 1000, ("New", "x0")),
        ]);
        let (conn, outcome) = run(&local, "peerB", &peer);
        // An add is unambiguous (present beats absent): taken locally, not a
        // conflict. Only deletes wait for the Phase-5 tombstone story.
        assert_eq!(outcome.added, vec![peer_only_id]);
        assert!(
            outcome.conflicted.is_empty(),
            "got {:?}",
            outcome.conflicted
        );
        assert_eq!(
            conflict_rows_for(&conn, peer_only_id),
            0,
            "an add is not a conflict"
        );
        assert!(
            local_entry_exists(&conn, peer_only_id),
            "peer-only entry inserted into the local mirror"
        );
        assert_eq!(local_title(&conn, peer_only_id), "New");
    }

    #[test]
    fn conflict_then_reagreement_clears_row() {
        let id = Uuid::new_v4();
        let local = vault_of(vec![forked(id, ("T", "p0"), 1000, ("T", "mine"))]);
        let mut conn = seeded(&local);

        // Round 1: genuine conflict → row stored.
        peer_into(
            &mut conn,
            "peerB",
            &local,
            &vault_of(vec![forked(id, ("T", "p0"), 1000, ("T", "theirs"))]),
        );
        assert_eq!(conflict_rows_for(&conn, id), 1);

        // Round 2: the peer now matches our current value → InSync → cleared.
        peer_into(
            &mut conn,
            "peerB",
            &local,
            &vault_of(vec![forked(id, ("T", "p0"), 1000, ("T", "mine"))]),
        );
        assert_eq!(
            conflict_rows_for(&conn, id),
            0,
            "re-agreement clears the badge for free"
        );
    }

    #[test]
    fn non_protected_custom_field_conflict_stores_peer_value() {
        let id = Uuid::new_v4();
        let local = vault_of(vec![forked_note(id, "n0", 1000, "A")]);
        let peer = vault_of(vec![forked_note(id, "n0", 1000, "B")]);
        let (conn, outcome) = run(&local, "peerB", &peer);
        assert_eq!(outcome.conflicted, vec![id]);
        let peer = peer_entry(&conn, "peerB", id);
        let note = peer
            .custom_fields
            .iter()
            .find(|f| f.key == "note")
            .expect("note field");
        assert_eq!(
            (note.value.as_str(), note.protected),
            ("B", false),
            "peer's non-protected custom field stored as theirs"
        );
    }

    #[test]
    fn no_shared_ancestor_falls_back_to_conflict() {
        let id = Uuid::new_v4();
        // Disjoint history mtimes ⇒ no shared snapshot; a both-present field
        // that differs parks conservatively (the same fallback classify uses).
        let local = vault_of(vec![forked(id, ("T", "p0"), 1000, ("T", "mine"))]);
        let peer = vault_of(vec![forked(id, ("X", "x0"), 9999, ("T", "theirs"))]);
        let (conn, outcome) = run(&local, "peerB", &peer);
        assert_eq!(outcome.conflicted, vec![id]);
        assert_eq!(conflict_rows_for(&conn, id), 1);
    }

    #[test]
    fn peer_resolution_record_is_adopted() {
        let id = Uuid::new_v4();
        // Both edited Title (a conflict); the peer carries a resolution record
        // and its copy knows our version ⇒ the peer resolved it ⇒ we adopt the
        // peer's value (resolve-on-one clears-on-all), not hold.
        let mine = forked(id, ("T", "p0"), 1000, ("T-MINE", "p0"));
        let theirs = knowing_a_deleted(forked(id, ("T", "p0"), 1000, ("T-THEIRS", "p0")), &mine);
        let local = vault_of(vec![mine]);
        let peer = with_resolution(vault_of(vec![theirs]), id, "Title", 2000);
        let (conn, outcome) = run(&local, "peerB", &peer);
        assert_eq!(outcome.auto_merged, vec![id], "peer's resolution adopted");
        assert!(
            outcome.conflicted.is_empty(),
            "got {:?}",
            outcome.conflicted
        );
        assert_eq!(conflict_rows_for(&conn, id), 0, "badge clears on adopt");
        assert_eq!(
            local_title(&conn, id),
            "T-THEIRS",
            "local advanced to the peer's resolved value"
        );
        assert_eq!(
            history_titles(&conn, id),
            vec!["T"],
            "the peer deleted T-MINE from the history, and that stands"
        );
    }

    #[test]
    fn adopted_resolution_records_no_icon_only_loser() {
        // The two sides differ only in their custom icon, and the peer
        // resolved. Local's version is the peer's live version (the icon is no
        // part of version identity), so a record of it would be a copy of the
        // live version.
        let id = Uuid::new_v4();
        let base = snap(id, "T", "p0", 1000);
        let mut local_entry = live(id, "T", "p1", 1500, vec![base.clone()]);
        local_entry.custom_icon_uuid = Some(Uuid::new_v4());
        let local = vault_of(vec![local_entry]);
        let mut peer_entry = live(id, "T", "p1", 1500, vec![base]);
        peer_entry.custom_icon_uuid = Some(Uuid::new_v4());
        let peer = with_resolution(vault_of(vec![peer_entry]), id, "Icon", 2000);
        let (conn, outcome) = run(&local, "peerB", &peer);
        assert!(
            outcome.conflicted.is_empty(),
            "got {:?}",
            outcome.conflicted
        );
        assert_eq!(history_titles(&conn, id), vec!["T"], "the base only");
    }

    #[test]
    fn local_resolution_is_not_re_held() {
        let id = Uuid::new_v4();
        // We resolved Title locally, knowing the peer's version; the peer
        // hasn't adopted yet (values still differ). We must keep our value
        // with the badge clear — re-holding would re-badge a conflict we
        // already settled.
        let theirs = forked(id, ("T", "p0"), 1000, ("T-THEIRS", "p0"));
        let mine = knowing_a_deleted(forked(id, ("T", "p0"), 1000, ("T-MINE", "p0")), &theirs);
        let local = with_resolution(vault_of(vec![mine]), id, "Title", 2000);
        let peer = vault_of(vec![theirs]);
        let (conn, outcome) = run(&local, "peerB", &peer);
        assert!(
            outcome.conflicted.is_empty(),
            "we already resolved → don't re-hold"
        );
        assert!(
            outcome.auto_merged.is_empty(),
            "local keeps its value, no advance"
        );
        assert_eq!(conflict_rows_for(&conn, id), 0, "badge stays clear");
        assert_eq!(
            local_title(&conn, id),
            "T-MINE",
            "local keeps its chosen value"
        );
        assert_eq!(
            history_titles(&conn, id),
            vec!["T"],
            "the version deleted here stays deleted"
        );
    }

    #[test]
    fn stale_local_resolution_reopens_on_fresh_peer_edit() {
        let id = Uuid::new_v4();
        // We resolved Title at t=2000. THEN the peer made a *fresh* edit
        // (mtime 3000) producing a new divergence the old record never covered.
        // The stale resolution must NOT suppress it — a genuine new conflict is
        // parked. Regression: a once-resolved entry permanently muted every
        // future conflict, and only on the resolver's side (the other peer,
        // lacking the record, parked) — the soak asymmetry on re-edited entries.
        let local = with_resolution(
            vault_of(vec![forked(id, ("T", "p0"), 1000, ("T-MINE", "p0"))]),
            id,
            "Title",
            2000,
        );
        let mut peer_entry = forked(id, ("T", "p0"), 1000, ("T-THEIRS-NEW", "p0"));
        peer_entry.times = ts(3000); // peer edited AFTER our resolution
        let peer = vault_of(vec![peer_entry]);
        let (conn, outcome) = run(&local, "peerB", &peer);
        assert_eq!(
            outcome.conflicted,
            vec![id],
            "fresh peer edit after our resolution re-opens the conflict"
        );
        assert!(
            outcome.auto_merged.is_empty(),
            "re-opened conflict holds open, no silent adopt"
        );
        assert_eq!(conflict_rows_for(&conn, id), 1);
    }

    /// `(local, peer)` with a title clash, each stamped at `secs`.
    fn title_clash(id: Uuid, secs: i64) -> (Entry, Entry) {
        let mut mine = forked(id, ("T", "p0"), 1000, ("T-MINE", "p0"));
        let mut theirs = forked(id, ("T", "p0"), 1000, ("T-THEIRS", "p0"));
        mine.times = ts(secs);
        theirs.times = ts(secs);
        (mine, theirs)
    }

    #[test]
    fn a_resolution_that_never_saw_the_other_version_holds_the_conflict_open() {
        // The other side's edit is older than the resolution, but the
        // resolver's copy doesn't know it: it was made while the two were
        // apart. Neither side may replace the other's.
        for resolved_by_peer in [false, true] {
            let id = Uuid::new_v4();
            let (mine, theirs) = title_clash(id, 1500);
            let (mut local, mut peer) = (vault_of(vec![mine]), vault_of(vec![theirs]));
            if resolved_by_peer {
                peer = with_resolution(peer, id, "Title", 2000);
            } else {
                local = with_resolution(local, id, "Title", 2000);
            }
            let (conn, outcome) = run(&local, "peerB", &peer);
            assert_eq!(outcome.conflicted, vec![id], "by peer: {resolved_by_peer}");
            assert!(outcome.auto_merged.is_empty(), "{outcome:?}");
            assert_eq!(conflict_rows_for(&conn, id), 1);
            assert_eq!(local_title(&conn, id), "T-MINE");
        }
    }

    #[test]
    fn a_held_clash_teaches_an_old_resolution_nothing() {
        // We resolved some earlier clash on the entry, and have edited since.
        // A clash with a second device is held. That device had deleted a
        // version from its history which a third device still has live. Nobody
        // here has seen that version, so a clash with it is held as well.
        let id = Uuid::new_v4();
        let (mine, second) = title_clash(id, 1500);
        let mut third = forked(id, ("T", "p0"), 1000, ("T-THIRD", "p0"));
        third.times = ts(1600);
        let second = vault_of(vec![knowing_a_deleted(second, &third)]);
        let a = with_resolution(vault_of(vec![mine]), id, "Title", 2000);

        let (on_a, outcome) = run(&a, "second", &second);
        assert_eq!(outcome.conflicted, vec![id]);
        let a = crate::projection::project(&on_a, &TestProtector).expect("project");
        let (on_a, outcome) = run(&a, "third", &vault_of(vec![third]));
        assert_eq!(outcome.conflicted, vec![id], "{outcome:?}");
        assert_eq!(local_title(&on_a, id), "T-MINE");
    }

    #[test]
    fn a_held_clash_still_takes_a_deletion_of_a_version_we_hold() {
        let id = Uuid::new_v4();
        let (mut mine, theirs) = title_clash(id, 1500);
        let scrubbed = snap(id, "OLD-SECRET", "p0", 1200);
        mine.history.push(scrubbed.clone());
        let peer = vault_of(vec![knowing_a_deleted(theirs, &scrubbed)]);
        let (conn, outcome) = run(&vault_of(vec![mine]), "peerB", &peer);
        assert_eq!(outcome.conflicted, vec![id]);
        assert_eq!(outcome.history_pruned, vec![id]);
        assert_eq!(history_titles(&conn, id), vec!["T"]);
    }

    #[test]
    fn a_resolution_settles_a_future_dated_version_it_knows() {
        // The losing edit is dated after the resolution (a fast clock). What
        // the resolver knew decides, not the times.
        let id = Uuid::new_v4();
        let (mine, theirs) = title_clash(id, 9_000);
        let theirs = knowing_a_deleted(theirs, &mine);
        let peer = with_resolution(vault_of(vec![theirs]), id, "Title", 2000);
        let (conn, outcome) = run(&vault_of(vec![mine]), "peerB", &peer);
        assert!(outcome.conflicted.is_empty(), "{outcome:?}");
        assert_eq!(local_title(&conn, id), "T-THEIRS");
    }

    #[test]
    fn resolutions_that_disagree_settle_on_one_side_for_both_replicas() {
        // Each side resolved the clash its own way and deleted the version it
        // turned down, so each knows the other's. The later resolution wins,
        // and a tie goes one way too, whichever replica does the merging.
        for (mine_at, theirs_at, expected) in [
            (2000, 3000, Some("T-THEIRS")),
            (3000, 2000, Some("T-MINE")),
            (2000, 2000, None),
        ] {
            let id = Uuid::new_v4();
            let (mine, theirs) = title_clash(id, 1500);
            let a = with_resolution(
                vault_of(vec![knowing_a_deleted(mine.clone(), &theirs)]),
                id,
                "Title",
                mine_at,
            );
            let b = with_resolution(
                vault_of(vec![knowing_a_deleted(theirs, &mine)]),
                id,
                "Title",
                theirs_at,
            );
            let (on_a, a_outcome) = run(&a, "b", &b);
            let (on_b, b_outcome) = run(&b, "a", &a);
            assert!(a_outcome.conflicted.is_empty(), "{a_outcome:?}");
            assert!(b_outcome.conflicted.is_empty(), "{b_outcome:?}");
            let settled = local_title(&on_a, id);
            assert_eq!(settled, local_title(&on_b, id), "{mine_at} v {theirs_at}");
            if let Some(expected) = expected {
                assert_eq!(settled, expected);
            }
        }
    }

    /// Two devices that resolved one clash apart: each live version sits in the
    /// other's history, under `older` records only that device holds.
    fn each_kept_its_own(id: Uuid, older: (usize, usize)) -> (Entry, Entry) {
        let side = |live_title: &str, other_title: &str, tag: &str, older: usize| {
            let mut history = vec![snap(id, "T", "p0", 1000)];
            for n in 0..older {
                let title = format!("{tag}{n}");
                history.push(snap(
                    id,
                    &title,
                    "p0",
                    1001 + i64::try_from(n).expect("small"),
                ));
            }
            history.push(snap(id, other_title, "p0", 1500));
            live(id, live_title, "p0", 1500, history)
        };
        (
            side("T-MINE", "T-THEIRS", "a", older.0),
            side("T-THEIRS", "T-MINE", "b", older.1),
        )
    }

    /// `a` and `b` pulling in turn end on one title, each merging what the
    /// other's pull left. `a` pulls first.
    fn settled_title(a: &Vault, b: &Vault, id: Uuid) -> String {
        let (on_a, a_outcome) = run(a, "b", b);
        assert!(a_outcome.conflicted.is_empty(), "{a_outcome:?}");
        let a_after = crate::projection::project(&on_a, &TestProtector).expect("project");
        let (on_b, b_outcome) = run(b, "a", &a_after);
        assert!(b_outcome.conflicted.is_empty(), "{b_outcome:?}");
        let settled = local_title(&on_a, id);
        assert_eq!(
            settled,
            local_title(&on_b, id),
            "the two keep different values"
        );
        settled
    }

    #[test]
    fn versions_that_replaced_each_other_go_by_the_later_resolution() {
        for (mine_at, theirs_at, expected) in [(2000, 3000, "T-THEIRS"), (3000, 2000, "T-MINE")] {
            for older in [(0, 0), (0, 3), (3, 0)] {
                let id = Uuid::new_v4();
                let (mine, theirs) = each_kept_its_own(id, older);
                let a = with_resolution(vault_of(vec![mine]), id, "Title", mine_at);
                let b = with_resolution(vault_of(vec![theirs]), id, "Title", theirs_at);
                assert_eq!(settled_title(&a, &b, id), expected, "{older:?}");
                assert_eq!(settled_title(&b, &a, id), expected, "{older:?}, b first");
            }
        }
    }

    #[test]
    fn versions_that_replaced_each_other_settle_with_no_resolution_to_go_by() {
        // Nothing says which one the user meant, so the merge guesses. Both
        // must guess alike, though the first pull could have folded histories.
        for older in [(0, 0), (0, 1), (1, 0), (0, 3), (3, 0), (2, 3)] {
            let id = Uuid::new_v4();
            let (mine, theirs) = each_kept_its_own(id, older);
            let (a, b) = (vault_of(vec![mine]), vault_of(vec![theirs]));
            // Whichever side the guess keeps leaves the other's copy unsettled,
            // whether or not a fold would have moved the guess.
            let kept_mine = run(&a, "b", &b).1;
            let kept_theirs = run(&b, "a", &a).1;
            assert_eq!(
                [kept_mine.left_for_peer, kept_theirs.left_for_peer].concat(),
                vec![id],
                "{older:?}: exactly one side stays, and it waits"
            );
            settled_title(&a, &b, id);
            settled_title(&b, &a, id);
        }
    }

    #[test]
    fn versions_that_replaced_each_other_settle_alike_once_deleted_from_the_history() {
        // As above, but one side or both also deleted the version it turned
        // down, which still counts as a shared ancestor. The later resolution
        // decides, and with none both must guess alike.
        let scrub = |holder: Entry, title: &str| {
            let (gone, kept) = holder
                .history
                .iter()
                .cloned()
                .partition::<Vec<_>, _>(|h| h.title == title);
            let mut holder = knowing_a_deleted(holder, &gone[0]);
            holder.history = kept;
            holder
        };
        let resolutions = [
            (Some((2000, 3000)), Some("T-THEIRS")),
            (Some((3000, 2000)), Some("T-MINE")),
            (None, None),
        ];
        for (resolved_at, expected) in resolutions {
            for (mine_scrubs, theirs_scrubs) in [(true, true), (true, false), (false, true)] {
                for older in [(0, 0), (0, 3), (3, 0)] {
                    let id = Uuid::new_v4();
                    let (mut mine, mut theirs) = each_kept_its_own(id, older);
                    if mine_scrubs {
                        mine = scrub(mine, "T-THEIRS");
                    }
                    if theirs_scrubs {
                        theirs = scrub(theirs, "T-MINE");
                    }
                    let (mut a, mut b) = (vault_of(vec![mine]), vault_of(vec![theirs]));
                    if let Some((mine_at, theirs_at)) = resolved_at {
                        a = with_resolution(a, id, "Title", mine_at);
                        b = with_resolution(b, id, "Title", theirs_at);
                    }
                    let case = format!("{resolved_at:?} {mine_scrubs} {theirs_scrubs} {older:?}");
                    let settled = settled_title(&a, &b, id);
                    assert_eq!(settled_title(&b, &a, id), settled, "{case}, b first");
                    if let Some(expected) = expected {
                        assert_eq!(settled, expected, "{case}");
                    }
                }
            }
        }
    }

    #[test]
    fn a_copy_that_has_yet_to_take_our_version_is_not_done_with() {
        // What the peer decides from must stay as it was when we kept our
        // version, so the copy has to be met again until the peer has moved.
        let id = Uuid::new_v4();
        let (mine, theirs) = each_kept_its_own(id, (0, 2));
        let before = mine.history.len();
        let a = with_resolution(vault_of(vec![mine]), id, "Title", 3000);
        let b = with_resolution(vault_of(vec![theirs]), id, "Title", 2000);
        let (on_a, a_outcome) = run(&a, "b", &b);
        assert_eq!(a_outcome.left_for_peer, vec![id]);
        assert!(a_outcome.history_pruned.is_empty(), "{a_outcome:?}");
        assert_eq!(history_titles(&on_a, id).len(), before);

        let (on_b, b_outcome) = run(&b, "a", &a);
        assert!(b_outcome.left_for_peer.is_empty(), "{b_outcome:?}");
        let b_after = crate::projection::project(&on_b, &TestProtector).expect("project");
        let (on_a, a_outcome) = run(&a, "b", &b_after);
        assert!(a_outcome.left_for_peer.is_empty(), "{a_outcome:?}");
        assert!(
            history_titles(&on_a, id).iter().any(|t| t == "b0"),
            "what was left with the peer comes in once it has taken ours"
        );
    }

    #[test]
    fn a_change_from_a_third_device_does_not_split_versions_that_replaced_each_other() {
        // Both took a third device's change to the notes after resolving apart,
        // so neither live version is in the other's history any more.
        for older in [(0, 0), (0, 1), (1, 0), (0, 3), (3, 0), (2, 3)] {
            let id = Uuid::new_v4();
            let (mine, theirs) = each_kept_its_own(id, older);
            let with_note = |mut e: Entry| {
                let mut before = e.clone();
                before.history.clear();
                e.history.push(before);
                e.notes = "from a third device".into();
                e.times = ts(1600);
                e
            };
            let (a, b) = (
                vault_of(vec![with_note(mine)]),
                vault_of(vec![with_note(theirs)]),
            );
            settled_title(&a, &b, id);
            settled_title(&b, &a, id);
        }
    }

    // ── Phase 5b: cross-peer deletes / tombstones ──────────────────────────

    #[test]
    fn peer_tombstone_propagates_delete() {
        let id = Uuid::new_v4();
        // Local last edited X at t=1000; the peer deleted it later at t=2000.
        let local = vault_of(vec![entry_at(id, "X", 1000)]);
        let peer = vault_with_tombstones(vec![], vec![tombstone(id, 2000)]);
        let (conn, outcome) = run(&local, "peerB", &peer);
        assert_eq!(outcome.deleted, vec![id], "peer delete propagated");
        assert!(
            outcome.auto_merged.is_empty(),
            "got {:?}",
            outcome.auto_merged
        );
        assert!(
            outcome.conflicted.is_empty(),
            "got {:?}",
            outcome.conflicted
        );
        assert!(!local_entry_exists(&conn, id), "entry removed locally");
        assert_eq!(
            tombstone_rows(&conn, id),
            1,
            "tombstone unioned for onward propagation"
        );
    }

    #[test]
    fn edit_vs_delete_keeps_local_edit() {
        let id = Uuid::new_v4();
        // We edited X at t=3000; the peer deleted it earlier at t=2000 → the
        // edit wins (conservative: never silently drop a live edit).
        let local = vault_of(vec![entry_at(id, "X-edited", 3000)]);
        let peer = vault_with_tombstones(vec![], vec![tombstone(id, 2000)]);
        let (conn, outcome) = run(&local, "peerB", &peer);
        assert!(outcome.deleted.is_empty(), "edit wins → not deleted");
        assert!(local_entry_exists(&conn, id), "local edit kept");
        assert_eq!(local_title(&conn, id), "X-edited");
        assert_eq!(
            tombstone_rows(&conn, id),
            0,
            "no tombstone against a live entry (cross-client re-delete hazard)"
        );
    }

    #[test]
    fn local_only_add_absent_on_peer_is_kept() {
        let id = Uuid::new_v4();
        // We added X; the peer simply hasn't seen it (no tombstone) → keep it.
        let local = vault_of(vec![entry_at(id, "X", 1000)]);
        let peer = vault_of(vec![]);
        let (conn, outcome) = run(&local, "peerB", &peer);
        assert!(outcome.deleted.is_empty(), "no tombstone → not a delete");
        assert!(local_entry_exists(&conn, id), "local-only add kept");
        assert_eq!(tombstone_rows(&conn, id), 0);
    }

    #[test]
    fn orphan_tombstone_is_unioned() {
        let absent = Uuid::new_v4();
        // Neither side holds `absent` live; the peer carries its tombstone. We
        // adopt it so the deletion keeps propagating, without touching an entry.
        let local = vault_of(vec![]);
        let peer = vault_with_tombstones(vec![], vec![tombstone(absent, 4000)]);
        let (conn, outcome) = run(&local, "peerB", &peer);
        assert!(outcome.deleted.is_empty(), "got {:?}", outcome.deleted);
        assert!(outcome.added.is_empty(), "got {:?}", outcome.added);
        assert!(
            outcome.auto_merged.is_empty(),
            "got {:?}",
            outcome.auto_merged
        );
        assert_eq!(tombstone_rows(&conn, absent), 1, "orphan tombstone unioned");
    }

    #[test]
    fn stale_peer_does_not_resurrect_deleted_entry() {
        let id = Uuid::new_v4();
        // We deleted X at t=3000. The peer still has a stale copy edited at
        // t=2000 (before our delete) → it must NOT come back (no zombie).
        let local = vault_with_tombstones(vec![], vec![tombstone(id, 3000)]);
        let peer = vault_of(vec![entry_at(id, "X-stale", 2000)]);
        let (conn, outcome) = run(&local, "peerB", &peer);
        assert!(outcome.added.is_empty(), "stale peer copy not resurrected");
        assert!(!local_entry_exists(&conn, id), "entry stays deleted");
        assert_eq!(tombstone_rows(&conn, id), 1, "our tombstone is retained");
    }

    #[test]
    fn peer_edit_after_delete_resurrects_entry() {
        let id = Uuid::new_v4();
        // We deleted X at t=2000. The peer edited it later at t=3000 → edit
        // wins: X comes back and our tombstone is scrubbed.
        let local = vault_with_tombstones(vec![], vec![tombstone(id, 2000)]);
        let peer = vault_of(vec![entry_at(id, "X-revived", 3000)]);
        let (conn, outcome) = run(&local, "peerB", &peer);
        assert_eq!(
            outcome.added,
            vec![id],
            "peer's newer edit resurrects the entry"
        );
        assert!(local_entry_exists(&conn, id));
        assert_eq!(local_title(&conn, id), "X-revived");
        assert_eq!(
            tombstone_rows(&conn, id),
            0,
            "tombstone scrubbed on resurrection (never live entry + tombstone)"
        );
    }

    // ── Lossless history fold ────────────────────────────────────────────

    /// A history snapshot `(title, password)` stamped `secs`.
    fn snap(id: Uuid, title: &str, password: &str, secs: i64) -> Entry {
        let mut e = Entry::empty(EntryId(id));
        e.title = title.into();
        e.password = password.into();
        e.times = ts(secs);
        e
    }

    /// A live entry `(title, password)` stamped `secs` carrying `history`.
    fn live(id: Uuid, title: &str, password: &str, secs: i64, history: Vec<Entry>) -> Entry {
        let mut e = snap(id, title, password, secs);
        e.history = history;
        e
    }

    /// The titles of an entry's persisted history snapshots, oldest first.
    fn history_titles(conn: &Connection, uuid: Uuid) -> Vec<String> {
        let mut stmt = conn
            .prepare(
                "SELECT snapshot_json FROM entry_history \
                 WHERE entry_uuid = ?1 ORDER BY history_index",
            )
            .expect("prepare history");
        stmt.query_map(params![uuid.to_string()], |r| r.get::<_, String>(0))
            .expect("query history")
            .map(|json| {
                let snapshot: serde_json::Value =
                    serde_json::from_str(&json.expect("row")).expect("snapshot json");
                snapshot["title"].as_str().expect("title").to_owned()
            })
            .collect()
    }

    fn history_rows(conn: &Connection, uuid: Uuid) -> i64 {
        conn.query_row(
            "SELECT COUNT(*) FROM entry_history WHERE entry_uuid = ?1",
            params![uuid.to_string()],
            |r| r.get(0),
        )
        .expect("count history rows")
    }

    fn has_history_tombstone_row(conn: &Connection, uuid: Uuid) -> bool {
        conn.query_row(
            "SELECT COUNT(*) FROM entry_custom_data WHERE entry_uuid = ?1 AND key = ?2",
            params![uuid.to_string(), keepass_merge::TOMBSTONE_CUSTOM_DATA_KEY],
            |r| r.get::<_, i64>(0),
        )
        .expect("count tombstone rows")
            > 0
    }

    #[test]
    fn adopted_peer_edit_carries_peer_history() {
        // Local forked before the peer's edits: live p0, no history. The peer
        // edited twice (history [p0, p1], live p2).
        let id = Uuid::new_v4();
        let local = vault_of(vec![live(id, "T", "p0", 1000, vec![])]);
        let peer = vault_of(vec![live(
            id,
            "T",
            "p2",
            3000,
            vec![snap(id, "T", "p0", 1000), snap(id, "T", "p1", 2000)],
        )]);
        let (conn, outcome) = run(&local, "peerB", &peer);
        assert_eq!(outcome.auto_merged, vec![id]);
        assert_eq!(outcome.history_pruned, vec![id]);
        // The peer's {p0, p1}; local's pre-merge snapshot (p0 @1000) is the
        // same version as the peer's p0 and dedups into it.
        assert_eq!(history_rows(&conn, id), 2);
    }

    #[test]
    fn auto_merge_snapshots_local_pre_merge_state() {
        // Different fields on each side: local retitled, the peer changed the
        // password. The merge overwrites local's (TL, p0) version, so that
        // version must land in history beside the shared base.
        let id = Uuid::new_v4();
        let base = snap(id, "T", "p0", 1000);
        let local = vault_of(vec![live(id, "TL", "p0", 2000, vec![base.clone()])]);
        let peer = vault_of(vec![live(id, "T", "p1", 3000, vec![base])]);
        let (conn, outcome) = run(&local, "peerB", &peer);
        assert_eq!(outcome.auto_merged, vec![id]);
        assert_eq!(local_title(&conn, id), "TL");
        assert_eq!(
            history_rows(&conn, id),
            2,
            "base + local's pre-merge version"
        );
    }

    #[test]
    fn in_sync_entry_folds_peer_only_snapshot() {
        // Same live value; the peer's history holds a snapshot local lacks.
        // Content is InSync, but the snapshot is still folded in — and that
        // is a local change the caller must save.
        let id = Uuid::new_v4();
        let base = snap(id, "T", "p0", 1000);
        let local = vault_of(vec![live(id, "T", "p1", 3000, vec![base.clone()])]);
        let peer = vault_of(vec![live(
            id,
            "T",
            "p1",
            3000,
            vec![base, snap(id, "T", "px", 2000)],
        )]);
        let (conn, outcome) = run(&local, "peerB", &peer);
        assert_eq!(outcome.in_sync, 1);
        assert_eq!(outcome.history_pruned, vec![id]);
        assert_eq!(history_rows(&conn, id), 2);
    }

    #[test]
    fn identical_histories_write_nothing() {
        let id = Uuid::new_v4();
        let entry = live(id, "T", "p1", 3000, vec![snap(id, "T", "p0", 1000)]);
        let local = vault_of(vec![entry.clone()]);
        let peer = vault_of(vec![entry]);
        let (conn, outcome) = run(&local, "peerB", &peer);
        assert!(
            outcome.history_pruned.is_empty(),
            "got {:?}",
            outcome.history_pruned
        );
        assert_eq!(history_rows(&conn, id), 1);
    }

    #[test]
    fn folded_history_is_trimmed_to_the_converged_cap_with_tombstones() {
        // Each side holds a snapshot the other lacks; the union (3) exceeds the
        // cap of 2 both sides hold. The oldest is trimmed AND tombstoned, so
        // the next pull can't fold it back in.
        let id = Uuid::new_v4();
        let s1 = snap(id, "T", "s1", 1000);
        let mut local = vault_of(vec![live(
            id,
            "T",
            "p",
            4000,
            vec![s1.clone(), snap(id, "T", "s2", 2000)],
        )]);
        let mut peer = vault_of(vec![live(
            id,
            "T",
            "p",
            4000,
            vec![s1, snap(id, "T", "s3", 3000)],
        )]);
        local.meta.history_max_items = 2;
        peer.meta.history_max_items = 2;
        let (conn, outcome) = run(&local, "peerB", &peer);
        assert_eq!(outcome.history_pruned, vec![id]);
        assert_eq!(history_rows(&conn, id), 2);
        assert!(
            has_history_tombstone_row(&conn, id),
            "the trimmed snapshot must leave a quota_trim tombstone"
        );
    }

    #[test]
    fn a_peer_history_cap_of_zero_does_not_trim_local_history() {
        // Another client wrote "no history" (both caps 0) into the peer copy.
        // The merged cap is the more generous one, so the fold keeps every
        // snapshot and trims (and tombstones) nothing.
        let id = Uuid::new_v4();
        let history = vec![snap(id, "T", "s1", 1000), snap(id, "T", "s2", 2000)];
        let local = vault_of(vec![live(id, "T", "p", 4000, history.clone())]);
        let mut peer = vault_of(vec![live(id, "T", "p", 4000, history)]);
        peer.meta.history_max_items = 0;
        peer.meta.history_max_size = 0;
        let (conn, outcome) = run(&local, "peerB", &peer);
        assert!(
            outcome.history_pruned.is_empty(),
            "got {:?}",
            outcome.history_pruned
        );
        assert_eq!(history_rows(&conn, id), 2);
        assert!(!has_history_tombstone_row(&conn, id));
    }

    /// A tombstone list no build can parse: JSON, but not a list.
    const UNREADABLE_TOMBSTONES: &str = r#"{"not":"a tombstone list"}"#;

    fn with_tombstone_slot(mut e: Entry, value: &str) -> Entry {
        e.custom_data.push(keepass_core::model::CustomDataItem::new(
            keepass_merge::TOMBSTONE_CUSTOM_DATA_KEY.to_string(),
            value.to_string(),
            None,
        ));
        e
    }

    fn tombstone_slot(conn: &Connection, uuid: Uuid) -> Option<String> {
        conn.query_row(
            "SELECT value FROM entry_custom_data WHERE entry_uuid = ?1 AND key = ?2",
            params![uuid.to_string(), keepass_merge::TOMBSTONE_CUSTOM_DATA_KEY],
            |r| r.get(0),
        )
        .optional()
        .expect("read tombstone slot")
    }

    /// A tombstone list that doesn't parse, on either side, reads as empty:
    /// the entry merges like any other.
    #[test]
    fn an_unreadable_tombstone_list_does_not_hold_its_entry_back() {
        for (ours_damaged, theirs_damaged) in [(true, false), (false, true), (true, true)] {
            let id = Uuid::new_v4();
            let s1 = snap(id, "T", "s1", 1000);
            let damaged = |entry: Entry, damaged: bool| {
                if damaged {
                    with_tombstone_slot(entry, UNREADABLE_TOMBSTONES)
                } else {
                    entry
                }
            };
            let ours = live(id, "T", "p", 4000, vec![s1.clone()]);
            let history = vec![s1, snap(id, "T", "s2", 2000), snap(id, "T", "p", 4000)];
            let theirs = live(id, "T-PEER", "p", 5000, history);
            let local = vault_of(vec![damaged(ours, ours_damaged)]);
            let peer = vault_of(vec![damaged(theirs, theirs_damaged)]);
            let (conn, outcome) = run(&local, "peerB", &peer);
            assert_eq!(outcome.auto_merged, vec![id], "{outcome:?}");
            assert_eq!(local_title(&conn, id), "T-PEER");
            assert_eq!(history_rows(&conn, id), 3);
        }
    }

    /// Nor does one keep a version not chosen out of the history.
    #[test]
    fn a_version_not_chosen_is_kept_despite_an_unreadable_tombstone_list() {
        let id = Uuid::new_v4();
        let first = snap(id, "T", "first", 1000);
        let entry = live(id, "T", "p", 4000, vec![first.clone()]);
        let held = live(id, "HELD", "p", 3000, vec![first]);
        let kept = super::keep_in_history(
            &with_tombstone_slot(entry, UNREADABLE_TOMBSTONES),
            &mut Vec::new(),
            &with_tombstone_slot(held, UNREADABLE_TOMBSTONES),
            &[],
        )
        .expect("kept");
        assert_eq!(kept.title, "T");
        assert_eq!(kept.history.len(), 2);
        assert_eq!(kept.history[1].title, "HELD");
    }

    /// A version kept in the history keeps its own attachments, though the
    /// two sides' pools number them differently.
    #[test]
    fn a_version_not_chosen_keeps_its_own_attachments() {
        let id = Uuid::new_v4();
        let mut entry = live(id, "T", "p", 4000, vec![]);
        entry.attachments = vec![Attachment::new("a", 0)];
        let mut held = live(id, "HELD", "p", 3000, vec![]);
        held.attachments = vec![Attachment::new("a", 0), Attachment::new("b", 1)];
        let binary = |bytes: &[u8]| Binary::new(bytes.to_vec(), false);
        let mut pool = vec![binary(b"ours")];
        let theirs = [binary(b"theirs"), binary(b"ours")];
        let kept = super::keep_in_history(&entry, &mut pool, &held, &theirs).expect("kept");
        let bytes = |e: &Entry| -> Vec<Vec<u8>> {
            let ids = e.attachments.iter().map(|a| a.ref_id as usize);
            ids.map(|i| pool[i].data.clone()).collect()
        };
        assert_eq!(bytes(&kept), [b"ours".to_vec()]);
        assert_eq!(
            bytes(&kept.history[0]),
            [b"theirs".to_vec(), b"ours".to_vec()]
        );
    }

    /// An old version in the file that differs from the one held in its icon
    /// is no sign that the held one was chosen over.
    #[test]
    fn a_version_with_another_icon_does_not_settle_the_one_held() {
        let id = Uuid::new_v4();
        let version = |icon| {
            let mut e = live(id, "T", "p", 1000, vec![]);
            e.custom_icon_uuid = Some(icon);
            e
        };
        let (ours, theirs) = (Uuid::new_v4(), Uuid::new_v4());
        let held = super::HeldVersion::new(version(theirs), vec![]).expect("held");
        for (icon, settles) in [(ours, false), (theirs, true)] {
            let file = live(id, "T2", "p", 2000, vec![version(icon)]);
            let side = || super::ResolutionSide {
                entry: &file,
                binaries: &[],
                resolved_at: None,
            };
            let settled = super::file_settles(&held, side(), side()).expect("compare");
            assert_eq!(settled, settles);
        }
    }

    /// The list that does parse is the one the merged entry goes by, whichever
    /// side has it: the deletion it records is still carried out.
    #[test]
    fn a_readable_tombstone_list_wins_over_an_unreadable_one() {
        for ours_damaged in [true, false] {
            let id = Uuid::new_v4();
            let kept = snap(id, "T", "kept", 1000);
            let deleted = snap(id, "T", "deleted", 2000);
            let mut readable = live(id, "T", "p", 4000, vec![kept.clone()]);
            keepass_merge::add_history_tombstone(
                &mut readable,
                &deleted,
                &[],
                keepass_merge::TombstoneReason::UserDelete,
                None,
                chrono::DateTime::from_timestamp(4000, 0).expect("time"),
            )
            .expect("tombstone");
            let unreadable = with_tombstone_slot(
                live(id, "T", "p", 4000, vec![kept, deleted]),
                UNREADABLE_TOMBSTONES,
            );
            let (ours, theirs) = if ours_damaged {
                (unreadable, readable)
            } else {
                (readable, unreadable)
            };
            let (conn, _) = run(&vault_of(vec![ours]), "peerB", &vault_of(vec![theirs]));
            assert_eq!(history_rows(&conn, id), 1, "ours damaged: {ours_damaged}");
            let list = tombstone_slot(&conn, id).expect("the list that parses");
            assert!(
                serde_json::from_str::<Vec<serde_json::Value>>(&list).is_ok_and(|l| l.len() == 1)
            );
        }
    }

    /// A clash the peer resolved is settled by its answer, though the peer's
    /// list doesn't parse: its history shows that it knew our version.
    #[test]
    fn an_unreadable_tombstone_list_does_not_block_a_peer_resolution() {
        let id = Uuid::new_v4();
        let local = vault_of(vec![forked(id, ("T", "p0"), 1000, ("T-MINE", "p0"))]);
        let mut ours = local.root.entries[0].clone();
        ours.history.clear();
        let mut theirs = forked(id, ("T", "p0"), 1000, ("T-THEIRS", "p0"));
        theirs.history.push(ours);
        let theirs = with_tombstone_slot(theirs, UNREADABLE_TOMBSTONES);
        let peer = with_resolution(vault_of(vec![theirs]), id, "Title", 2000);
        let (conn, outcome) = run(&local, "peerB", &peer);
        assert!(outcome.conflicted.is_empty(), "{outcome:?}");
        assert_eq!(local_title(&conn, id), "T-THEIRS");
        assert_eq!(conflict_rows_for(&conn, id), 0);
    }

    #[test]
    fn a_peer_history_ref_that_addresses_nothing_does_not_pick_up_a_local_attachment() {
        // The peer's history record names binary 0, but the peer's pool is
        // empty. Folded unrebound, that ref would address the local pool's
        // binary 0: another entry's attachment, stored against this history.
        let id = Uuid::new_v4();
        let mut other = snap(Uuid::new_v4(), "Other", "o", 1000);
        other.attachments = vec![Attachment::new("secret.txt", 0)];
        let mut local = vault_of(vec![live(id, "T", "p", 4000, vec![]), other]);
        local.binaries = vec![Binary::new(b"LOCAL-SECRET".to_vec(), false)];

        let mut dangling = snap(id, "T", "s1", 2000);
        dangling.attachments = vec![Attachment::new("draft.txt", 0)];
        let peer = vault_of(vec![live(id, "T", "p", 4000, vec![dangling])]);
        let (conn, _) = run(&local, "peerB", &peer);

        let json: String = conn
            .query_row(
                "SELECT snapshot_json FROM entry_history WHERE entry_uuid = ?1",
                params![id.to_string()],
                |r| r.get(0),
            )
            .expect("the peer's snapshot was folded in");
        let snapshot: serde_json::Value = serde_json::from_str(&json).expect("snapshot json");
        assert_eq!(
            snapshot["attachments"],
            serde_json::json!([]),
            "got {snapshot}"
        );
    }

    #[test]
    fn held_conflict_does_not_fold_peer_history() {
        // Both sides changed the password → held. The peer's history carries
        // an intermediate version local never incorporated; folding it in
        // would hand classify a false, later common ancestor.
        let id = Uuid::new_v4();
        let base = snap(id, "T", "p0", 1000);
        let local = vault_of(vec![live(id, "T", "pL", 3000, vec![base.clone()])]);
        let peer = vault_of(vec![live(
            id,
            "T",
            "pP",
            3000,
            vec![base, snap(id, "TP", "p0", 2000)],
        )]);
        let (conn, outcome) = run(&local, "peerB", &peer);
        assert_eq!(outcome.conflicted, vec![id]);
        assert!(
            outcome.history_pruned.is_empty(),
            "got {:?}",
            outcome.history_pruned
        );
        assert_eq!(history_rows(&conn, id), 1, "only local's own base");
    }

    #[test]
    fn auto_merge_with_peer_behind_records_no_snapshot() {
        // Only the peer is behind (still at the base local moved off), so
        // the merge leaves local's version as it is. A snapshot of it would
        // be a copy of the live version in history.
        let id = Uuid::new_v4();
        let local = vault_of(vec![live(
            id,
            "T",
            "p1",
            2000,
            vec![snap(id, "T", "p0", 1000)],
        )]);
        let peer = vault_of(vec![live(id, "T", "p0", 1000, vec![])]);
        let (conn, _) = run(&local, "peerB", &peer);
        assert_eq!(history_rows(&conn, id), 1, "no copy of the live version");
    }

    #[test]
    fn icon_only_auto_merge_records_no_snapshot() {
        // The peer only set an icon. The icon is no part of version identity,
        // so local's pre-merge state is the same version as the merged one.
        let id = Uuid::new_v4();
        let base = snap(id, "T", "p0", 1000);
        // Local's mtime differs from the peer's base record, so a snapshot
        // would NOT dedup into it — the gate alone keeps it out.
        let local = vault_of(vec![live(id, "T", "p0", 1500, vec![])]);
        let mut peer_entry = live(id, "T", "p0", 2000, vec![base]);
        peer_entry.custom_icon_uuid = Some(Uuid::new_v4());
        let peer = vault_of(vec![peer_entry]);
        let (conn, outcome) = run(&local, "peerB", &peer);
        assert_eq!(outcome.auto_merged, vec![id], "the icon was adopted");
        assert_eq!(
            history_rows(&conn, id),
            1,
            "the peer's base only — no snapshot of local's (same) version"
        );
    }

    #[test]
    fn pre_merge_snapshot_skips_a_version_already_recorded() {
        // Local only changed the icon since the base (a new mtime, same
        // version); the peer changed the password and snapshotted the base.
        // Snapshotting local would record the base version a second time.
        let id = Uuid::new_v4();
        let base = snap(id, "T", "p0", 1000);
        let mut local_entry = live(id, "T", "p0", 1500, vec![]);
        local_entry.custom_icon_uuid = Some(Uuid::new_v4());
        let local = vault_of(vec![local_entry]);
        let peer = vault_of(vec![live(id, "T", "p1", 3000, vec![base])]);
        let (conn, outcome) = run(&local, "peerB", &peer);
        assert_eq!(outcome.auto_merged, vec![id]);
        assert_eq!(history_rows(&conn, id), 1, "the base version, once");
    }

    #[test]
    fn attachment_only_auto_merge_snapshots_local_pre_merge_state() {
        // Fields untouched on both sides; local added attachment `a`, the peer
        // added `b`. The adopted `b` rides beside `merged`, so the version
        // local held (with `a` only) is still overwritten and must be kept.
        use keepass_core::model::{Attachment, Binary};
        let id = Uuid::new_v4();
        let base = snap(id, "T", "p0", 1000);
        let mut local_entry = live(id, "T", "p0", 1500, vec![base.clone()]);
        local_entry.attachments = vec![Attachment::new("a".to_string(), 0)];
        let mut local = vault_of(vec![local_entry]);
        local.binaries = vec![Binary::new(b"aaa".to_vec(), false)];
        let mut peer_entry = live(id, "T", "p0", 2000, vec![base]);
        peer_entry.attachments = vec![Attachment::new("b".to_string(), 0)];
        let mut peer = vault_of(vec![peer_entry]);
        peer.binaries = vec![Binary::new(b"bbb".to_vec(), false)];
        let (conn, outcome) = run(&local, "peerB", &peer);
        assert_eq!(outcome.auto_merged, vec![id]);
        assert_eq!(
            history_rows(&conn, id),
            2,
            "base + local's pre-merge version"
        );
    }

    fn with_doc(mut e: Entry) -> Entry {
        e.attachments = vec![keepass_core::model::Attachment::new("doc".to_string(), 0)];
        e
    }

    fn doc_pool(protected: bool) -> Vec<keepass_core::model::Binary> {
        vec![keepass_core::model::Binary::new(
            b"doc-bytes".to_vec(),
            protected,
        )]
    }

    fn doc_blob_protected(conn: &Connection) -> bool {
        let sha: [u8; 32] = <sha2::Sha256 as sha2::Digest>::digest(b"doc-bytes").into();
        conn.query_row(
            "SELECT protected FROM attachment_blob WHERE sha256 = ?1",
            params![sha.as_slice()],
            |r| r.get::<_, i64>(0),
        )
        .expect("doc blob")
            == 1
    }

    /// The Protected flag is part of an entry's content hash. A replica
    /// whose pool lacks it (its mirror predates the flag) must still find
    /// the shared ancestor, so two one-sided edits merge rather than park.
    #[test]
    fn a_protected_flag_one_side_lacks_does_not_split_the_ancestor() {
        let id = Uuid::new_v4();
        let base = with_doc(snap(id, "T", "p0", 1000));
        let mut local = vault_of(vec![with_doc(live(
            id,
            "T2",
            "p0",
            1500,
            vec![base.clone()],
        ))]);
        local.binaries = doc_pool(false);
        let mut peer = vault_of(vec![with_doc(live(id, "T", "p1", 2000, vec![base]))]);
        peer.binaries = doc_pool(true);
        let (conn, outcome) = run(&local, "peerB", &peer);
        assert_eq!(outcome.conflicted, Vec::<Uuid>::new(), "no conflict parked");
        assert_eq!(conflict_rows_for(&conn, id), 0);
        assert_eq!(outcome.auto_merged, vec![id]);
        assert!(doc_blob_protected(&conn), "local's pool took the flag");
    }

    /// Raising a pool flag changes what local's file holds, so the pass
    /// reports the entry for a save even when its version is in sync.
    #[test]
    fn raising_a_protected_flag_is_reported_as_a_local_change() {
        let id = Uuid::new_v4();
        let mut local = vault_of(vec![with_doc(live(id, "T", "p0", 1000, vec![]))]);
        local.binaries = doc_pool(false);
        let mut peer = local.clone();
        peer.binaries = doc_pool(true);
        let (conn, outcome) = run(&local, "peerB", &peer);
        assert_eq!(outcome.conflicted, Vec::<Uuid>::new());
        assert_eq!(outcome.auto_merged, vec![id]);
        assert!(doc_blob_protected(&conn));
    }

    fn mtime(e: &Entry) -> Option<chrono::DateTime<chrono::Utc>> {
        e.times.last_modification_time
    }

    #[test]
    fn advanced_mtime_keeps_local_when_only_the_peer_is_behind() {
        let id = Uuid::new_v4();
        let local = entry_at(id, "mine", 300);
        let peer = entry_at(id, "old", 100);
        let merged = super::with_advanced_mtime(local.clone(), false, &local, &peer);
        assert_eq!(mtime(&merged), mtime(&local));
    }

    #[test]
    fn advanced_mtime_takes_the_peers_time_when_adopting_its_version() {
        let id = Uuid::new_v4();
        let local = entry_at(id, "old", 100);
        let peer = entry_at(id, "new", 300);
        let mut merged = local.clone();
        merged.title = "new".into();
        let merged = super::with_advanced_mtime(merged, true, &local, &peer);
        assert_eq!(mtime(&merged), mtime(&peer));
    }

    #[test]
    fn advanced_mtime_steps_past_both_when_both_sides_contributed() {
        let id = Uuid::new_v4();
        let mut local = entry_at(id, "t", 300);
        local.notes = "from local".into();
        let mut peer = entry_at(id, "t", 200);
        peer.username = "from peer".into();
        let mut merged = local.clone();
        merged.username = "from peer".into();
        let merged = super::with_advanced_mtime(merged, true, &local, &peer);
        assert_eq!(
            mtime(&merged),
            chrono::DateTime::<chrono::Utc>::from_timestamp(301, 0),
            "strictly newer than both inputs, and the same on either replica"
        );
    }

    #[test]
    fn advanced_mtime_saturates_on_a_peers_extreme_time() {
        let id = Uuid::new_v4();
        let mut local = entry_at(id, "t", 100);
        local.notes = "from local".into();
        let mut peer = entry_at(id, "t", 0);
        peer.times.last_modification_time = Some(chrono::DateTime::<chrono::Utc>::MAX_UTC);
        peer.username = "from peer".into();
        let mut merged = local.clone();
        merged.username = "from peer".into();
        let merged = super::with_advanced_mtime(merged, true, &local, &peer);
        assert_eq!(
            mtime(&merged),
            Some(chrono::DateTime::<chrono::Utc>::MAX_UTC)
        );
    }
}
