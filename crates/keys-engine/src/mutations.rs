//! Per-row mutation API.
//!
//! Phase 4.1 lands the engine-side mutation surface. Every mutation
//! runs inside a single `SQLite` transaction, refreshes the relevant
//! `modified_at`, and maintains derived columns (`url_host`,
//! `password_strength_bucket`, `password_entropy`,
//! `password_fingerprint`) when protected fields change.
//!
//! Event emission for the Phase 4.3 change-bus lives on
//! [`crate::Engine`] — the mutation functions here return the small
//! outcome structs the engine needs to construct events (previous group
//! for a deleted entry, the cascade list for a recursive group delete,
//! etc.), and the engine fires events after the commit returns.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use std::collections::HashMap;

use keepass_core::crypto::compression::{DEFAULT_LIMIT_BYTES, compress};
use keepass_core::error::SaveTooLarge;
use keepass_core::format::{CompressionFlags, Version};
use keepass_core::model::CustomDataItem;
use keepass_core::protector::{FieldProtector, SessionKey, open_with_key, seal_with_key};
use keepass_core::xml::{MAX_GROUP_DEPTH, MAX_KDBX3_BINARY_POOL_BYTES};
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use secrecy::{ExposeSecret, SecretString};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::error::{EngineError, ProjectionError, RevealError};
use crate::fingerprint;
use crate::history_snapshot::{
    HistoryAttachmentIo, HistoryCustomDataItemIo, HistoryCustomFieldIo, HistorySnapshotIo,
};
use crate::model::{
    AttachmentEdits, EntryRevision, EntrySave, EntryUpdate, GroupDiscardFate, GroupDiscardPlan,
    GroupRestore, GroupRestorePlacement, GroupUpdate, IconRef, NewEntryFields, NewGroupFields,
    PermanentDelete,
};
use crate::strength;
use crate::totp;
use crate::util::PASSWORD_FIELD;
use crate::util::codec::{b64_decode, b64_encode, bytes_to_hex, hex_to_bytes};
use crate::util::sql::{
    clamp_ms_to_kdbx_range, entry_exists, group_exists, parse_host, stamp_over, tombstone_exists,
    upsert_tag,
};
use hmac::{KeyInit, Mac};

/// Outcome of [`delete_entry`] — carries the pre-delete group so the
/// engine can populate an [`crate::events::EntryDeletionInfo`].
#[derive(Debug)]
pub(crate) struct DeleteEntryOutcome {
    pub previous_group: Uuid,
}

/// What [`recycle_entry`] did to the entry.
#[derive(Debug)]
pub(crate) enum RecycleEntryOutcome {
    /// The entry is in the recycle bin: moved there now, or there already.
    InRecycleBin,
    /// The vault has no bin and keeps none, so the entry was deleted
    /// permanently, as [`delete_entry`] deletes it.
    DeletedPermanently(DeleteEntryOutcome),
}

/// Outcome of [`move_entry`] — carries both endpoints so the engine can
/// populate an [`crate::events::EntryMove`].
#[derive(Debug)]
pub(crate) struct MoveEntryOutcome {
    pub from_group: Uuid,
    pub to_group: Uuid,
}

/// Outcome of [`move_group`] — carries both endpoints.
#[derive(Debug)]
pub(crate) struct MoveGroupOutcome {
    pub from_parent: Uuid,
    pub to_parent: Uuid,
}

/// Outcome of [`reorder_group`] — carries the full ordered list of
/// sibling uuids under the affected parent so the engine can publish
/// a `GroupsReordered` event covering every row whose `sort_order`
/// just changed.
#[derive(Debug)]
pub(crate) struct ReorderGroupOutcome {
    /// All siblings under the target's parent (including the target
    /// itself) in their new `sort_order` order, lowest first.
    pub siblings_in_order: Vec<Uuid>,
}

/// Outcome of [`delete_group`] — carries the full cascade so the engine
/// can fold a single combined `GroupsDeleted` + `EntriesDeleted` pair
/// of events.
#[derive(Debug, Default)]
pub(crate) struct DeleteGroupOutcome {
    /// Every group removed by the cascade, paired with the parent it
    /// had immediately before deletion.
    pub deleted_groups: Vec<(Uuid, Option<Uuid>)>,
    /// Every entry removed by the cascade, paired with the group it
    /// was in immediately before deletion.
    pub deleted_entries: Vec<(Uuid, Uuid)>,
}

/// Acquire one session key for the duration of a single mutation.
fn session_key(protector: &dyn FieldProtector) -> Result<SessionKey, EngineError> {
    protector
        .acquire_session_key()
        .map_err(|e| EngineError::SessionKey(e.to_string()))
}

fn wrap(session: &SessionKey, plaintext: &[u8]) -> Result<Vec<u8>, EngineError> {
    seal_with_key(session, plaintext).map_err(|e| EngineError::Wrap(e.to_string()))
}

fn icon_parts(icon: &IconRef) -> (Option<i64>, Option<String>) {
    match icon {
        IconRef::Builtin(idx) => (Some(i64::from(*idx)), None),
        IconRef::Custom(uuid) => (None, Some(uuid.to_string())),
    }
}

/// Look up the recycle bin group uuid, if one exists.
fn recycle_bin_uuid(tx: &Connection) -> Result<Option<String>, EngineError> {
    let row = tx
        .query_row(
            "SELECT uuid FROM \"group\" WHERE is_recycle_bin = 1 LIMIT 1",
            [],
            |r| r.get::<_, String>(0),
        )
        .optional()?;
    Ok(row)
}

/// Garbage-collect `tag` rows that no `entry_tag` row references.
///
/// Must be called inside the same transaction as a mutation that may
/// have removed the last `entry_tag` referencing a tag (i.e. `set_tags`,
/// `delete_entry`, and the `delete_group` cascade). Keeping the GC in
/// the same transaction means it can never desync from the mutation
/// that caused the orphan.
fn gc_orphan_tags(tx: &Transaction<'_>) -> Result<(), EngineError> {
    tx.execute(
        "DELETE FROM tag WHERE id NOT IN (SELECT DISTINCT tag_id FROM entry_tag)",
        [],
    )?;
    Ok(())
}

/// Garbage-collect `attachment_blob` rows nothing references — the
/// mirror-side twin of keepass-core's save-time `gc_binaries_pool` for
/// the KDBX file. Without it the pool only ever grew: remove/replace
/// left blobs in place by design (content-addressed rows are shared),
/// and deleting an entry cascaded away the links and history that
/// referenced its blobs while the bytes lingered forever.
///
/// Reference roots, all of which must survive:
/// - live `entry_attachment` links;
/// - `conflict_entry_blob_ref` rows — a parked conflict's divergent
///   peer bytes (its live version's and its history's) exist ONLY in
///   the pool until the conflict resolves (keyhole Finding #7);
/// - history-snapshot attachments (`entry_history.snapshot_json`,
///   shas stored hex). Malformed JSON and pre-widening rows (empty
///   hex) skip, matching the read side's posture.
///
/// Runs at save time ([`crate::save::save`]), transactionally, so the
/// collected set can never desync from the state being serialised.
pub(crate) fn gc_attachment_blobs(conn: &mut Connection) -> Result<u64, EngineError> {
    let tx = conn.transaction()?;
    collect_file_attachments(&tx)?;
    tx.execute(
        "INSERT OR IGNORE INTO attachment_roots \
             SELECT blob_sha256 FROM conflict_entry_blob_ref",
        [],
    )?;

    let removed = tx.execute(
        "DELETE FROM attachment_blob \
         WHERE sha256 NOT IN (SELECT sha FROM attachment_roots)",
        [],
    )?;
    tx.commit()?;
    Ok(removed as u64)
}

/// The attachments a history version's `snapshot_json` lists; none if it
/// can't be read.
pub(crate) fn snapshot_attachments(snapshot_json: &str) -> Vec<HistoryAttachmentIo> {
    /// The one slice of the snapshot needed here; serde ignores its other
    /// fields.
    #[derive(Deserialize)]
    struct SnapshotAttachmentsOnly {
        #[serde(default)]
        attachments: Vec<HistoryAttachmentIo>,
    }

    serde_json::from_str::<SnapshotAttachmentsOnly>(snapshot_json)
        .map_or_else(|_| Vec::new(), |snapshot| snapshot.attachments)
}

/// Fill the temporary table `attachment_roots` with the SHA-256 of every
/// attachment a save writes to the vault file: those a live entry or a
/// history version refers to. A parked conflict's bytes aren't among them,
/// as they stay in the mirror.
pub(crate) fn collect_file_attachments(conn: &Connection) -> Result<(), EngineError> {
    conn.execute_batch(
        "CREATE TEMP TABLE IF NOT EXISTS attachment_roots (sha BLOB PRIMARY KEY); \
         DELETE FROM attachment_roots; \
         INSERT OR IGNORE INTO attachment_roots SELECT blob_sha256 FROM entry_attachment;",
    )?;
    let mut read = conn.prepare("SELECT snapshot_json FROM entry_history")?;
    let mut write = conn.prepare("INSERT OR IGNORE INTO attachment_roots (sha) VALUES (?1)")?;
    let rows = read.query_map([], |r| r.get::<_, String>(0))?;
    for json in rows {
        for att in snapshot_attachments(&json?) {
            if let Some(sha) = hex_decode32(&att.sha256_hex) {
                write.execute(params![sha.as_slice()])?;
            }
        }
    }
    Ok(())
}

/// The room an attachment of `len` bytes takes in a vault file: its own size
/// in KDBX4, a third more in KDBX3, which holds it as base64.
fn room_in_file(len: usize, version: Version) -> usize {
    /// Base64 writes each group of 3 bytes, the last one padded, as 4.
    const BASE64_GROUP: (usize, usize) = (3, 4);
    if version == Version::V3 {
        len.div_ceil(BASE64_GROUP.0).saturating_mul(BASE64_GROUP.1)
    } else {
        len
    }
}

/// The room every row of the attachment pool takes in a vault file, which is
/// the most the file could hold: the pool also keeps rows no save writes.
fn room_for_pool(conn: &Connection, version: Version) -> Result<usize, EngineError> {
    sum_room(conn, "SELECT length(bytes) FROM attachment_blob", version)
}

/// The room the attachments a save writes take in a vault file, each distinct
/// one once however many entries and history versions refer to it. Slower
/// than [`room_for_pool`], as it reads every history version. Leaves
/// `attachment_roots` holding what [`collect_file_attachments`] put there.
fn room_for_file_attachments(conn: &Connection, version: Version) -> Result<usize, EngineError> {
    // `room_once_gzipped` reads what this leaves in `attachment_roots`.
    collect_file_attachments(conn)?;
    sum_room(
        conn,
        "SELECT length(bytes) FROM attachment_blob \
         WHERE sha256 IN (SELECT sha FROM attachment_roots)",
        version,
    )
}

/// Add up [`room_in_file`] over the lengths `lengths_sql` selects. They are
/// `length(bytes)`, not `size`: `SQLite` reads a blob's length from the row's
/// header, but has to read through the blob to reach the column after it.
fn sum_room(conn: &Connection, lengths_sql: &str, version: Version) -> Result<usize, EngineError> {
    let mut lengths = conn.prepare(lengths_sql)?;
    let mut total = 0_usize;
    for len in lengths.query_map([], |r| r.get::<_, i64>(0))? {
        let len = usize::try_from(len?).unwrap_or(usize::MAX);
        total = total.saturating_add(room_in_file(len, version));
    }
    Ok(total)
}

/// The room the attachments [`room_for_file_attachments`] has just counted
/// take in a KDBX3 file with each gzipped, but for one gzip can't shrink, as
/// `keepass-core` writes them there. Holds one at a time in memory, and its
/// gzipped copy.
///
/// Refuses ([`EngineError::VaultTooLarge`]), before reading any, an
/// attachment over `one_limit` bytes or more than `total_limit` in all: the
/// reader wouldn't unpack them.
fn room_once_gzipped(
    conn: &Connection,
    one_limit: usize,
    total_limit: usize,
) -> Result<usize, EngineError> {
    let (largest, total) = conn.query_row(
        "SELECT MAX(length(bytes)), SUM(length(bytes)) FROM attachment_blob \
         WHERE sha256 IN (SELECT sha FROM attachment_roots)",
        [],
        |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)),
    )?;
    for (size, limit) in [(largest, one_limit), (total, total_limit)] {
        let size = usize::try_from(size).unwrap_or(usize::MAX);
        if size > limit {
            return Err(SaveTooLarge::Payload { size, limit }.into());
        }
    }

    let mut attachments = conn.prepare(
        "SELECT bytes FROM attachment_blob WHERE sha256 IN (SELECT sha FROM attachment_roots)",
    )?;
    let mut rows = attachments.query([])?;
    let mut room = 0_usize;
    while let Some(row) = rows.next()? {
        let bytes = row.get_ref(0)?.as_blob().map_err(rusqlite::Error::from)?;
        let gzipped = compress(CompressionFlags::Gzip, bytes)
            .map_err(|e| EngineError::Serialise(e.to_string()))?;
        let stored = gzipped.len().min(bytes.len());
        room = room.saturating_add(room_in_file(stored, Version::V3));
    }
    Ok(room)
}

/// Refuse ([`EngineError::VaultTooLarge`]) if the attachments a save would
/// write come to more than `limit` by themselves, in a `version` file whose
/// payload is compressed as `compression` says.
///
/// `keepass-core` gzips the attachments of a compressed KDBX3 vault that
/// doesn't fit otherwise, so only such a vault is measured that way. It takes
/// about as long as gzipping them for the save does.
pub(crate) fn ensure_attachments_fit(
    conn: &Connection,
    version: Version,
    compression: CompressionFlags,
    limit: usize,
) -> Result<(), EngineError> {
    if room_for_pool(conn, version)? <= limit {
        return Ok(());
    }
    let mut size = room_for_file_attachments(conn, version)?;
    if size > limit && version == Version::V3 && compression == CompressionFlags::Gzip {
        size = room_once_gzipped(conn, DEFAULT_LIMIT_BYTES, MAX_KDBX3_BINARY_POOL_BYTES)?;
    }
    if size > limit {
        return Err(SaveTooLarge::Payload { size, limit }.into());
    }
    Ok(())
}

/// Room kept for everything in a vault file but its attachments when one is
/// added: the entries, their history and the framing. 5,000 entries come to
/// about 4 MB. A vault that needs more than this is still held to the limit
/// when it's saved.
const XML_ALLOWANCE_BYTES: usize = 16 * 1024 * 1024;

/// Refuse ([`EngineError::VaultTooLarge`]) if adding the attachments `adding`
/// would leave the vault more than its file has room for: `limit` bytes, less
/// [`XML_ALLOWANCE_BYTES`]. The error's sizes are the attachments' alone, and
/// the room for them.
///
/// Attachments the file holds already take no more room, so they are never
/// refused, even in a vault over the limit. One that `adding` is to replace
/// still counts, because the version before the change keeps it. In KDBX3
/// they count as they are, not gzipped: a vault that only fits with its
/// attachments gzipped can be saved, but takes no new ones.
pub(crate) fn ensure_room_for(
    conn: &Connection,
    adding: &[&[u8]],
    limit: usize,
) -> Result<(), EngineError> {
    let room = limit.saturating_sub(XML_ALLOWANCE_BYTES);
    let version = crate::meta::read_kdbx_version(conn)?;
    let most_added = adding.iter().fold(0_usize, |sum, bytes| {
        sum.saturating_add(room_in_file(bytes.len(), version))
    });
    if room_for_pool(conn, version)?.saturating_add(most_added) <= room {
        return Ok(());
    }

    let held = room_for_file_attachments(conn, version)?;
    let mut newly = conn.prepare("INSERT OR IGNORE INTO attachment_roots (sha) VALUES (?1)")?;
    let mut added = 0_usize;
    for bytes in adding {
        if newly.execute(params![Sha256::digest(bytes).as_slice()])? > 0 {
            added = added.saturating_add(room_in_file(bytes.len(), version));
        }
    }
    let size = held.saturating_add(added);
    if added > 0 && size > room {
        return Err(SaveTooLarge::Payload { size, limit: room }.into());
    }
    Ok(())
}

/// Decode a 64-char lowercase/uppercase hex string into 32 bytes.
/// `None` on any malformation — the GC treats an undecodable root as
/// absent rather than failing the save.
pub(crate) fn hex_decode32(hex: &str) -> Option<[u8; 32]> {
    if hex.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(hex.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    Some(out)
}

/// Record a `<DeletedObjects>` tombstone for `uuid` so the deletion propagates
/// cross-peer (Phase 5b). Without it a peer that still holds the object can't
/// tell "deleted here" from "never seen there" and would resurrect it on the
/// next owner-rows ingest. `INSERT OR REPLACE` stays idempotent (a live object
/// shouldn't already carry a tombstone, but re-deletion mustn't error). Shared
/// by `delete_entry` and the `delete_group` cascade so *every* removed entry
/// and group leaves a tombstone. `deleted_at` is the object's
/// [`ChangeStamps::modified`], read before its row goes.
fn record_tombstone(tx: &Connection, uuid: &str, deleted_at: i64) -> Result<(), rusqlite::Error> {
    tx.execute(
        "INSERT OR REPLACE INTO meta_deleted_object (uuid, deleted_at) VALUES (?1, ?2)",
        params![uuid, deleted_at],
    )?;
    Ok(())
}

/// The stamps a local change to an entry or a group takes, each past the one
/// it replaces ([`stamp_over`]). Two, because a merge settles an object's
/// content and its location on separate stamps.
struct ChangeStamps {
    modified: i64,
    location: i64,
}

impl ChangeStamps {
    fn over((modified, location): (i64, Option<i64>), now: i64) -> Self {
        Self {
            modified: stamp_over(now, Some(modified)),
            location: stamp_over(now, location),
        }
    }
}

/// The [`ChangeStamps`] for a change made at `now` to entry `uuid`.
fn entry_change_stamps(
    tx: &Connection,
    uuid: &str,
    now: i64,
) -> Result<ChangeStamps, rusqlite::Error> {
    let replaced = tx.query_row(
        "SELECT modified_at, location_changed_at FROM entry WHERE uuid = ?1",
        params![uuid],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    Ok(ChangeStamps::over(replaced, now))
}

/// The [`ChangeStamps`] for a change made at `now` to group `uuid`.
fn group_change_stamps(
    tx: &Connection,
    uuid: &str,
    now: i64,
) -> Result<ChangeStamps, rusqlite::Error> {
    let replaced = tx.query_row(
        "SELECT modified_at, location_changed_at FROM \"group\" WHERE uuid = ?1",
        params![uuid],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    Ok(ChangeStamps::over(replaced, now))
}

/// Push a snapshot of the **current live** state of `uuid_str` onto
/// `entry_history` at the next dense `history_index`, then prune the
/// history list against the vault's `meta.history_max_items` /
/// `meta.history_max_size` budgets.
///
/// This is the single funnel every content-mutating entry function
/// routes through. The convention is "call as the first action inside
/// the mutation's transaction, before any UPDATE/DELETE/INSERT touches
/// the entry" — that way the captured snapshot's `modified_at` is the
/// pre-edit value, and the mutation that follows is free to bump
/// `modified_at` via [`bump_modified`].
///
/// A whole-entry save that may turn out to change nothing uses
/// [`finish_entry_edit`] instead, which captures the same pre-edit
/// snapshot up front but archives it only when the content changed.
fn push_history_snapshot(tx: &Transaction<'_>, uuid: Uuid) -> Result<(), EngineError> {
    let snap = build_live_snapshot(tx, &uuid.to_string())?;
    archive_snapshot(tx, uuid, &snap)
}

/// Append `snap` to `uuid`'s `entry_history` at the next dense
/// `history_index`, then prune against the vault's history budgets.
fn archive_snapshot(
    tx: &Transaction<'_>,
    uuid: Uuid,
    snap: &HistorySnapshotIo,
) -> Result<(), EngineError> {
    let uuid_str = uuid.to_string();
    let json =
        serde_json::to_string(snap).map_err(|e| EngineError::Reveal(RevealError::Json(e)))?;
    let max_idx: Option<i64> = tx
        .query_row(
            "SELECT MAX(history_index) FROM entry_history WHERE entry_uuid = ?1",
            params![uuid_str],
            |r| r.get(0),
        )
        .optional()?
        .flatten();
    let next_idx = max_idx.map_or(0, |i| i + 1);
    tx.execute(
        "INSERT INTO entry_history (entry_uuid, history_index, snapshot_json) \
         VALUES (?1, ?2, ?3)",
        params![uuid_str, next_idx, json],
    )?;
    prune_history(tx, uuid)?;
    Ok(())
}

/// Prune `entry_history` for `uuid` to honour `meta.history_max_items`
/// and `meta.history_max_size`, evicting the oldest snapshots first.
///
/// The trim is local: it writes no history tombstone. Tombstones are
/// grow-only and every copy applies them whatever its own cap, so a
/// tombstone here would turn this copy's cap into a deletion on every
/// copy. The caps converge on the more generous one at the next merge
/// with another copy, whose trim to the merged cap is the one that
/// tombstones (see `ingest::fold_entry_history_into_mirror`).
///
/// Re-packs `history_index` into a dense `0..N` afterwards.
fn prune_history(tx: &Transaction<'_>, uuid: Uuid) -> Result<(), EngineError> {
    /// Large offset used by the dense `0..N` re-pack to avoid
    /// transient PK collisions while shifting indices.
    const SHIFT: i64 = 1_000_000_000;

    struct Row {
        history_index: i64,
        size_bytes: i64,
    }

    let uuid_str = uuid.to_string();
    let max_items = crate::meta::read_history_max_items(tx)?;
    let max_size = crate::meta::read_history_max_size(tx)?;

    // Load all rows oldest-first with their byte size.
    let rows: Vec<Row> = {
        let mut stmt = tx.prepare(
            "SELECT history_index, length(snapshot_json) \
             FROM entry_history WHERE entry_uuid = ?1 \
             ORDER BY history_index ASC",
        )?;
        let mapped = stmt.query_map(params![uuid_str], |r| {
            Ok(Row {
                history_index: r.get(0)?,
                size_bytes: r.get(1)?,
            })
        })?;
        mapped.collect::<Result<Vec<_>, _>>()?
    };
    if rows.is_empty() {
        return Ok(());
    }

    // Identify which rows to drop. Strategy: walk newest-first, keeping just
    // enough of the most-recent rows to bring the surviving list under both
    // budgets and evicting the rest.
    let mut keep: Vec<bool> = vec![true; rows.len()]; // initially keep all

    // Items budget: surviving row count must be <= max_items. Negative
    // max_items disables the items budget (matches keepass-core convention).
    let items_cap = if max_items < 0 {
        i32::MAX
    } else {
        max_items.max(0)
    };
    // Size budget: surviving total bytes must be <= max_size. Negative
    // max_size disables.
    let size_cap = if max_size < 0 { i64::MAX } else { max_size };

    // Walk newest-first picking rows to keep, evicting the rest. Keep at most
    // `items_cap` rows, and keep adding their sizes only while we stay under
    // `size_cap`.
    let mut kept: i32 = 0;
    let mut kept_size: i64 = 0;
    for i in (0..rows.len()).rev() {
        let next_kept_size = kept_size.saturating_add(rows[i].size_bytes);
        if kept < items_cap && next_kept_size <= size_cap {
            kept += 1;
            kept_size = next_kept_size;
        } else {
            keep[i] = false;
        }
    }

    // Apply: delete dropped rows, then re-pack indices on survivors.
    let to_delete: Vec<i64> = rows
        .iter()
        .enumerate()
        .filter_map(|(i, r)| (!keep[i]).then_some(r.history_index))
        .collect();
    if to_delete.is_empty() {
        return Ok(());
    }
    for idx in &to_delete {
        tx.execute(
            "DELETE FROM entry_history WHERE entry_uuid = ?1 AND history_index = ?2",
            params![uuid_str, idx],
        )?;
    }
    // Re-pack survivors to a dense `0..N` ordered by their original
    // history_index. Two-step rename via a large offset avoids transient
    // PK collisions: shift everything way up, then back down to the new
    // dense indices.
    tx.execute(
        "UPDATE entry_history SET history_index = history_index + ?1 \
         WHERE entry_uuid = ?2",
        params![SHIFT, uuid_str],
    )?;
    let survivor_indices: Vec<i64> = rows
        .iter()
        .enumerate()
        .filter_map(|(i, r)| keep[i].then_some(r.history_index + SHIFT))
        .collect();
    for (new_idx, old_shifted) in survivor_indices.iter().enumerate() {
        let new_idx_i64 = i64::try_from(new_idx).unwrap_or(i64::MAX);
        tx.execute(
            "UPDATE entry_history SET history_index = ?1 \
             WHERE entry_uuid = ?2 AND history_index = ?3",
            params![new_idx_i64, uuid_str, old_shifted],
        )?;
    }
    Ok(())
}

/// Compute strength + fingerprint columns for a password plaintext.
fn password_columns(plaintext: &str, fingerprint_key: &[u8; 32]) -> (u8, f64, Option<[u8; 32]>) {
    let s = strength::strength(plaintext);
    let fp = if plaintext.is_empty() {
        None
    } else {
        Some(fingerprint::fingerprint(
            fingerprint_key,
            plaintext.as_bytes(),
        ))
    };
    (s.bucket as u8, s.entropy_bits, fp)
}

// ── Entry mutations ────────────────────────────────────────────────────

/// The KDBX names of the five standard entry strings. An entry keys these
/// and its custom strings alike by name, and a reader keeps the last
/// occurrence, so a custom field under one of them would replace the real
/// field when the file is next read.
const STANDARD_FIELDS: [&str; 5] = ["Title", "UserName", PASSWORD_FIELD, "URL", "Notes"];

/// Refuse `name` as a custom field's name if it is a standard one, or if
/// it holds a character a KDBX file can't (most C0 controls, a carriage
/// return, U+FFFE, U+FFFF). keepass-core refuses to encode or decode such
/// a key rather than clean it, since cleaning could turn it into another
/// name, so taking it here would make every later save of the vault fail.
fn refuse_reserved_field_name(name: &str) -> Result<(), EngineError> {
    if STANDARD_FIELDS.contains(&name) || !keepass_core::model::is_kdbx_text(name) {
        return Err(EngineError::ReservedFieldName {
            name: name.to_owned(),
        });
    }
    Ok(())
}

/// Refuse an attachment name a KDBX file can't store verbatim — the same
/// character rule the field-key guard uses (`is_kdbx_text`: most C0 controls,
/// a carriage return, U+FFFE, U+FFFF). Called by [`apply_attachment_put`], the
/// wrapper every add or replace of a caller-supplied name flows through, so no
/// present or future such caller can slip an unstorable name into the mirror.
/// Refuse rather than clean: keepass-core strips such a character silently on
/// save, and two names differing only by one would then collapse onto a single
/// stored name. Replacing the bytes under an already-held unstorable name is
/// refused too — it reaches the same wrapper — so the only way past a legacy
/// one is to remove the attachment. The carry-forward and removal paths are
/// exempt and do NOT pass through here: removal (`apply_attachment_remove`),
/// history restore, peer ingest, and import of an entry from another vault
/// (`apply_attachment_put_carried`). So an entry that already holds such a name
/// still saves, can still have the attachment removed, and can still be moved
/// to another vault — though its own KDBX save still strips the character, as
/// it did before this guard existed; the guard only stops a NEW unstorable name
/// being minted.
fn refuse_unstorable_attachment_name(name: &str) -> Result<(), EngineError> {
    if !keepass_core::model::is_kdbx_text(name) {
        return Err(EngineError::UnstorableAttachmentName {
            name: name.to_owned(),
        });
    }
    Ok(())
}

/// A custom field's value as the mirror stores it.
#[derive(Clone, Copy)]
enum StoredFieldValue<'a> {
    /// Sealed under the session key, for `entry_protected`.
    Protected(&'a [u8]),
    /// Plaintext, for `entry_custom_field`.
    Plain(&'a str),
}

/// Write custom field `name` on entry `entry_uuid`, replacing any field of
/// that name of EITHER kind: a field is plain or protected, never both. The
/// two kinds live in separate tables, so a write that touched only its own
/// table would leave a same-named field in the other, and the vault file
/// would be written with two fields of one name. Every path that writes a
/// single custom field goes through here; in a create or save list holding
/// one name twice (of either kind or the same one), the last one written
/// wins.
fn write_custom_field(
    tx: &Transaction<'_>,
    entry_uuid: &str,
    name: &str,
    value: StoredFieldValue<'_>,
) -> Result<(), EngineError> {
    match value {
        StoredFieldValue::Protected(wrapped) => {
            tx.execute(
                "DELETE FROM entry_custom_field WHERE entry_uuid = ?1 AND field_name = ?2",
                params![entry_uuid, name],
            )?;
            tx.execute(
                "INSERT INTO entry_protected (entry_uuid, field_name, wrapped_blob) \
                 VALUES (?1, ?2, ?3) \
                 ON CONFLICT(entry_uuid, field_name) DO UPDATE SET wrapped_blob = excluded.wrapped_blob",
                params![entry_uuid, name, wrapped],
            )?;
        }
        StoredFieldValue::Plain(value) => {
            tx.execute(
                "DELETE FROM entry_protected WHERE entry_uuid = ?1 AND field_name = ?2",
                params![entry_uuid, name],
            )?;
            tx.execute(
                "INSERT INTO entry_custom_field (entry_uuid, field_name, value) \
                 VALUES (?1, ?2, ?3) \
                 ON CONFLICT(entry_uuid, field_name) DO UPDATE SET value = excluded.value",
                params![entry_uuid, name, value],
            )?;
        }
    }
    Ok(())
}

/// Write a [`NewCustomField`]-shaped field (`name`, plaintext `value`,
/// `protected`) through [`write_custom_field`], sealing a protected value
/// under `session` first.
fn write_new_custom_field(
    tx: &Transaction<'_>,
    session: &SessionKey,
    entry_uuid: &str,
    name: &str,
    value: &str,
    protected: bool,
) -> Result<(), EngineError> {
    if protected {
        let wrapped = wrap(session, value.as_bytes())?;
        write_custom_field(tx, entry_uuid, name, StoredFieldValue::Protected(&wrapped))
    } else {
        write_custom_field(tx, entry_uuid, name, StoredFieldValue::Plain(value))
    }
}

#[allow(clippy::too_many_lines, clippy::needless_pass_by_value)]
pub(crate) fn create_entry(
    conn: &mut Connection,
    fingerprint_key: &[u8; 32],
    protector: &dyn FieldProtector,
    group_uuid: Uuid,
    fields: NewEntryFields,
    now: i64,
    new_uuid: Uuid,
) -> Result<Uuid, EngineError> {
    for cf in &fields.custom_fields {
        refuse_reserved_field_name(&cf.name)?;
    }
    let session = session_key(protector)?;
    let entry_uuid = new_uuid;
    let group_uuid_str = group_uuid.to_string();
    let entry_uuid_str = entry_uuid.to_string();

    let tx = conn.transaction()?;

    if !group_exists(&tx, &group_uuid_str)? {
        return Err(EngineError::NotFound { entity: "group" });
    }

    write_new_entry_fields(
        &tx,
        fingerprint_key,
        &session,
        &group_uuid_str,
        &entry_uuid_str,
        &fields,
        now,
    )?;

    tx.commit()?;
    Ok(entry_uuid)
}

/// Write a brand-new entry's row, canonical Password slot, custom fields
/// and tags to `tx`. The caller owns the transaction and the group-exists
/// check; shared by [`create_entry`] and [`create_entry_with_attachments`]
/// so an entry created with or without attachments is written one way.
fn write_new_entry_fields(
    tx: &Transaction<'_>,
    fingerprint_key: &[u8; 32],
    session: &SessionKey,
    group_uuid_str: &str,
    entry_uuid_str: &str,
    fields: &NewEntryFields,
    now: i64,
) -> Result<(), EngineError> {
    let pw_plain = fields.password.expose_secret();
    let (bucket, entropy, fp) = password_columns(pw_plain, fingerprint_key);
    let fp_param: Option<&[u8]> = fp.as_ref().map(|b| &b[..]);
    let url_host = parse_host(&fields.url);
    let (icon_index, icon_custom_uuid) = icon_parts(&fields.icon);
    let has_totp = totp::url_is_otpauth(&fields.url)
        || fields
            .custom_fields
            .iter()
            .any(|cf| totp::is_totp_field(&cf.name));

    tx.execute(
        "INSERT INTO entry (\
            uuid, group_uuid, title, username, url, url_host, notes, \
            icon_index, icon_custom_uuid, created_at, modified_at, \
            accessed_at, last_used_at, expires_at, \
            password_strength_bucket, password_entropy, password_fingerprint, \
            is_recycled, has_totp\
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, 0, ?18)",
        params![
            entry_uuid_str,
            group_uuid_str,
            fields.title,
            fields.username,
            fields.url,
            url_host,
            fields.notes,
            icon_index,
            icon_custom_uuid,
            now,
            now,
            now,
            Option::<i64>::None,
            Option::<i64>::None,
            i64::from(bucket),
            entropy,
            fp_param,
            i64::from(has_totp),
        ],
    )?;

    // Canonical Password slot — always written.
    let wrapped_pw = wrap(session, pw_plain.as_bytes())?;
    tx.execute(
        "INSERT INTO entry_protected (entry_uuid, field_name, wrapped_blob) \
         VALUES (?1, ?2, ?3)",
        params![entry_uuid_str, PASSWORD_FIELD, wrapped_pw],
    )?;

    for cf in &fields.custom_fields {
        write_new_custom_field(
            tx,
            session,
            entry_uuid_str,
            &cf.name,
            cf.value.expose_secret(),
            cf.protected,
        )?;
    }

    insert_tags(tx, entry_uuid_str, &fields.tags)?;
    Ok(())
}

/// Create an entry with an initial set of attachments in ONE transaction:
/// the entry and its files land together, or nothing does. Fields are
/// written as [`create_entry`] writes them, then every `edits.put` file is
/// added (upsert by name).
///
/// A brand-new entry holds no attachments, so a non-empty `edits.remove` is
/// refused with [`EngineError::AttachmentNotFound`]; a name repeated in
/// `put` is refused with [`EngineError::ConflictingAttachmentEdit`]. The
/// `put` set is size-checked once against `limit`
/// ([`EngineError::VaultTooLarge`]). On any refusal nothing is written and
/// no entry is created.
///
/// Returns the new entry's uuid and the [`EntryRevision`] of exactly what
/// was written, computed inside the transaction before the commit — so a
/// committed create never fails on a post-commit read, which would leave
/// the caller without a uuid and risk a duplicate on retry.
///
/// `carry_attachment_names` selects the attachment-name policy for `edits.put`:
/// `false` (the normal create) refuses an unstorable name, `true` carries it
/// forward unchecked for a cross-vault import of an entry that already holds it
/// (see [`apply_attachment_put_carried`]). `expires_at`, when set, is written
/// inside the same transaction so the whole entry — fields, attachments and
/// expiry — lands all-or-none.
#[allow(clippy::too_many_arguments, clippy::needless_pass_by_value)]
pub(crate) fn create_entry_with_attachments(
    conn: &mut Connection,
    fingerprint_key: &[u8; 32],
    protector: &dyn FieldProtector,
    group_uuid: Uuid,
    mut fields: NewEntryFields,
    custom_icon_png: Option<&[u8]>,
    edits: AttachmentEdits,
    now: i64,
    new_uuid: Uuid,
    carry_attachment_names: bool,
    expires_at: Option<i64>,
    limit: usize,
) -> Result<(Uuid, EntryRevision, bool), EngineError> {
    for cf in &fields.custom_fields {
        refuse_reserved_field_name(&cf.name)?;
    }
    validate_attachment_edits(&edits)?;
    if let Some(name) = edits.remove.first() {
        return Err(EngineError::AttachmentNotFound { name: name.clone() });
    }
    let session = session_key(protector)?;
    let group_uuid_str = group_uuid.to_string();
    let entry_uuid_str = new_uuid.to_string();

    let tx = conn.transaction()?;
    if !group_exists(&tx, &group_uuid_str)? {
        return Err(EngineError::NotFound { entity: "group" });
    }

    let adding: Vec<&[u8]> = edits.put.iter().map(|a| a.bytes.as_slice()).collect();
    ensure_room_for(&tx, &adding, limit)?;

    // Rehome a carried custom icon inside this transaction, so a create that
    // fails below rolls the icon row back too rather than orphaning it in the
    // content-addressed pool. Only when the caller both asks for a custom icon
    // and supplies its bytes; a `Custom` icon with no bytes names one already
    // in this vault's pool and is written as-is.
    let icon_inserted = if let (IconRef::Custom(_), Some(png)) = (&fields.icon, custom_icon_png) {
        let (uuid, inserted) = crate::meta::add_custom_icon_dedup(&tx, png)?;
        fields.icon = IconRef::Custom(uuid);
        inserted
    } else {
        false
    };

    write_new_entry_fields(
        &tx,
        fingerprint_key,
        &session,
        &group_uuid_str,
        &entry_uuid_str,
        &fields,
        now,
    )?;
    // `write_new_entry_fields` writes a null expiry; set it in the same
    // transaction when the caller carries one, clamped as `update_entry` does.
    if let Some(expiry) = expires_at {
        tx.execute(
            "UPDATE entry SET expires_at = ?1 WHERE uuid = ?2",
            params![clamp_ms_to_kdbx_range(expiry), entry_uuid_str],
        )?;
    }
    for attachment in &edits.put {
        if carry_attachment_names {
            apply_attachment_put_carried(
                &tx,
                &entry_uuid_str,
                &attachment.name,
                &attachment.bytes,
            )?;
        } else {
            apply_attachment_put(&tx, &entry_uuid_str, &attachment.name, &attachment.bytes)?;
        }
    }

    // The revision of exactly what this call wrote, read in the transaction
    // before the commit, with the session key already held.
    let revision = read_entry_content(&tx, &entry_uuid_str, &session)?.revision(fingerprint_key);
    tx.commit()?;
    Ok((new_uuid, revision, icon_inserted))
}

fn insert_tags(tx: &Transaction<'_>, entry_uuid: &str, tags: &[String]) -> Result<(), EngineError> {
    let mut seen: HashSet<String> = HashSet::new();
    for raw in tags {
        let name = raw.trim();
        if name.is_empty() {
            continue;
        }
        if !seen.insert(name.to_owned()) {
            continue;
        }
        let id = upsert_tag(tx, name)?;
        tx.execute(
            "INSERT OR IGNORE INTO entry_tag (entry_uuid, tag_id) VALUES (?1, ?2)",
            params![entry_uuid, id],
        )?;
    }
    Ok(())
}

/// Patch an entry. Returns `false` when the patch changed nothing (see
/// [`finish_entry_edit`]).
pub(crate) fn update_entry(
    conn: &mut Connection,
    fingerprint_key: &[u8; 32],
    protector: &dyn FieldProtector,
    uuid: Uuid,
    update: EntryUpdate,
    now: i64,
) -> Result<bool, EngineError> {
    let uuid_str = uuid.to_string();
    // Fetch the session key BEFORE BEGIN. Every write transaction now takes
    // the single write lock up front (IMMEDIATE), so a key provider that
    // stalls or prompts — a hardware-backed unwrap behind a process-wide
    // lock, say — must not run while the lock is held, or it blocks the
    // other process for as long as it stalls. (A missing key is now
    // reported ahead of a missing entry, which is harmless.)
    let session = session_key(protector)?;
    let tx = conn.transaction()?;
    if !entry_exists(&tx, &uuid_str)? {
        return Err(EngineError::NotFound { entity: "entry" });
    }

    // Capture pre-edit state before any field mutates; archived as ONE
    // snapshot only if the patch changes something — see
    // [`finish_entry_edit`].
    let start = begin_entry_edit(&tx, &uuid_str, &session)?;

    if let Some(title) = update.title {
        tx.execute(
            "UPDATE entry SET title = ?1 WHERE uuid = ?2",
            params![title, uuid_str],
        )?;
    }
    if let Some(username) = update.username {
        tx.execute(
            "UPDATE entry SET username = ?1 WHERE uuid = ?2",
            params![username, uuid_str],
        )?;
    }
    if let Some(url) = update.url {
        let host = parse_host(&url);
        tx.execute(
            "UPDATE entry SET url = ?1, url_host = ?2 WHERE uuid = ?3",
            params![url, host, uuid_str],
        )?;
    }
    if let Some(notes) = update.notes {
        tx.execute(
            "UPDATE entry SET notes = ?1 WHERE uuid = ?2",
            params![notes, uuid_str],
        )?;
    }
    if let Some(icon) = update.icon {
        let (idx, custom) = icon_parts(&icon);
        tx.execute(
            "UPDATE entry SET icon_index = ?1, icon_custom_uuid = ?2 WHERE uuid = ?3",
            params![idx, custom, uuid_str],
        )?;
    }
    if let Some(expiry) = update.expires_at {
        tx.execute(
            "UPDATE entry SET expires_at = ?1 WHERE uuid = ?2",
            params![expiry.map(clamp_ms_to_kdbx_range), uuid_str],
        )?;
    }

    if let Some(password) = update.password {
        let plain = password.expose_secret();
        let (bucket, entropy, fp) = password_columns(plain, fingerprint_key);
        let fp_param: Option<&[u8]> = fp.as_ref().map(|b| &b[..]);
        let wrapped = wrap(&session, plain.as_bytes())?;

        tx.execute(
            "UPDATE entry SET \
                password_strength_bucket = ?1, \
                password_entropy = ?2, \
                password_fingerprint = ?3 \
             WHERE uuid = ?4",
            params![i64::from(bucket), entropy, fp_param, uuid_str],
        )?;
        tx.execute(
            "INSERT INTO entry_protected (entry_uuid, field_name, wrapped_blob) \
             VALUES (?1, ?2, ?3) \
             ON CONFLICT(entry_uuid, field_name) DO UPDATE SET wrapped_blob = excluded.wrapped_blob",
            params![uuid_str, PASSWORD_FIELD, wrapped],
        )?;
    }

    let (changed, _revision) = finish_entry_edit(tx, uuid, &start, &session, fingerprint_key, now)?;
    Ok(changed)
}

/// Apply the full desired state of an entry in ONE transaction with
/// AT MOST ONE history snapshot.
///
/// This is the engine's single funnel for the entry editor's "Save".
/// It replaces the old Swift-orchestrated sequence of per-field
/// mutations (`update_entry` + `set_tags` + per-field
/// `set_*_custom_field` + `remove_custom_field` …) — each of which
/// pushed its OWN `push_history_snapshot` — so one logical save now
/// archives exactly one `<History>` record regardless of custom-field
/// count.
///
/// Behaviour:
/// - Captures the pre-save state up front, then writes the new columns
///   directly. It does NOT call any of the per-field archiving
///   mutations (they'd each re-archive).
/// - Standard fields (title/username/url/notes/password), icon, expiry,
///   strength/fingerprint columns and `url_host` are overwritten.
/// - The canonical Password slot is always re-wrapped under a fresh
///   session key.
/// - The custom-field set is applied as a **replace-all**: every
///   `entry_protected` (except the canonical Password slot, re-written
///   here) and `entry_custom_field` row is dropped and re-inserted from
///   `save.custom_fields`. Fields absent from the set are therefore
///   removed — this retires the editor's explicit removal bookkeeping.
/// - Tags are applied with set-semantics (delete-all + re-insert + GC).
/// - `has_totp` is recomputed from the final URL + field set.
///
/// **Idempotency.** A save whose resulting content equals the entry's
/// current content is a no-op: nothing is archived, `modified_at` is
/// not bumped and the transaction rolls back, so the vault owes no
/// write. "Equal" is an exact comparison of the entry's content, not a
/// heuristic — see [`finish_entry_edit`]. A save that changes anything
/// archives exactly ONE snapshot of the pre-save state.
///
/// Returns whether the save changed the entry.
#[allow(clippy::too_many_lines, clippy::needless_pass_by_value)]
pub(crate) fn save_entry(
    conn: &mut Connection,
    fingerprint_key: &[u8; 32],
    protector: &dyn FieldProtector,
    uuid: Uuid,
    save: EntrySave,
    now: i64,
) -> Result<bool, EngineError> {
    for cf in &save.custom_fields {
        refuse_reserved_field_name(&cf.name)?;
    }
    let uuid_str = uuid.to_string();
    let session = session_key(protector)?;
    let tx = conn.transaction()?;
    if !entry_exists(&tx, &uuid_str)? {
        return Err(EngineError::NotFound { entity: "entry" });
    }

    // The pre-save state, captured before any field mutates; archived
    // only if the save changes something — see [`finish_entry_edit`].
    let start = begin_entry_edit(&tx, &uuid_str, &session)?;
    // A save from a state that's no longer current would write it back
    // over the newer one; refused, and the transaction rolls back unused.
    if start.content.revision(fingerprint_key) != save.base_revision {
        return Err(EngineError::EntryChangedSinceRead);
    }

    write_entry_save_fields(&tx, fingerprint_key, &session, &uuid_str, &save)?;

    // ── Archive + stamp (or roll back a no-op) ──
    let (changed, _revision) = finish_entry_edit(tx, uuid, &start, &session, fingerprint_key, now)?;
    Ok(changed)
}

/// Apply an entry save's field edits to `tx`: standard columns and the
/// derived password columns, the full custom-field set (replace-all, the
/// canonical Password slot rewritten first), and tags (set-semantics). The
/// caller owns the transaction, the revision check and the single history
/// snapshot ([`begin_entry_edit`] / [`finish_entry_edit`]); this writes
/// only the fields, so the plain save and the save-with-attachments path
/// both archive one snapshot over one logical edit.
fn write_entry_save_fields(
    tx: &Transaction<'_>,
    fingerprint_key: &[u8; 32],
    session: &SessionKey,
    uuid_str: &str,
    save: &EntrySave,
) -> Result<(), EngineError> {
    // ── Standard columns + derived password columns ──
    let url_host = parse_host(&save.url);
    let (icon_index, icon_custom_uuid) = icon_parts(&save.icon);
    let pw_plain = save.password.expose_secret();
    let (bucket, entropy, fp) = password_columns(pw_plain, fingerprint_key);
    let fp_param: Option<&[u8]> = fp.as_ref().map(|b| &b[..]);
    tx.execute(
        "UPDATE entry SET \
            title = ?1, username = ?2, url = ?3, url_host = ?4, notes = ?5, \
            icon_index = ?6, icon_custom_uuid = ?7, expires_at = ?8, \
            password_strength_bucket = ?9, password_entropy = ?10, \
            password_fingerprint = ?11 \
         WHERE uuid = ?12",
        params![
            save.title,
            save.username,
            save.url,
            url_host,
            save.notes,
            icon_index,
            icon_custom_uuid,
            save.expires_at.map(clamp_ms_to_kdbx_range),
            i64::from(bucket),
            entropy,
            fp_param,
            uuid_str,
        ],
    )?;

    // ── Custom fields: replace-all ──
    // Drop every protected + non-protected row, then re-write the
    // canonical Password slot followed by the desired custom-field set.
    tx.execute(
        "DELETE FROM entry_protected WHERE entry_uuid = ?1",
        params![uuid_str],
    )?;
    tx.execute(
        "DELETE FROM entry_custom_field WHERE entry_uuid = ?1",
        params![uuid_str],
    )?;
    let wrapped_pw = wrap(session, pw_plain.as_bytes())?;
    tx.execute(
        "INSERT INTO entry_protected (entry_uuid, field_name, wrapped_blob) \
         VALUES (?1, ?2, ?3)",
        params![uuid_str, PASSWORD_FIELD, wrapped_pw],
    )?;
    for cf in &save.custom_fields {
        write_new_custom_field(
            tx,
            session,
            uuid_str,
            &cf.name,
            cf.value.expose_secret(),
            cf.protected,
        )?;
    }

    // ── Tags: set-semantics ──
    tx.execute(
        "DELETE FROM entry_tag WHERE entry_uuid = ?1",
        params![uuid_str],
    )?;
    insert_tags(tx, uuid_str, &save.tags)?;
    gc_orphan_tags(tx)?;
    Ok(())
}

/// Save an entry's fields and a set of attachment edits in ONE transaction,
/// under AT MOST ONE history snapshot — the all-or-none funnel the entry
/// editor drives when a save touches attachments too.
///
/// The field edits are applied exactly as [`save_entry`] applies them; the
/// attachment edits are applied in the same transaction, before the single
/// [`finish_entry_edit`], so one save archives one snapshot whether it
/// changed fields, files, or both. `base_revision` already MACs the entry's
/// attachments, so the one revision check guards a file another device
/// changed since the read just as it guards the fields — a `put` under a
/// name that device added is refused, not silently overwritten.
///
/// Refused, with nothing written, on any of: a stale `base_revision`
/// ([`EngineError::EntryChangedSinceRead`]); a `remove` of a name the entry
/// doesn't hold ([`EngineError::AttachmentNotFound`]); a name repeated in
/// `put`, or in both `put` and `remove`
/// ([`EngineError::ConflictingAttachmentEdit`]); or the `put` files not
/// fitting under `limit` ([`EngineError::VaultTooLarge`]). The size check
/// measures the `put` set as a deliberate add, so a file this same save
/// replaces or removes still counts against the limit (its bytes are only
/// reclaimed once no live link, history version or parked conflict holds
/// them).
///
/// Returns whether the save changed the entry, and the [`EntryRevision`] of
/// the resulting state — of exactly what this call saved, computed in the
/// transaction (so it predates any later conflict dissolve) and usable as
/// the next save's `base_revision` without a re-read.
#[allow(clippy::too_many_arguments, clippy::needless_pass_by_value)]
pub(crate) fn save_entry_with_attachments(
    conn: &mut Connection,
    fingerprint_key: &[u8; 32],
    protector: &dyn FieldProtector,
    uuid: Uuid,
    save: EntrySave,
    edits: AttachmentEdits,
    now: i64,
    limit: usize,
) -> Result<(bool, EntryRevision), EngineError> {
    for cf in &save.custom_fields {
        refuse_reserved_field_name(&cf.name)?;
    }
    validate_attachment_edits(&edits)?;
    let uuid_str = uuid.to_string();
    let session = session_key(protector)?;
    let tx = conn.transaction()?;
    if !entry_exists(&tx, &uuid_str)? {
        return Err(EngineError::NotFound { entity: "entry" });
    }

    // The pre-save state, captured before any field or file mutates;
    // archived as ONE snapshot only if the save changes something.
    let start = begin_entry_edit(&tx, &uuid_str, &session)?;
    if start.content.revision(fingerprint_key) != save.base_revision {
        return Err(EngineError::EntryChangedSinceRead);
    }

    // Every removal must name a file the entry currently holds — checked
    // before any write, so a mismatch refuses the whole save rather than
    // silently dropping the removal (a client comparing names some way
    // other than byte-for-byte would otherwise leave the file behind while
    // showing it gone).
    for name in &edits.remove {
        if !attachment_exists(&tx, &uuid_str, name)? {
            return Err(EngineError::AttachmentNotFound { name: name.clone() });
        }
    }
    // Size-check the whole `put` set once, before writing anything, with
    // the deliberate-add (strict) measure. A fields-only save adds nothing,
    // so it can never exceed the limit — skip the check, which otherwise
    // reads every history snapshot on the slow path of a near-full vault.
    let adding: Vec<&[u8]> = edits.put.iter().map(|a| a.bytes.as_slice()).collect();
    if !adding.is_empty() {
        ensure_room_for(&tx, &adding, limit)?;
    }

    write_entry_save_fields(&tx, fingerprint_key, &session, &uuid_str, &save)?;
    for name in &edits.remove {
        apply_attachment_remove(&tx, &uuid_str, name)?;
    }
    for attachment in &edits.put {
        apply_attachment_put(&tx, &uuid_str, &attachment.name, &attachment.bytes)?;
    }

    // ── Archive + stamp (or roll back a no-op) ── returns the revision of
    // the state this call saved, computed in the transaction.
    finish_entry_edit(tx, uuid, &start, &session, fingerprint_key, now)
}

/// Refuse attachment edits that contradict themselves: a name repeated in
/// `put`, or a name in both `put` and `remove`. Checked before any write.
/// A name repeated in `remove` is harmless (removing it once suffices) and
/// is not refused.
fn validate_attachment_edits(edits: &AttachmentEdits) -> Result<(), EngineError> {
    let mut put_names: HashSet<&str> = HashSet::new();
    for attachment in &edits.put {
        if !put_names.insert(attachment.name.as_str()) {
            return Err(EngineError::ConflictingAttachmentEdit {
                name: attachment.name.clone(),
            });
        }
    }
    for name in &edits.remove {
        if put_names.contains(name.as_str()) {
            return Err(EngineError::ConflictingAttachmentEdit { name: name.clone() });
        }
    }
    Ok(())
}

/// Whether `uuid_str` currently links an attachment named `name`
/// (byte-for-byte).
fn attachment_exists(
    tx: &Transaction<'_>,
    uuid_str: &str,
    name: &str,
) -> Result<bool, EngineError> {
    Ok(tx
        .query_row(
            "SELECT 1 FROM entry_attachment WHERE entry_uuid = ?1 AND attachment_name = ?2",
            params![uuid_str, name],
            |_| Ok(()),
        )
        .optional()?
        .is_some())
}

#[cfg(test)]
thread_local! {
    // Test-only failure injection for `apply_attachment_put_carried`: when set
    // to a name, the next put of that name returns an error. See
    // `arm_attachment_put_failure`.
    static FAIL_ATTACHMENT_PUT_NAMED: std::cell::RefCell<Option<String>> =
        const { std::cell::RefCell::new(None) };
}

/// Test-only: arm `apply_attachment_put_carried` to fail the next put of the
/// attachment named `name`, so a test can force a mid-transaction attachment
/// failure and prove the whole create rolls back.
#[cfg(test)]
pub(crate) fn arm_attachment_put_failure(name: &str) {
    FAIL_ATTACHMENT_PUT_NAMED.with(|c| *c.borrow_mut() = Some(name.to_owned()));
}

/// Add or replace an attachment on `uuid_str` within `tx`: the blob joins
/// the content-addressed pool (dedup'd by SHA-256) and the per-entry link
/// row is upserted by name. The caller owns the transaction, the history
/// snapshot and the `modified_at` bump; blob GC stays a separate concern.
fn apply_attachment_put(
    tx: &Transaction<'_>,
    uuid_str: &str,
    name: &str,
    bytes: &[u8],
) -> Result<(), EngineError> {
    // The one place every add/replace of a NEW, caller-supplied name is gated:
    // an unstorable name is refused here before any write, so it can never
    // reach the KDBX and be silently stripped (and collapsed onto another
    // name). Removal, and the carry-forward paths below, are separate.
    refuse_unstorable_attachment_name(name)?;
    apply_attachment_put_carried(tx, uuid_str, name, bytes)
}

/// Add or replace an attachment WITHOUT the storable-name guard, for a path
/// that carries an already-stored name forward rather than minting a fresh
/// one: importing an entry from another vault, the same exemption that
/// history-restore and peer-ingest already have. A name another tool wrote is
/// data to relocate faithfully, not a new name to police — and the file's own
/// save normalises it on the KDBX side exactly as it would for any name the
/// entry already held. Callers that take a name from the user must go through
/// [`apply_attachment_put`], which guards first. Across the FFI the carrier is
/// opaque and minted only by `export_entry`, so a client can't reach this with a
/// hand-made name; only an in-crate caller building a `PortableEntry` directly
/// can, and it owns that choice.
fn apply_attachment_put_carried(
    tx: &Transaction<'_>,
    uuid_str: &str,
    name: &str,
    bytes: &[u8],
) -> Result<(), EngineError> {
    #[cfg(test)]
    {
        // Test-only: when armed with this name, fail here so a test can prove a
        // mid-transaction attachment failure rolls the whole create back (no
        // partial entry). One-shot, self-disarming; compiled out of release.
        let armed = FAIL_ATTACHMENT_PUT_NAMED.with(|c| c.borrow().as_deref() == Some(name));
        if armed {
            FAIL_ATTACHMENT_PUT_NAMED.with(|c| *c.borrow_mut() = None);
            return Err(EngineError::Serialise(
                "injected attachment-put failure (test)".to_owned(),
            ));
        }
    }
    let sha = Sha256::digest(bytes);
    let sha_bytes: &[u8] = sha.as_slice();
    let size_i64 = i64::try_from(bytes.len()).unwrap_or(i64::MAX);
    tx.execute(
        "INSERT OR IGNORE INTO attachment_blob (sha256, bytes, size) VALUES (?1, ?2, ?3)",
        params![sha_bytes, bytes, size_i64],
    )?;
    tx.execute(
        "INSERT INTO entry_attachment (entry_uuid, attachment_name, blob_sha256) \
         VALUES (?1, ?2, ?3) \
         ON CONFLICT(entry_uuid, attachment_name) DO UPDATE SET blob_sha256 = excluded.blob_sha256",
        params![uuid_str, name, sha_bytes],
    )?;
    Ok(())
}

/// Drop `uuid_str`'s link to the attachment named `name` within `tx`. The
/// pool blob stays (shared by SHA; GC is separate). The caller owns the
/// transaction, the history snapshot and the `modified_at` bump.
fn apply_attachment_remove(
    tx: &Transaction<'_>,
    uuid_str: &str,
    name: &str,
) -> Result<(), EngineError> {
    tx.execute(
        "DELETE FROM entry_attachment WHERE entry_uuid = ?1 AND attachment_name = ?2",
        params![uuid_str, name],
    )?;
    Ok(())
}

/// An entry's state captured before an edit's writes: the snapshot an
/// edit that changes something archives, and the content an edit that
/// changes nothing must still equal.
struct EditStart {
    snapshot: HistorySnapshotIo,
    content: EntryContent,
}

/// Capture `uuid_str`'s pre-edit state. Call inside the edit's
/// transaction, before any write touches the entry.
fn begin_entry_edit(
    tx: &Transaction<'_>,
    uuid_str: &str,
    session: &SessionKey,
) -> Result<EditStart, EngineError> {
    Ok(EditStart {
        snapshot: build_live_snapshot(tx, uuid_str)?,
        content: read_entry_content(tx, uuid_str, session)?,
    })
}

/// Close out an entry edit whose writes have been applied to `tx`, and
/// report whether it changed anything together with the [`EntryRevision`]
/// of the state it leaves.
///
/// If the entry's content now equals `start.content`, the edit is a
/// no-op: the transaction rolls back, so nothing is archived,
/// `modified_at` keeps its value and the persistence watermark is
/// untouched (its triggers fire inside `tx`). Derived columns the writes
/// recomputed roll back with it; every content-changing write and every
/// ingest recomputes them. Otherwise `start.snapshot` is archived as ONE
/// history snapshot, `modified_at` is bumped ([`stamp_over`]), and the edit
/// commits.
///
/// The returned revision is of the post-write content, read once inside
/// the transaction — equal to `start.content`'s on a no-op. It ignores the
/// `modified_at` stamp, so it equals what a later [`entry_revision`] read
/// returns for this committed state; a caller can base its next save on it
/// without a re-read.
fn finish_entry_edit(
    tx: Transaction<'_>,
    uuid: Uuid,
    start: &EditStart,
    session: &SessionKey,
    fingerprint_key: &[u8; 32],
    now: i64,
) -> Result<(bool, EntryRevision), EngineError> {
    let uuid_str = uuid.to_string();
    let content = read_entry_content(&tx, &uuid_str, session)?;
    let revision = content.revision(fingerprint_key);
    if content == start.content {
        tx.rollback()?;
        return Ok((false, revision));
    }
    archive_snapshot(&tx, uuid, &start.snapshot)?;
    bump_modified(&tx, &uuid_str, now)?;
    tx.commit()?;
    Ok((true, revision))
}

/// An entry's content as a KDBX `<Entry>` carries it, in a form two reads
/// can be compared by: protected values as digests of their plaintext (a
/// re-save re-seals them under a fresh nonce, so their stored bytes differ
/// even when the value doesn't), protected and plain custom fields kept
/// apart. Timestamps (an edit's own bookkeeping), the columns derived from
/// these fields (`url_host`, strength, entropy, fingerprint, `has_totp`)
/// and the entry's location are not content. A new content column must
/// be added here, or an edit that changes only it reads as a no-op.
#[derive(PartialEq)]
struct EntryContent {
    title: String,
    username: String,
    url: String,
    notes: String,
    icon_index: Option<i64>,
    icon_custom_uuid: Option<String>,
    expires_at: Option<i64>,
    /// `None` when the entry has no Password row.
    password: Option<SealedValue>,
    protected: BTreeMap<String, SealedValue>,
    plain: BTreeMap<String, String>,
    tags: BTreeSet<String>,
    /// `(name, blob sha256)`.
    attachments: BTreeSet<(String, Vec<u8>)>,
    /// `(key, value)`.
    custom_data: BTreeSet<(String, String)>,
}

/// Opens every entry revision's MAC input. Password fingerprints use the
/// same key over a password's bytes, which are UTF-8 (every caller of
/// `fingerprint` passes a `str`'s bytes); the leading `0xFF` never appears
/// in UTF-8, so no password's input is a revision's.
const ENTRY_REVISION_DOMAIN: &[u8] = b"\xffkeys-engine entry revision v1";

impl EntryContent {
    /// The content's [`EntryRevision`]: a MAC over an unambiguous encoding
    /// of every part (each length-prefixed, the collections in their
    /// sorted order), so different content can't share one. Fed straight
    /// into the MAC, so no copy of the content is left behind.
    fn revision(&self, fingerprint_key: &[u8; 32]) -> EntryRevision {
        let mut mac = fingerprint::HmacSha256::new_from_slice(fingerprint_key)
            .expect("HMAC accepts any key length");
        mac.update(ENTRY_REVISION_DOMAIN);
        let mut put = |part: &[u8]| {
            mac.update(&(part.len() as u64).to_le_bytes());
            mac.update(part);
        };
        let count = |n: usize| (n as u64).to_le_bytes();
        for text in [&self.title, &self.username, &self.url, &self.notes] {
            put(text.as_bytes());
        }
        let icon_index = self.icon_index.map(i64::to_le_bytes);
        put(icon_index.as_ref().map_or(&[][..], |b| &b[..]));
        put(self.icon_custom_uuid.as_deref().unwrap_or("").as_bytes());
        put(&[u8::from(self.icon_custom_uuid.is_some())]);
        let expires_at = self.expires_at.map(i64::to_le_bytes);
        put(expires_at.as_ref().map_or(&[][..], |b| &b[..]));
        let password = self.password.as_ref().map(SealedValue::revision_part);
        put(password.as_ref().map_or(&[][..], |b| &b[..]));
        put(&count(self.protected.len()));
        for (name, value) in &self.protected {
            put(name.as_bytes());
            put(&value.revision_part()[..]);
        }
        put(&count(self.plain.len()));
        for (name, value) in &self.plain {
            put(name.as_bytes());
            put(value.as_bytes());
        }
        put(&count(self.tags.len()));
        for tag in &self.tags {
            put(tag.as_bytes());
        }
        put(&count(self.attachments.len()));
        for (name, sha) in &self.attachments {
            put(name.as_bytes());
            put(sha);
        }
        put(&count(self.custom_data.len()));
        for (key, value) in &self.custom_data {
            put(key.as_bytes());
            put(value.as_bytes());
        }
        EntryRevision(mac.finalize().into_bytes().into())
    }
}

/// A [`SealedValue`]'s part of a revision: a tag byte and a digest.
const SEALED_PART_LEN: usize = 33;

/// A protected value, reduced to what equality needs.
enum SealedValue {
    /// SHA-256 of the plaintext. Comparing digests keeps the comparison
    /// independent of how many leading plaintext bytes two values share.
    Digest([u8; 32]),
    /// The blob doesn't open under the session key, with the blob's
    /// SHA-256 (for the revision only, so a replaced blob still counts as
    /// a change). Such a value can't be shown equal to anything, so an
    /// edit touching it is never treated as a no-op — a re-save is how a
    /// user replaces it.
    Unreadable([u8; 32]),
}

impl PartialEq for SealedValue {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Digest(a), Self::Digest(b)) => a == b,
            _ => false,
        }
    }
}

impl SealedValue {
    fn of(blob: &[u8], session: &SessionKey) -> Self {
        match open_with_key(session, blob) {
            Ok(plain) => Self::Digest(Sha256::digest(Zeroizing::new(plain).as_slice()).into()),
            Err(_) => Self::Unreadable(Sha256::digest(blob).into()),
        }
    }

    /// The value's part of a revision: tagged, so a readable value and an
    /// unreadable one never encode alike.
    /// Wiped on drop: a readable value's digest is of its plaintext.
    fn revision_part(&self) -> Zeroizing<[u8; SEALED_PART_LEN]> {
        let (tag, digest) = match self {
            Self::Digest(d) => (0u8, d),
            Self::Unreadable(d) => (1u8, d),
        };
        let mut part = Zeroizing::new([0; SEALED_PART_LEN]);
        part[0] = tag;
        part[1..].copy_from_slice(digest);
        part
    }
}

/// `uuid`'s current [`EntryRevision`], for a caller about to show the
/// entry for editing (the `base_revision` its save then passes).
pub(crate) fn entry_revision(
    conn: &mut Connection,
    fingerprint_key: &[u8; 32],
    protector: &dyn FieldProtector,
    uuid: Uuid,
) -> Result<EntryRevision, EngineError> {
    let uuid_str = uuid.to_string();
    let session = session_key(protector)?;
    // A read-only transaction — two SELECTs for a consistent snapshot, no
    // write — so open it DEFERRED. The connection's default is IMMEDIATE (set
    // at open to cure two-writer contention), which would make this hot read
    // (the client calls it before every edit, to get the save's
    // `base_revision`) take the write lock and wait on, or block, a
    // concurrent writer. DEFERRED keeps it a plain reader.
    let tx = conn.transaction_with_behavior(TransactionBehavior::Deferred)?;
    if !entry_exists(&tx, &uuid_str)? {
        return Err(EngineError::NotFound { entity: "entry" });
    }
    Ok(read_entry_content(&tx, &uuid_str, &session)?.revision(fingerprint_key))
}

/// Read `uuid_str`'s [`EntryContent`] from the mirror tables.
fn read_entry_content(
    tx: &Transaction<'_>,
    uuid_str: &str,
    session: &SessionKey,
) -> Result<EntryContent, EngineError> {
    let (title, username, url, notes, icon_index, icon_custom_uuid, expires_at) = tx.query_row(
        "SELECT title, username, url, notes, icon_index, icon_custom_uuid, expires_at \
         FROM entry WHERE uuid = ?1",
        params![uuid_str],
        |r| {
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
                r.get(5)?,
                r.get(6)?,
            ))
        },
    )?;
    let mut password = None;
    let mut protected = BTreeMap::new();
    {
        let mut stmt = tx.prepare(
            "SELECT field_name, wrapped_blob FROM entry_protected WHERE entry_uuid = ?1",
        )?;
        let mut rows = stmt.query(params![uuid_str])?;
        while let Some(r) = rows.next()? {
            let name: String = r.get(0)?;
            let value = SealedValue::of(&r.get::<_, Vec<u8>>(1)?, session);
            if name == PASSWORD_FIELD {
                password = Some(value);
            } else {
                protected.insert(name, value);
            }
        }
    }
    let plain = tx
        .prepare("SELECT field_name, value FROM entry_custom_field WHERE entry_uuid = ?1")?
        .query_map(params![uuid_str], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<Result<_, _>>()?;
    let tags = tx
        .prepare(
            "SELECT t.name FROM entry_tag et JOIN tag t ON t.id = et.tag_id \
             WHERE et.entry_uuid = ?1",
        )?
        .query_map(params![uuid_str], |r| r.get(0))?
        .collect::<Result<_, _>>()?;
    let attachments = tx
        .prepare("SELECT attachment_name, blob_sha256 FROM entry_attachment WHERE entry_uuid = ?1")?
        .query_map(params![uuid_str], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<Result<_, _>>()?;
    let custom_data = tx
        .prepare("SELECT key, value FROM entry_custom_data WHERE entry_uuid = ?1")?
        .query_map(params![uuid_str], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<Result<_, _>>()?;
    Ok(EntryContent {
        title,
        username,
        url,
        notes,
        icon_index,
        icon_custom_uuid,
        expires_at,
        password,
        protected,
        plain,
        tags,
        attachments,
        custom_data,
    })
}

/// Date an edit to entry `uuid`, and bring its derived `has_totp` up to date
/// with what the edit left. Call once the edit's writes are done.
fn bump_modified(tx: &Transaction<'_>, uuid: &str, now: i64) -> Result<(), EngineError> {
    recompute_has_totp(tx, uuid)?;
    tx.execute(
        "UPDATE entry SET modified_at = ?1 WHERE uuid = ?2",
        params![entry_change_stamps(tx, uuid, now)?.modified, uuid],
    )?;
    Ok(())
}

fn bump_group_modified(tx: &Transaction<'_>, uuid: &str, now: i64) -> Result<(), EngineError> {
    tx.execute(
        "UPDATE \"group\" SET modified_at = ?1 WHERE uuid = ?2",
        params![group_change_stamps(tx, uuid, now)?.modified, uuid],
    )?;
    Ok(())
}

/// Recompute `entry.has_totp` for a single entry from its current
/// URL and custom-field set. Every edit of its content does
/// ([`bump_modified`]), not only one that can flip the bit: a row written
/// before a field name was recognised holds the older answer. See
/// [`crate::totp`] for the detection convention.
fn recompute_has_totp(tx: &Transaction<'_>, uuid: &str) -> Result<(), EngineError> {
    // Read current URL + field names, then write the recomputed bit
    // in one UPDATE. Doing it Rust-side (rather than a compound SQL
    // expression) keeps the detection rule in one place — the
    // [`crate::totp`] helpers — so the migration backfill, ingest,
    // and live mutations all derive `has_totp` from the same source
    // of truth.
    let url: String = tx.query_row(
        "SELECT url FROM entry WHERE uuid = ?1",
        params![uuid],
        |r| r.get(0),
    )?;
    let mut has = totp::url_is_otpauth(&url);
    if !has {
        let mut stmt = tx.prepare(
            "SELECT field_name FROM entry_protected WHERE entry_uuid = ?1 \
             UNION ALL \
             SELECT field_name FROM entry_custom_field WHERE entry_uuid = ?1",
        )?;
        let mut rows = stmt.query(params![uuid])?;
        while let Some(row) = rows.next()? {
            let name: String = row.get(0)?;
            if totp::is_totp_field(&name) {
                has = true;
                break;
            }
        }
    }
    tx.execute(
        "UPDATE entry SET has_totp = ?1 WHERE uuid = ?2",
        params![i64::from(has), uuid],
    )?;
    Ok(())
}

/// Clear `entry.icon_custom_uuid` for a single entry, returning the
/// entry to its built-in icon (`icon_index`, which is left unchanged —
/// it's the orthogonal fallback slot per KDBX semantics, see
/// `keepass_core::model::entry_editor::EntryEditor::set_custom_icon`).
///
/// Does **not** touch `meta_custom_icon`: the blob may still be
/// referenced by other entries or groups. The Phase 5 "save-path GC
/// silently resets dangling refs" invariant means a stale ref would
/// be a no-op at save time anyway, but the engine's stricter model
/// prefers to clear the column explicitly so projection round-trips
/// match.
pub(crate) fn clear_entry_custom_icon(
    conn: &mut Connection,
    uuid: Uuid,
    now: i64,
) -> Result<(), EngineError> {
    let uuid_str = uuid.to_string();
    let tx = conn.transaction()?;
    if !entry_exists(&tx, &uuid_str)? {
        return Err(EngineError::NotFound { entity: "entry" });
    }
    push_history_snapshot(&tx, uuid)?;
    tx.execute(
        "UPDATE entry SET icon_custom_uuid = NULL WHERE uuid = ?1",
        params![uuid_str],
    )?;
    bump_modified(&tx, &uuid_str, now)?;
    tx.commit()?;
    Ok(())
}

/// Link a fetched favicon to an entry as its custom icon WITHOUT
/// archiving a history snapshot or bumping `modified_at`. A favicon is
/// automatic cosmetic enrichment, not a user edit — it must not clutter
/// the entry's `<History>` or move its "last modified" time. (The
/// user-driven icon picker goes through [`update_entry`], which *does*
/// archive + bump, because hand-choosing an icon IS a real edit.)
/// `icon_index` is left untouched — the orthogonal built-in fallback
/// slot per KDBX semantics.
pub(crate) fn link_entry_custom_icon(
    conn: &mut Connection,
    uuid: Uuid,
    icon_uuid: Uuid,
) -> Result<(), EngineError> {
    let uuid_str = uuid.to_string();
    let tx = conn.transaction()?;
    if !entry_exists(&tx, &uuid_str)? {
        return Err(EngineError::NotFound { entity: "entry" });
    }
    tx.execute(
        "UPDATE entry SET icon_custom_uuid = ?1 WHERE uuid = ?2",
        params![icon_uuid.to_string(), uuid_str],
    )?;
    tx.commit()?;
    Ok(())
}

/// Bump `entry.last_used_at` to now. Mirrors the legacy
/// `Vault::touch_entry` contract: nothing else on the entry changes
/// (no `modified_at` bump, no history snapshot), so the touch reads
/// as a benign last-access stamp rather than a real edit. The engine
/// emits [`crate::ChangeEvent::EntryTouched`] for this rather than
/// [`crate::ChangeEvent::EntriesUpdated`].
pub(crate) fn touch_entry(conn: &mut Connection, uuid: Uuid, now: i64) -> Result<(), EngineError> {
    let uuid_str = uuid.to_string();
    let tx = conn.transaction()?;
    if !entry_exists(&tx, &uuid_str)? {
        return Err(EngineError::NotFound { entity: "entry" });
    }
    tx.execute(
        "UPDATE entry SET last_used_at = ?1 WHERE uuid = ?2",
        params![now, uuid_str],
    )?;
    tx.commit()?;
    Ok(())
}

/// Set `entry.last_used_at` back to NULL. User-driven explicit clear
/// from the entry-detail editor (e.g. "this `AutoFill` match shouldn't
/// have shown up in recents"). Like [`touch_entry`], does NOT bump
/// `modified_at`.
pub(crate) fn clear_entry_last_access(
    conn: &mut Connection,
    uuid: Uuid,
) -> Result<(), EngineError> {
    let uuid_str = uuid.to_string();
    let tx = conn.transaction()?;
    if !entry_exists(&tx, &uuid_str)? {
        return Err(EngineError::NotFound { entity: "entry" });
    }
    tx.execute(
        "UPDATE entry SET last_used_at = NULL WHERE uuid = ?1",
        params![uuid_str],
    )?;
    tx.commit()?;
    Ok(())
}

/// Configure the recycle-bin policy. Mirrors
/// `keepass_core::Kdbx::set_recycle_bin`: writes both `enabled` and
/// the bin-group designation atomically, in a single transaction.
///
/// `group_uuid = Some(uuid)` designates that group as the bin (and
/// clears the flag on any previously-designated bin — the schema
/// permits only one bin per vault). `group_uuid = None` clears the
/// bin designation entirely.
///
/// Returns [`EngineError::NotFound`] (`entity = "group"`) if
/// `group_uuid` is Some but no matching group row exists. The check
/// runs inside the transaction so a concurrent delete can't slip
/// between validation and the flag write.
pub(crate) fn set_recycle_bin(
    conn: &mut Connection,
    enabled: bool,
    group_uuid: Option<Uuid>,
    now_ms: i64,
) -> Result<(), EngineError> {
    let tx = conn.transaction()?;
    if let Some(uuid) = group_uuid {
        let uuid_str = uuid.to_string();
        let parent: Option<String> = tx
            .query_row(
                "SELECT parent_uuid FROM \"group\" WHERE uuid = ?1",
                params![uuid_str],
                |r| r.get(0),
            )
            .optional()?
            .ok_or(EngineError::NotFound { entity: "group" })?;
        if parent.is_none() {
            // The root can't be the bin: every group, the bin's own place
            // included, is under it.
            return Err(EngineError::CycleDetected);
        }
        crate::meta::write_recycle_bin_group(&tx, &uuid_str)?;
    } else {
        crate::meta::clear_recycle_bin_group(&tx)?;
    }
    crate::meta::write_recycle_bin_enabled(&tx, enabled)?;
    // Stamp the LWW arbiter so a divergent toggle converges cross-peer
    // (reconciled in `ingest::reconcile_peer_meta`).
    crate::meta::write_recycle_bin_changed(&tx, now_ms)?;
    tx.commit()?;
    Ok(())
}

pub(crate) fn recycle_entry(
    conn: &mut Connection,
    uuid: Uuid,
    permanent: PermanentDelete,
    now: i64,
) -> Result<RecycleEntryOutcome, EngineError> {
    let uuid_str = uuid.to_string();
    let tx = conn.transaction()?;
    if !entry_exists(&tx, &uuid_str)? {
        return Err(EngineError::NotFound { entity: "entry" });
    }

    // Recycling an entry that is already in the bin subtree is a no-op.
    // Without this guard a double-recycle would clobber
    // `previous_parent_uuid` with the bin itself, permanently losing the
    // entry's true origin — `restore_entry` would then "restore" it INTO
    // the Trash. (Adversarial-review catch on the 0008 work.)
    let current_group: String = tx.query_row(
        "SELECT group_uuid FROM entry WHERE uuid = ?1",
        params![uuid_str],
        |r| r.get(0),
    )?;
    if group_in_bin_subtree(&tx, &current_group)? {
        tx.commit()?;
        return Ok(RecycleEntryOutcome::InRecycleBin);
    }

    // Resolve the bin group, lazily creating it when the vault has the
    // recycle bin *enabled* but no bin group exists yet. This mirrors
    // keepass-core's `Kdbx::recycle_entry` / `find_or_create_recycle_bin`
    // (the canonical KDBX model) and the contract the rest of this module
    // already assumes — see `meta::clear_recycle_bin_group`, whose docs
    // state "recycle_entry will lazily create one". Without this, the
    // first recycle on any enabled-but-binless vault (a fresh vault, or
    // one created by keepassxc-cli) silently *permanently* deleted the
    // entry under a "Move to Trash" label.
    let outcome = if let Some(bin) = bin_for_recycling(&tx, now)? {
        move_entry_to_bin(&tx, &uuid_str, &bin, now)?;
        RecycleEntryOutcome::InRecycleBin
    } else if permanent == PermanentDelete::Refuse {
        return Err(EngineError::WouldDeletePermanently);
    } else {
        // Recycle bin genuinely disabled and none exists. KeePass semantics
        // make a delete here *permanent*: a soft `is_recycled` flag has no
        // KDBX representation without a bin group, so it would neither
        // persist nor sync nor be emptyable — the entry would strand
        // (deleted in the UI, untouched on disk + on peers). Hard-delete +
        // tombstone instead, so the removal persists and propagates to
        // peers (Phase 5b). Child rows cascade on entry delete.
        RecycleEntryOutcome::DeletedPermanently(delete_entry_row(&tx, &uuid_str, now)?)
    };
    tx.commit()?;
    Ok(outcome)
}

/// The bin group a recycle moves entries into: the designated bin (even
/// with the enabled flag off, as a file from another client can carry), or
/// one minted now when the bin is enabled but has no group. `None` when the
/// vault has no bin and keeps none, where a recycle deletes permanently.
fn bin_for_recycling(tx: &Transaction<'_>, now: i64) -> Result<Option<String>, EngineError> {
    Ok(match recycle_bin_uuid(tx)? {
        Some(bin) => Some(bin),
        None if crate::meta::read_recycle_bin_enabled(tx)? => Some(mint_recycle_bin(tx, now)?),
        None => None,
    })
}

/// Whether a recycle keeps entries (moves them to a bin) rather than
/// deleting them: [`bin_for_recycling`]'s answer, without minting the bin.
pub(crate) fn recycling_keeps_entries(tx: &Connection) -> Result<bool, EngineError> {
    Ok(recycle_bin_uuid(tx)?.is_some() || crate::meta::read_recycle_bin_enabled(tx)?)
}

/// Move entry `uuid_str` into `bin`, recording where it came from (KDBX 4.1
/// `<PreviousParentGroup>`) so a restore can put it back.
fn move_entry_to_bin(
    tx: &Transaction<'_>,
    uuid_str: &str,
    bin: &str,
    now: i64,
) -> Result<(), EngineError> {
    let stamps = entry_change_stamps(tx, uuid_str, now)?;
    tx.execute(
        "UPDATE entry SET is_recycled = 1, previous_parent_uuid = group_uuid, \
         group_uuid = ?1, modified_at = ?2, location_changed_at = ?3 \
         WHERE uuid = ?4",
        params![bin, stamps.modified, stamps.location, uuid_str],
    )?;
    Ok(())
}

/// Domain tag for [`recycle_bin_candidate`], so a bin's derived uuid can't
/// coincide with any other uuid derived from the root's.
const RECYCLE_BIN_UUID_DOMAIN: &[u8] = b"keys.recycle-bin.v1:";

/// The `n`th candidate uuid for a vault's recycle bin, derived from the root
/// group's uuid (the vault's identity, shared by every copy of the file).
fn recycle_bin_candidate(root: Uuid, n: u64) -> Uuid {
    let mut hasher = Sha256::new();
    hasher.update(RECYCLE_BIN_UUID_DOMAIN);
    hasher.update(root.as_bytes());
    hasher.update(n.to_be_bytes());
    crate::util::codec::uuid_from_sha256(&hasher.finalize().into())
}

/// Create the vault's recycle bin and designate it. Its uuid is the first
/// [`recycle_bin_candidate`] that no group holds and no tombstone names, so
/// replicas in the same state mint the same group: two copies of a vault
/// that each mint a bin before they first sync end up holding ONE bin, where
/// random uuids left the merge with two groups called "Recycle Bin" (the one
/// the meta merge didn't designate lingering as an ordinary folder).
/// Skipping occupied and tombstoned candidates means a bin kept as an
/// ordinary group (bin disabled) is never silently made the bin again, and a
/// deleted bin's uuid is never brought back to life under its own tombstone.
///
/// The group sits at the vault root with keepass-core's
/// `find_or_create_recycle_bin` name and icon (43), so it projects and syncs
/// like a bin the model layer would make. Records it in meta (enabled +
/// designation + the `recycle_bin_changed` stamp). Returns the bin's uuid.
fn mint_recycle_bin(tx: &Transaction<'_>, now: i64) -> Result<String, EngineError> {
    let root_str: String = tx.query_row(
        "SELECT uuid FROM \"group\" WHERE parent_uuid IS NULL LIMIT 1",
        [],
        |r| r.get(0),
    )?;
    let root = Uuid::parse_str(&root_str).map_err(|e| {
        EngineError::Sqlite(rusqlite::Error::FromSqlConversionFailure(
            0,
            rusqlite::types::Type::Text,
            Box::new(e),
        ))
    })?;
    let mut n = 0;
    let uuid = loop {
        let candidate = recycle_bin_candidate(root, n).to_string();
        if !tombstone_exists(tx, &candidate)? && !group_exists(tx, &candidate)? {
            break candidate;
        }
        n += 1;
    };
    let next_sort_order: i64 = tx.query_row(
        "SELECT COALESCE(MAX(sort_order), -1) + 1 FROM \"group\" WHERE parent_uuid = ?1",
        params![root_str],
        |r| r.get(0),
    )?;
    // is_recycle_bin starts 0 here; `write_recycle_bin_group` sets it to 1
    // (and clears the flag on any prior bin — the one-bin invariant).
    tx.execute(
        "INSERT INTO \"group\" (\
            uuid, parent_uuid, name, icon_index, icon_custom_uuid, notes, \
            created_at, modified_at, expires_at, is_recycle_bin, sort_order\
         ) VALUES (?1, ?2, 'Recycle Bin', 43, NULL, '', ?3, ?3, NULL, 0, ?4)",
        params![uuid, root_str, now, next_sort_order],
    )?;
    crate::meta::write_recycle_bin_group(tx, &uuid)?;
    crate::meta::write_recycle_bin_enabled(tx, true)?;
    // Repointing the bin is a bin-config change: stamp its LWW arbiter, so the
    // meta merge settles the designation like any other bin-config edit.
    crate::meta::write_recycle_bin_changed(tx, now)?;
    Ok(uuid)
}

/// Ensure a recycle bin group exists when the bin is enabled but none is
/// designated. Idempotent: a no-op when a bin is designated or the bin is
/// disabled. Returns the bin's uuid if one exists/was created, else `None`.
///
/// Called when a vault is first added so Keys never carries an
/// enabled-but-binless vault into normal use. Replicas mint the same bin
/// ([`mint_recycle_bin`]), so doing this on several devices before they pair
/// is harmless. `recycle_entry`'s lazy mint is the other path in.
pub(crate) fn ensure_recycle_bin(
    conn: &mut Connection,
    now: i64,
) -> Result<Option<String>, EngineError> {
    let tx = conn.transaction()?;
    let bin = match recycle_bin_uuid(&tx)? {
        Some(bin) => Some(bin),
        None if crate::meta::read_recycle_bin_enabled(&tx)? => Some(mint_recycle_bin(&tx, now)?),
        None => None,
    };
    tx.commit()?;
    Ok(bin)
}

/// Restore a recycled entry: clear `is_recycled` AND move it out of
/// the bin group — back to its recorded previous parent
/// (KDBX 4.1 `<PreviousParentGroup>`, written by `recycle_entry`) when
/// that group still exists, else to the vault root. Restore is itself
/// a relocation, so the bin becomes the new previous parent. Matches
/// `KeePassXC`'s restore semantics.
///
/// Found by keyhole's `restore-leaves-bin.sh`: the original
/// implementation only cleared the flag, leaving a "restored" entry
/// still sitting in the Trash for every group-scoped view and every
/// other KDBX client.
pub(crate) fn restore_entry(
    conn: &mut Connection,
    uuid: Uuid,
    now: i64,
) -> Result<(), EngineError> {
    let uuid_str = uuid.to_string();
    let tx = conn.transaction()?;
    if !entry_exists(&tx, &uuid_str)? {
        return Err(EngineError::NotFound { entity: "entry" });
    }

    let (current_group, previous): (String, Option<String>) = tx.query_row(
        "SELECT group_uuid, previous_parent_uuid FROM entry WHERE uuid = ?1",
        params![uuid_str],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;

    if !group_in_bin_subtree(&tx, &current_group)? {
        // Not in the Trash. Restoring a live entry must not relocate it
        // (an earlier draft would have bounced it to its previous parent
        // or even the root — adversarial-review catch). Clear a stale
        // `is_recycled` flag if one survives from an older mirror, but
        // leave the entry where it lives.
        tx.execute(
            "UPDATE entry SET is_recycled = 0 WHERE uuid = ?1 AND is_recycled = 1",
            params![uuid_str],
        )?;
        tx.commit()?;
        return Ok(());
    }

    // Destination: the recorded previous parent (KDBX 4.1
    // <PreviousParentGroup>, written by recycle_entry) when it still
    // exists AND is not itself in the Trash subtree — restoring "back"
    // into the bin is no restore at all. Otherwise the vault root, the
    // one group guaranteed to exist (KeePassXC does the same).
    let destination = match previous {
        Some(prev) if group_exists(&tx, &prev)? && !group_in_bin_subtree(&tx, &prev)? => prev,
        _ => tx.query_row(
            "SELECT uuid FROM \"group\" WHERE parent_uuid IS NULL LIMIT 1",
            [],
            |r| r.get(0),
        )?,
    };
    let stamps = entry_change_stamps(&tx, &uuid_str, now)?;
    tx.execute(
        "UPDATE entry SET is_recycled = 0, previous_parent_uuid = group_uuid, \
         group_uuid = ?1, modified_at = ?2, location_changed_at = ?3 WHERE uuid = ?4",
        params![destination, stamps.modified, stamps.location, uuid_str],
    )?;
    tx.commit()?;
    Ok(())
}

/// Is `group_uuid` the recycle bin or anywhere inside its subtree?
/// Walks the parent chain; the depth guard makes a corrupt (cyclic)
/// parent graph terminate rather than spin.
pub(crate) fn group_in_bin_subtree(tx: &Connection, group_uuid: &str) -> Result<bool, EngineError> {
    let Some(bin) = recycle_bin_uuid(tx)? else {
        return Ok(false);
    };
    let mut cur = Some(group_uuid.to_owned());
    for _ in 0..10_000 {
        let Some(g) = cur else { return Ok(false) };
        if g == bin {
            return Ok(true);
        }
        cur = tx
            .query_row(
                "SELECT parent_uuid FROM \"group\" WHERE uuid = ?1",
                params![g],
                |r| r.get::<_, Option<String>>(0),
            )
            .optional()?
            .flatten();
    }
    debug_assert!(false, "group parent chain exceeded 10k — cycle?");
    Ok(false)
}

pub(crate) fn delete_entry(
    conn: &mut Connection,
    uuid: Uuid,
    now: i64,
) -> Result<DeleteEntryOutcome, EngineError> {
    let tx = conn.transaction()?;
    let outcome = delete_entry_row(&tx, &uuid.to_string(), now)?;
    tx.commit()?;
    Ok(outcome)
}

/// Delete entry `uuid_str` permanently inside the caller's transaction,
/// recording its tombstone. Child rows cascade.
fn delete_entry_row(
    tx: &Transaction<'_>,
    uuid_str: &str,
    now: i64,
) -> Result<DeleteEntryOutcome, EngineError> {
    let previous_group_str: String = match tx
        .query_row(
            "SELECT group_uuid FROM entry WHERE uuid = ?1",
            params![uuid_str],
            |r| r.get::<_, String>(0),
        )
        .optional()?
    {
        Some(g) => g,
        None => return Err(EngineError::NotFound { entity: "entry" }),
    };
    let previous_group = Uuid::parse_str(&previous_group_str)
        .map_err(|e| EngineError::Sqlite(rusqlite::Error::ToSqlConversionFailure(Box::new(e))))?;
    let deleted_at = entry_change_stamps(tx, uuid_str, now)?.modified;
    tx.execute("DELETE FROM entry WHERE uuid = ?1", params![uuid_str])?;
    gc_orphan_tags(tx)?;
    record_tombstone(tx, uuid_str, deleted_at)?;
    Ok(DeleteEntryOutcome { previous_group })
}

pub(crate) fn move_entry(
    conn: &mut Connection,
    uuid: Uuid,
    new_group_uuid: Uuid,
    now: i64,
) -> Result<MoveEntryOutcome, EngineError> {
    let uuid_str = uuid.to_string();
    let group_str = new_group_uuid.to_string();
    let tx = conn.transaction()?;
    let previous_group_str: String = match tx
        .query_row(
            "SELECT group_uuid FROM entry WHERE uuid = ?1",
            params![uuid_str],
            |r| r.get::<_, String>(0),
        )
        .optional()?
    {
        Some(g) => g,
        None => return Err(EngineError::NotFound { entity: "entry" }),
    };
    if !group_exists(&tx, &group_str)? {
        return Err(EngineError::NotFound { entity: "group" });
    }
    let from_group = Uuid::parse_str(&previous_group_str)
        .map_err(|e| EngineError::Sqlite(rusqlite::Error::ToSqlConversionFailure(Box::new(e))))?;
    // A relocation records the source group (KDBX 4.1
    // <PreviousParentGroup>), matching KeePassXC's behaviour on move,
    // except a bin → bin move (`keep_origin` below), which keeps it.
    // `is_recycled` follows the destination: a move into the Trash
    // subtree IS a recycle, a move out IS a restore — leaving the flag
    // stale would lie to every flag-scoped read until the next ingest
    // re-derived it from ancestry. (Adversarial-review catch.)
    let dest_in_bin = group_in_bin_subtree(&tx, &group_str)?;
    // A move from one bin group to another (organising inside the Trash)
    // keeps the recorded origin: overwriting it with a bin group would
    // lose where the entry was recycled from, and `restore_entry` would
    // fall back to the root — the same clobber `recycle_entry` guards
    // against for a double-recycle.
    let keep_origin = dest_in_bin && group_in_bin_subtree(&tx, &previous_group_str)?;
    // Stamp <LocationChanged> (5d sync LWW key) — a move is a location
    // event, distinct from a content edit. `modified_at` is also
    // bumped (pre-existing behaviour); the content hash is unchanged by
    // a pure move, so field merge is unaffected either way.
    let stamps = entry_change_stamps(&tx, &uuid_str, now)?;
    tx.execute(
        "UPDATE entry SET \
         previous_parent_uuid = CASE WHEN ?6 THEN previous_parent_uuid ELSE group_uuid END, \
         group_uuid = ?1, is_recycled = ?2, modified_at = ?3, location_changed_at = ?4 \
         WHERE uuid = ?5",
        params![
            group_str,
            i64::from(dest_in_bin),
            stamps.modified,
            stamps.location,
            uuid_str,
            keep_origin
        ],
    )?;
    tx.commit()?;
    Ok(MoveEntryOutcome {
        from_group,
        to_group: new_group_uuid,
    })
}

#[allow(clippy::needless_pass_by_value)]
pub(crate) fn set_protected_field(
    conn: &mut Connection,
    fingerprint_key: &[u8; 32],
    protector: &dyn FieldProtector,
    uuid: Uuid,
    field_name: &str,
    plaintext: SecretString,
    now: i64,
) -> Result<(), EngineError> {
    // `Password` here is the entry's own password, not a custom field.
    if field_name != PASSWORD_FIELD {
        refuse_reserved_field_name(field_name)?;
    }
    let uuid_str = uuid.to_string();
    let session = session_key(protector)?;
    let wrapped = wrap(&session, plaintext.expose_secret().as_bytes())?;

    let tx = conn.transaction()?;
    if !entry_exists(&tx, &uuid_str)? {
        return Err(EngineError::NotFound { entity: "entry" });
    }
    push_history_snapshot(&tx, uuid)?;
    write_custom_field(
        &tx,
        &uuid_str,
        field_name,
        StoredFieldValue::Protected(&wrapped),
    )?;

    if field_name == PASSWORD_FIELD {
        let plain = plaintext.expose_secret();
        let (bucket, entropy, fp) = password_columns(plain, fingerprint_key);
        let fp_param: Option<&[u8]> = fp.as_ref().map(|b| &b[..]);
        tx.execute(
            "UPDATE entry SET \
                password_strength_bucket = ?1, \
                password_entropy = ?2, \
                password_fingerprint = ?3 \
             WHERE uuid = ?4",
            params![i64::from(bucket), entropy, fp_param, uuid_str],
        )?;
    }

    bump_modified(&tx, &uuid_str, now)?;
    tx.commit()?;
    Ok(())
}

pub(crate) fn set_non_protected_custom_field(
    conn: &mut Connection,
    uuid: Uuid,
    field_name: &str,
    value: &str,
    now: i64,
) -> Result<(), EngineError> {
    refuse_reserved_field_name(field_name)?;
    let uuid_str = uuid.to_string();
    let tx = conn.transaction()?;
    if !entry_exists(&tx, &uuid_str)? {
        return Err(EngineError::NotFound { entity: "entry" });
    }
    push_history_snapshot(&tx, uuid)?;
    write_custom_field(&tx, &uuid_str, field_name, StoredFieldValue::Plain(value))?;
    bump_modified(&tx, &uuid_str, now)?;
    tx.commit()?;
    Ok(())
}

pub(crate) fn remove_custom_field(
    conn: &mut Connection,
    uuid: Uuid,
    field_name: &str,
    now: i64,
) -> Result<(), EngineError> {
    let uuid_str = uuid.to_string();
    let tx = conn.transaction()?;
    if !entry_exists(&tx, &uuid_str)? {
        return Err(EngineError::NotFound { entity: "entry" });
    }
    // Refuse to delete the canonical Password slot via this method —
    // it would leave the reveal path with no row to read. Callers that
    // really want to "clear" the password should set it to empty via
    // `set_protected_field`.
    if field_name == PASSWORD_FIELD {
        return Err(EngineError::NotFound {
            entity: "custom_field",
        });
    }
    push_history_snapshot(&tx, uuid)?;
    tx.execute(
        "DELETE FROM entry_protected WHERE entry_uuid = ?1 AND field_name = ?2",
        params![uuid_str, field_name],
    )?;
    tx.execute(
        "DELETE FROM entry_custom_field WHERE entry_uuid = ?1 AND field_name = ?2",
        params![uuid_str, field_name],
    )?;
    bump_modified(&tx, &uuid_str, now)?;
    tx.commit()?;
    Ok(())
}

#[allow(clippy::needless_pass_by_value)]
pub(crate) fn set_tags(
    conn: &mut Connection,
    uuid: Uuid,
    tags: Vec<String>,
    now: i64,
) -> Result<(), EngineError> {
    let uuid_str = uuid.to_string();
    let tx = conn.transaction()?;
    if !entry_exists(&tx, &uuid_str)? {
        return Err(EngineError::NotFound { entity: "entry" });
    }
    // Compare current vs requested as a normalised, deduped set.
    // A no-op set (same logical contents) must NOT push history —
    // user intent didn't change anything KDBX-observable.
    let mut current: Vec<String> = {
        let mut stmt = tx.prepare(
            "SELECT t.name FROM entry_tag et \
             JOIN tag t ON t.id = et.tag_id \
             WHERE et.entry_uuid = ?1",
        )?;
        let rows = stmt.query_map(params![uuid_str], |r| r.get::<_, String>(0))?;
        rows.collect::<Result<_, _>>()?
    };
    current.sort();
    current.dedup();
    let mut normalised_new: Vec<String> = tags
        .iter()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .collect();
    normalised_new.sort();
    normalised_new.dedup();
    let changed = current != normalised_new;
    if changed {
        push_history_snapshot(&tx, uuid)?;
    }
    tx.execute(
        "DELETE FROM entry_tag WHERE entry_uuid = ?1",
        params![uuid_str],
    )?;
    insert_tags(&tx, &uuid_str, &tags)?;
    if changed {
        bump_modified(&tx, &uuid_str, now)?;
    }
    gc_orphan_tags(&tx)?;
    tx.commit()?;
    Ok(())
}

/// Delete the history snapshots at `indices` (ascending) from an entry and
/// store `tombstones`, the custom data that records the deletion, in one
/// transaction: neither may be kept without the other.
///
/// Re-numbers the surviving snapshots so `history_index` stays a dense
/// `0..N` sequence (matching what [`crate::ingest`] writes on a fresh load
/// and what the [`crate::reads::history`] reader expects).
///
/// Deleting a history snapshot is bookkeeping, not a content edit on the
/// live entry — `entry.modified_at` is **not** bumped.
pub(crate) fn delete_history_versions(
    conn: &mut Connection,
    uuid: Uuid,
    projected_at_seq: i64,
    indices: &[u32],
    tombstones: &[CustomDataItem],
) -> Result<(), EngineError> {
    let uuid_str = uuid.to_string();
    // IMMEDIATE so the re-check below runs under the write lock (see the note).
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    // `indices` were picked from the history list the caller read before the
    // write lock. If another connection pruned or folded in versions since,
    // those indices now point at different rows — and a permanent delete must
    // not fall on the wrong version. Re-check the mirror under the lock as the
    // first thing in the transaction; on a move, refuse so the caller re-reads
    // and re-picks. (Deleting the wrong version is irreversible, so this
    // refuses rather than retry on a shifted index.)
    if crate::save::mirror_moved_since(&tx, projected_at_seq)? {
        return Err(EngineError::MirrorChangedMeanwhile);
    }
    for item in tombstones {
        tx.execute(
            "INSERT OR REPLACE INTO entry_custom_data \
             (entry_uuid, key, value, last_modified_at) VALUES (?1, ?2, ?3, ?4)",
            params![
                uuid_str,
                item.key,
                item.value,
                item.last_modified.map(|d| d.timestamp_millis()),
            ],
        )?;
    }
    // Newest first, so the indices still to go don't move.
    for index in indices.iter().rev() {
        tx.execute(
            "DELETE FROM entry_history \
             WHERE entry_uuid = ?1 AND history_index = ?2",
            params![uuid_str, i64::from(*index)],
        )?;
        tx.execute(
            "UPDATE entry_history \
             SET history_index = history_index - 1 \
             WHERE entry_uuid = ?1 AND history_index > ?2",
            params![uuid_str, i64::from(*index)],
        )?;
    }
    tx.commit()?;
    Ok(())
}

/// Restore an entry to the state captured in one of its history
/// snapshots, preserving the snapshot in the history list and pushing
/// the pre-restore live state as a brand new snapshot at the tail.
///
/// Mirrors the legacy `Vault::restore_entry_from_history` /
/// `keepass_core::Kdbx::restore_entry_from_history` contract under
/// `HistoryPolicy::Snapshot`, except that protection is never weakened
/// (below):
///
/// * Snapshot at `history_index` is **cloned** out (not consumed); the
///   list grows by one and the targeted snapshot stays put.
/// * A fresh snapshot capturing the **pre-restore live entry** is
///   appended at the tail (`history_index = old_max + 1`). Future
///   undoes can return to that pre-restore state.
/// * The live `entry` row is overwritten field-by-field from the
///   snapshot (title, username, url, notes, icon, tags, attachments,
///   custom fields, protected fields, timestamps).
/// * A restore never weakens protection: a custom field the snapshot
///   holds is protected afterwards if the snapshot protects it OR the
///   live entry protects it at restore time (the union). A field only
///   the live entry holds goes, as before.
/// * `modified_at` is bumped ([`stamp_over`]) — the restore is a real
///   content edit. `created_at`, `accessed_at`, `last_used_at`,
///   `expires_at` are restored verbatim from the snapshot.
/// * Derived columns are recomputed from the restored content:
///   `password_strength_bucket`, `password_entropy`,
///   `password_fingerprint`, `url_host`, `has_totp`.
/// * Optional inline `history_max_items` trim drops oldest snapshots
///   first (matching `keepass_core::truncate_history`'s item-budget
///   pass). `history_max_size` is left to the next round-trip through
///   keepass-core's save path — the engine doesn't model serialised
///   byte budgets here.
///
/// Protected-field wrapping reuses the bytes already in the snapshot
/// JSON: those blobs were sealed under the engine's session key at
/// ingest time, and the current `entry_protected` rows are sealed
/// under that same key, so a verbatim copy keeps the cipher chain
/// intact. A plain snapshot value raised by the union is sealed under
/// that key here. The password plaintext is briefly unwrapped (held in a
/// `Zeroizing` buffer that wipes on drop) only to compute the new
/// `password_fingerprint` HMAC, which needs plaintext bytes.
///
/// # Errors
///
/// - [`EngineError::NotFound`] (`entity = "entry"`) if no entry with
///   that uuid exists.
/// - [`EngineError::NotFound`] (`entity = "history_snapshot"`) if
///   `history_index` is outside `0..N` for that entry's history.
/// - [`EngineError::Reveal`] / [`EngineError::Wrap`] /
///   [`EngineError::SessionKey`] on protector failure.
/// - [`EngineError::Sqlite`] on storage failure.
// `projected_at_seq` (the move guard, read before the version listing) brings
// the argument count to eight. It pairs with no projection here — the listing
// is by version identity, not a whole-vault snapshot — so there is nothing to
// group it with; allow the lint rather than invent a wrapper.
#[allow(clippy::too_many_lines, clippy::too_many_arguments)]
pub(crate) fn restore_entry_from_history(
    conn: &mut Connection,
    fingerprint_key: &[u8; 32],
    protector: &dyn FieldProtector,
    uuid: Uuid,
    projected_at_seq: i64,
    history_index: u32,
    history_max_items: i32,
    now: i64,
) -> Result<(), EngineError> {
    let uuid_str = uuid.to_string();
    let session = session_key(protector)?;
    // IMMEDIATE so the re-check below runs under the write lock (see the note).
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    // `history_index` was resolved from the history list the caller read
    // before the write lock. If another connection pruned or folded in
    // versions since, the index now names a different snapshot; restoring the
    // wrong one surprises the user (though it's recoverable — the pre-restore
    // state is archived). Re-check the mirror under the lock as the first
    // thing in the transaction and refuse on a move, so the caller re-reads
    // and re-picks.
    if crate::save::mirror_moved_since(&tx, projected_at_seq)? {
        return Err(EngineError::MirrorChangedMeanwhile);
    }

    if !entry_exists(&tx, &uuid_str)? {
        return Err(EngineError::NotFound { entity: "entry" });
    }

    // ── 1. Load the target snapshot JSON ─────────────────────────────
    let target_json: Option<String> = tx
        .query_row(
            "SELECT snapshot_json FROM entry_history \
             WHERE entry_uuid = ?1 AND history_index = ?2",
            params![uuid_str, i64::from(history_index)],
            |r| r.get(0),
        )
        .optional()?;
    let Some(target_json) = target_json else {
        return Err(EngineError::NotFound {
            entity: "history_snapshot",
        });
    };
    let snap: HistorySnapshotIo = serde_json::from_str(&target_json)
        .map_err(|e| EngineError::Reveal(RevealError::Json(e)))?;

    // ── 2. Capture pre-restore live state as a new snapshot ──────────
    let pre_restore = build_live_snapshot(&tx, &uuid_str)?;
    let pre_restore_json = serde_json::to_string(&pre_restore)
        .map_err(|e| EngineError::Reveal(RevealError::Json(e)))?;

    // ── 3. Unwrap snapshot password to recompute derived columns ─────
    let wrapped_pw_bytes =
        b64_decode(&snap.password).map_err(|e| EngineError::Reveal(RevealError::Unwrap(e)))?;
    let pw_plain = open_with_key(&session, &wrapped_pw_bytes)
        .map(Zeroizing::new)
        .map_err(|e| EngineError::Reveal(RevealError::Unwrap(e.to_string())))?;
    let pw_plain_str = std::str::from_utf8(&pw_plain).map_err(|e| {
        EngineError::Reveal(RevealError::Unwrap(format!("non-utf8 plaintext: {e}")))
    })?;
    let (bucket, entropy, fp) = password_columns(pw_plain_str, fingerprint_key);
    let fp_param: Option<&[u8]> = fp.as_ref().map(|b| &b[..]);

    // ── 4. Overwrite the live entry row ──────────────────────────────
    let url_host = parse_host(&snap.url);
    let icon_index_i64 = snap.icon_index.map(i64::from);
    let modified_at = entry_change_stamps(&tx, &uuid_str, now)?.modified;
    tx.execute(
        "UPDATE entry SET \
            title = ?1, username = ?2, url = ?3, url_host = ?4, notes = ?5, \
            icon_index = ?6, icon_custom_uuid = ?7, \
            created_at = ?8, modified_at = ?9, accessed_at = ?10, \
            last_used_at = ?11, expires_at = ?12, \
            password_strength_bucket = ?13, password_entropy = ?14, password_fingerprint = ?15 \
         WHERE uuid = ?16",
        params![
            snap.title,
            snap.username,
            snap.url,
            url_host,
            snap.notes,
            icon_index_i64,
            snap.icon_custom_uuid,
            snap.created_at,
            modified_at,
            snap.accessed_at,
            snap.last_used_at,
            snap.expires_at,
            i64::from(bucket),
            entropy,
            fp_param,
            uuid_str,
        ],
    )?;

    // ── 5. Replace entry_protected: the snapshot's set, plus live's ──
    // A restore never weakens protection: a field protected on the live
    // entry now stays protected even when the snapshot predates that, so
    // note which fields those are before the live rows go.
    let live_protected = protected_field_names(&tx, &uuid_str)?;
    tx.execute(
        "DELETE FROM entry_protected WHERE entry_uuid = ?1",
        params![uuid_str],
    )?;
    // Canonical Password slot — wrapped bytes copied verbatim from the
    // snapshot (sealed under the same session key as live entries).
    tx.execute(
        "INSERT INTO entry_protected (entry_uuid, field_name, wrapped_blob) \
         VALUES (?1, ?2, ?3)",
        params![uuid_str, PASSWORD_FIELD, wrapped_pw_bytes],
    )?;
    drop(pw_plain);

    // ── 6. Replace entry_custom_field + protected custom fields ──────
    // Protected on either side means protected after (the union): a
    // snapshot-protected value is copied sealed as it is; a plain snapshot
    // value for a field the live entry protects is sealed here.
    tx.execute(
        "DELETE FROM entry_custom_field WHERE entry_uuid = ?1",
        params![uuid_str],
    )?;
    for (name, cf) in &snap.custom_fields {
        if name == PASSWORD_FIELD {
            // Mirrors ingest / create_entry policy: never duplicate the
            // canonical Password slot via a custom-field row.
            continue;
        }
        if cf.protected || live_protected.contains(name) {
            let bytes = if cf.protected {
                b64_decode(&cf.value).map_err(|e| EngineError::Reveal(RevealError::Unwrap(e)))?
            } else {
                wrap(&session, cf.value.as_bytes())?
            };
            write_custom_field(&tx, &uuid_str, name, StoredFieldValue::Protected(&bytes))?;
        } else {
            write_custom_field(&tx, &uuid_str, name, StoredFieldValue::Plain(&cf.value))?;
        }
    }

    drop(session);

    // ── 7. Replace entry_attachment links via sha256_hex resolution ──
    tx.execute(
        "DELETE FROM entry_attachment WHERE entry_uuid = ?1",
        params![uuid_str],
    )?;
    for att in &snap.attachments {
        if att.sha256_hex.is_empty() {
            // Pre-widening snapshot row — bytes can't be resolved.
            // Skip rather than insert a dangling row.
            continue;
        }
        let Some(sha_bytes) = hex_to_bytes(&att.sha256_hex) else {
            continue;
        };
        // Confirm the blob still lives in attachment_blob. Skip if it
        // was GC'd out from under us — the alternative is a FK violation
        // that aborts the whole restore.
        let exists: bool = tx
            .query_row(
                "SELECT 1 FROM attachment_blob WHERE sha256 = ?1",
                params![sha_bytes],
                |r| r.get::<_, i64>(0),
            )
            .optional()?
            .is_some();
        if !exists {
            continue;
        }
        tx.execute(
            "INSERT INTO entry_attachment (entry_uuid, attachment_name, blob_sha256) \
             VALUES (?1, ?2, ?3)",
            params![uuid_str, att.name, sha_bytes],
        )?;
    }

    // ── 8. Replace entry_tag set ─────────────────────────────────────
    tx.execute(
        "DELETE FROM entry_tag WHERE entry_uuid = ?1",
        params![uuid_str],
    )?;
    insert_tags(&tx, &uuid_str, &snap.tags)?;

    // ── 8b. Restore the facet bundle (the running usage count stays) ──
    let live_facets = crate::facets::read_entry_facets(&tx, &uuid_str)?;
    crate::facets::write_entry_facets(
        &tx,
        &uuid_str,
        &snap.facets.clone().with_usage_of(&live_facets),
    )?;

    // ── 9. Recompute has_totp from the freshly restored state ────────
    recompute_has_totp(&tx, &uuid_str)?;

    // ── 10. Append pre-restore snapshot at the tail ──────────────────
    let max_idx: Option<i64> = tx
        .query_row(
            "SELECT MAX(history_index) FROM entry_history WHERE entry_uuid = ?1",
            params![uuid_str],
            |r| r.get(0),
        )
        .optional()?
        .flatten();
    let next_idx = max_idx.map_or(0, |i| i + 1);
    tx.execute(
        "INSERT INTO entry_history (entry_uuid, history_index, snapshot_json) \
         VALUES (?1, ?2, ?3)",
        params![uuid_str, next_idx, pre_restore_json],
    )?;

    // ── 11. Trim oldest snapshots if history_max_items is exceeded ───
    // Matches the item-count budget pass in
    // `keepass_core::truncate_history`. Size budget is intentionally
    // left to the next save/round-trip — modelling serialised XML
    // bytes from inside the engine duplicates keepass-core's logic
    // and is brittle in the face of format changes.
    if history_max_items >= 0 {
        let cap = i64::from(history_max_items);
        let count: i64 = tx.query_row(
            "SELECT COUNT(*) FROM entry_history WHERE entry_uuid = ?1",
            params![uuid_str],
            |r| r.get(0),
        )?;
        if count > cap {
            let to_drop = count - cap;
            // A local trim, like `prune_history`'s: no history tombstone.
            // Drop the `to_drop` rows with the lowest history_index,
            // then renumber survivors to a dense `0..N`.
            tx.execute(
                "DELETE FROM entry_history \
                 WHERE rowid IN ( \
                    SELECT rowid FROM entry_history \
                    WHERE entry_uuid = ?1 \
                    ORDER BY history_index ASC \
                    LIMIT ?2 \
                 )",
                params![uuid_str, to_drop],
            )?;
            // Re-pack remaining indices. Single pass: shift every
            // surviving row's index down by `to_drop`. Safe even when
            // the shift produces a transient PK collision because the
            // shift order is monotonic (smallest index moves to 0).
            tx.execute(
                "UPDATE entry_history \
                 SET history_index = history_index - ?2 \
                 WHERE entry_uuid = ?1",
                params![uuid_str, to_drop],
            )?;
        }
    }

    tx.commit()?;
    Ok(())
}

/// The names of the fields the live entry `uuid_str` holds protected.
fn protected_field_names(
    tx: &Transaction<'_>,
    uuid_str: &str,
) -> Result<HashSet<String>, EngineError> {
    let mut stmt = tx.prepare("SELECT field_name FROM entry_protected WHERE entry_uuid = ?1")?;
    let names = stmt
        .query_map(params![uuid_str], |r| r.get(0))?
        .collect::<Result<_, _>>()?;
    Ok(names)
}

/// Build a [`HistorySnapshotIo`] from the **current live** state of an
/// entry — the SQL-sourced counterpart to
/// [`HistorySnapshotIo::from_entry`], which builds the same shape from
/// an in-memory `Entry`. Used by
/// [`restore_entry_from_history`] to capture the pre-restore state as
/// a brand new history row.
///
/// Protected-field wrapped bytes (the canonical `Password` slot and any
/// custom protected field) are copied verbatim from `entry_protected`
/// and re-encoded as base64 — they were already sealed under the
/// engine's session key, and the new history JSON inherits that
/// cipher chain, so no unwrap/re-wrap is needed here.
#[allow(clippy::too_many_lines)]
fn build_live_snapshot(
    tx: &Transaction<'_>,
    uuid_str: &str,
) -> Result<HistorySnapshotIo, EngineError> {
    // Scalar columns on `entry`.
    #[allow(clippy::type_complexity)]
    let row: (
        String,
        String,
        String,
        String,
        String,
        Option<i64>,
        Option<String>,
        i64,
        i64,
        i64,
        Option<i64>,
        Option<i64>,
        Option<i64>,
        Option<f64>,
    ) = tx.query_row(
        "SELECT title, username, url, url_host, notes, \
                icon_index, icon_custom_uuid, \
                created_at, modified_at, accessed_at, last_used_at, expires_at, \
                password_strength_bucket, password_entropy \
         FROM entry WHERE uuid = ?1",
        params![uuid_str],
        |r| {
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
                r.get(5)?,
                r.get(6)?,
                r.get(7)?,
                r.get(8)?,
                r.get(9)?,
                r.get(10)?,
                r.get(11)?,
                r.get(12)?,
                r.get(13)?,
            ))
        },
    )?;
    let (
        title,
        username,
        url,
        url_host,
        notes,
        icon_index,
        icon_custom_uuid,
        created_at,
        modified_at,
        accessed_at,
        last_used_at,
        expires_at,
        password_strength_bucket,
        password_entropy,
    ) = row;

    // Protected fields → wrapped-blob bytes, b64-encoded into JSON.
    let mut password_b64 = String::new();
    let mut custom_fields: HashMap<String, HistoryCustomFieldIo> = HashMap::new();
    {
        let mut stmt = tx.prepare(
            "SELECT field_name, wrapped_blob FROM entry_protected WHERE entry_uuid = ?1",
        )?;
        let mut rows = stmt.query(params![uuid_str])?;
        while let Some(r) = rows.next()? {
            let name: String = r.get(0)?;
            let blob: Vec<u8> = r.get(1)?;
            if name == PASSWORD_FIELD {
                password_b64 = b64_encode(&blob);
            } else {
                custom_fields.insert(
                    name,
                    HistoryCustomFieldIo {
                        value: b64_encode(&blob),
                        protected: true,
                    },
                );
            }
        }
    }

    // Non-protected custom fields → plaintext.
    {
        let mut stmt =
            tx.prepare("SELECT field_name, value FROM entry_custom_field WHERE entry_uuid = ?1")?;
        let mut rows = stmt.query(params![uuid_str])?;
        while let Some(r) = rows.next()? {
            let name: String = r.get(0)?;
            let value: String = r.get(1)?;
            custom_fields.insert(
                name,
                HistoryCustomFieldIo {
                    value,
                    protected: false,
                },
            );
        }
    }

    // Tags.
    let mut tags: Vec<String> = {
        let mut stmt = tx.prepare(
            "SELECT t.name FROM entry_tag et \
             JOIN tag t ON t.id = et.tag_id \
             WHERE et.entry_uuid = ?1 \
             ORDER BY t.name ASC",
        )?;
        let rows = stmt.query_map(params![uuid_str], |r| r.get::<_, String>(0))?;
        rows.collect::<Result<_, _>>()?
    };
    // Defensive: dedupe in case ingest somehow allowed duplicates.
    tags.sort();
    tags.dedup();

    // Attachments → resolve size + sha256 via the content-addressed blob.
    let attachments: Vec<HistoryAttachmentIo> = {
        let mut stmt = tx.prepare(
            "SELECT ea.attachment_name, ab.sha256, ab.size \
             FROM entry_attachment ea \
             JOIN attachment_blob ab ON ab.sha256 = ea.blob_sha256 \
             WHERE ea.entry_uuid = ?1",
        )?;
        let rows = stmt.query_map(params![uuid_str], |r| {
            let name: String = r.get(0)?;
            let sha: Vec<u8> = r.get(1)?;
            let size: i64 = r.get(2)?;
            Ok((name, sha, size))
        })?;
        rows.filter_map(Result::ok)
            .map(|(name, sha, size)| HistoryAttachmentIo {
                name,
                size: u64::try_from(size).unwrap_or(0),
                sha256_hex: bytes_to_hex(&sha),
            })
            .collect()
    };

    // Per-entry CustomData rows (migration 0006). Captured so the
    // pushed snapshot can carry `keys.field_conflict.v1` markers and
    // other Keys-namespaced metadata round-trip through the history.
    let custom_data: Vec<HistoryCustomDataItemIo> = {
        let mut stmt = tx.prepare(
            "SELECT key, value, last_modified_at FROM entry_custom_data \
             WHERE entry_uuid = ?1 ORDER BY key ASC",
        )?;
        let rows = stmt.query_map(params![uuid_str], |r| {
            Ok(HistoryCustomDataItemIo {
                key: r.get(0)?,
                value: r.get(1)?,
                last_modified_at: r.get(2)?,
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>()?
    };

    let (location_changed_at, previous_parent_uuid): (Option<i64>, Option<String>) = tx.query_row(
        "SELECT location_changed_at, previous_parent_uuid FROM entry WHERE uuid = ?1",
        params![uuid_str],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;

    Ok(HistorySnapshotIo {
        title,
        username,
        url,
        url_host,
        notes,
        password: password_b64,
        tags,
        created_at,
        modified_at,
        accessed_at,
        last_used_at,
        expires_at,
        icon_index: icon_index.map(|i| u32::try_from(i).unwrap_or(0)),
        icon_custom_uuid,
        password_strength_bucket: password_strength_bucket.map(|i| u8::try_from(i).unwrap_or(0)),
        password_entropy,
        attachments,
        custom_fields,
        custom_data,
        location_changed_at,
        previous_parent_uuid,
        facets: crate::facets::read_entry_facets(tx, uuid_str)?,
    })
}

/// Add or replace an attachment on an entry: the blob lands in the
/// content-addressed pool (`attachment_blob`, dedup'd by SHA-256, same
/// shape ingest writes) and the per-entry link row is upserted by
/// name. History snapshots before the change, like every entry
/// mutation. Blob GC stays a separate concern, mirroring
/// [`remove_attachment`].
///
/// Refused, with nothing written, if the vault's attachments would then be
/// too much for a file that holds `limit` bytes; see [`ensure_room_for`].
pub(crate) fn set_attachment(
    conn: &mut Connection,
    uuid: Uuid,
    name: &str,
    bytes: &[u8],
    now: i64,
    limit: usize,
) -> Result<(), EngineError> {
    let uuid_str = uuid.to_string();
    let tx = conn.transaction()?;
    if !entry_exists(&tx, &uuid_str)? {
        return Err(EngineError::NotFound { entity: "entry" });
    }
    ensure_room_for(&tx, &[bytes], limit)?;
    push_history_snapshot(&tx, uuid)?;
    apply_attachment_put(&tx, &uuid_str, name, bytes)?;
    bump_modified(&tx, &uuid_str, now)?;
    tx.commit()?;
    Ok(())
}

pub(crate) fn remove_attachment(
    conn: &mut Connection,
    uuid: Uuid,
    name: &str,
    now: i64,
) -> Result<(), EngineError> {
    let uuid_str = uuid.to_string();
    let tx = conn.transaction()?;
    if !entry_exists(&tx, &uuid_str)? {
        return Err(EngineError::NotFound { entity: "entry" });
    }
    push_history_snapshot(&tx, uuid)?;
    apply_attachment_remove(&tx, &uuid_str, name)?;
    bump_modified(&tx, &uuid_str, now)?;
    tx.commit()?;
    Ok(())
}

// ── Group mutations ────────────────────────────────────────────────────

#[allow(clippy::needless_pass_by_value)]
pub(crate) fn create_group(
    conn: &mut Connection,
    parent_uuid: Uuid,
    fields: NewGroupFields,
    now: i64,
    new_uuid: Uuid,
) -> Result<Uuid, EngineError> {
    let parent_str = parent_uuid.to_string();
    let new_uuid_str = new_uuid.to_string();
    let (icon_index, icon_custom_uuid) = icon_parts(&fields.icon);

    let tx = conn.transaction()?;
    if !group_exists(&tx, &parent_str)? {
        return Err(EngineError::NotFound { entity: "group" });
    }
    refuse_past_max_depth(group_and_ancestors(&tx, &parent_str)?.len(), 1)?;
    // Append after the parent's existing children. `MAX(sort_order)`
    // is NULL on an empty parent — COALESCE-to-(-1) gives us 0 for
    // the first child and `max + 1` thereafter.
    let next_sort_order: i64 = tx.query_row(
        "SELECT COALESCE(MAX(sort_order), -1) + 1 FROM \"group\" WHERE parent_uuid = ?1",
        params![parent_str],
        |r| r.get(0),
    )?;
    tx.execute(
        "INSERT INTO \"group\" (\
            uuid, parent_uuid, name, icon_index, icon_custom_uuid, notes, \
            created_at, modified_at, expires_at, is_recycle_bin, sort_order\
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, NULL, 0, ?9)",
        params![
            new_uuid_str,
            parent_str,
            fields.name,
            icon_index,
            icon_custom_uuid,
            fields.notes,
            now,
            now,
            next_sort_order,
        ],
    )?;
    tx.commit()?;
    Ok(new_uuid)
}

/// The group `uuid` and its ancestors, nearest first, ending at the root, so
/// the list's length is `uuid`'s level (the root's is 1). A group seen twice
/// means the ancestors loop without reaching the root: the mirror's tree is
/// already damaged, so this refuses rather than walk for ever.
fn group_and_ancestors(tx: &Connection, uuid: &str) -> Result<Vec<String>, EngineError> {
    let mut path: Vec<String> = Vec::new();
    let mut cursor = Some(uuid.to_owned());
    while let Some(cur) = cursor {
        if path.contains(&cur) {
            return Err(EngineError::Projection(ProjectionError::SchemaInvariant(
                format!("group {cur} is in a parent loop unreachable from the root"),
            )));
        }
        cursor = tx
            .query_row(
                "SELECT parent_uuid FROM \"group\" WHERE uuid = ?1",
                params![cur],
                |r| r.get::<_, Option<String>>(0),
            )
            .optional()?
            .flatten();
        path.push(cur);
    }
    Ok(path)
}

/// The number of levels in the subtree topped by the group `uuid`, itself
/// included: 1 for a group without subgroups. The walk never re-enters
/// `uuid`: in a damaged tree where `uuid` is in a parent loop, a move breaks
/// that loop, so the subtree it moves is the loop's other members. Counts no
/// further than one level past [`MAX_GROUP_DEPTH`], which is all a depth
/// check needs, and which bounds the walk through any other loop.
fn subtree_height(tx: &Connection, uuid: &str) -> Result<usize, EngineError> {
    let height: i64 = tx.query_row(
        "WITH RECURSIVE below(uuid, height) AS (\
            SELECT ?1, 1 \
            UNION ALL \
            SELECT g.uuid, below.height + 1 FROM \"group\" g \
            JOIN below ON g.parent_uuid = below.uuid \
            WHERE g.uuid <> ?1 AND below.height <= ?2\
         ) SELECT MAX(height) FROM below",
        params![uuid, MAX_GROUP_DEPTH],
        |r| r.get(0),
    )?;
    usize::try_from(height)
        .map_err(|e| EngineError::Sqlite(rusqlite::Error::ToSqlConversionFailure(Box::new(e))))
}

/// Refuse ([`EngineError::GroupTooDeep`]) to put a subtree `height` levels
/// tall under a group at level `parent_level`, if its deepest group would
/// sit past [`MAX_GROUP_DEPTH`]: keepass-core can't save such a tree.
fn refuse_past_max_depth(parent_level: usize, height: usize) -> Result<(), EngineError> {
    if parent_level + height > MAX_GROUP_DEPTH as usize {
        return Err(EngineError::GroupTooDeep {
            max: MAX_GROUP_DEPTH,
        });
    }
    Ok(())
}

pub(crate) fn update_group(
    conn: &mut Connection,
    uuid: Uuid,
    update: GroupUpdate,
    now: i64,
) -> Result<(), EngineError> {
    let uuid_str = uuid.to_string();
    let tx = conn.transaction()?;
    if !group_exists(&tx, &uuid_str)? {
        return Err(EngineError::NotFound { entity: "group" });
    }
    if let Some(name) = update.name {
        tx.execute(
            "UPDATE \"group\" SET name = ?1 WHERE uuid = ?2",
            params![name, uuid_str],
        )?;
    }
    if let Some(notes) = update.notes {
        tx.execute(
            "UPDATE \"group\" SET notes = ?1 WHERE uuid = ?2",
            params![notes, uuid_str],
        )?;
    }
    if let Some(icon) = update.icon {
        let (idx, custom) = icon_parts(&icon);
        tx.execute(
            "UPDATE \"group\" SET icon_index = ?1, icon_custom_uuid = ?2 WHERE uuid = ?3",
            params![idx, custom, uuid_str],
        )?;
    }
    if let Some(expiry) = update.expires_at {
        tx.execute(
            "UPDATE \"group\" SET expires_at = ?1 WHERE uuid = ?2",
            params![expiry.map(clamp_ms_to_kdbx_range), uuid_str],
        )?;
    }
    bump_group_modified(&tx, &uuid_str, now)?;
    tx.commit()?;
    Ok(())
}

/// Soft-recycle a group.
///
/// Moves the group under the database's recycle bin group, if one
/// exists. Errors with [`EngineError::NotFound`] (`entity =
/// "recycle_bin"`) when the database has no bin yet — the engine
/// deliberately does not auto-create a bin; that's a frontend decision.
///
/// Entries under the group remain untouched; they're implicitly recycled
/// by sitting under a recycled-ancestor branch. Every read path decides
/// "is this row in the bin?" by that ancestry, never by the entry's
/// stored `is_recycled` column, which a group move leaves as it was.
///
/// A recycle is a move into the bin, under [`move_group`]'s rules: the bin
/// itself, the root, and any group that contains the bin are refused with
/// [`EngineError::CycleDetected`], and the move is stamped.
pub(crate) fn recycle_group(
    conn: &mut Connection,
    uuid: Uuid,
    now: i64,
) -> Result<(), EngineError> {
    let tx = conn.transaction()?;
    if !group_exists(&tx, &uuid.to_string())? {
        return Err(EngineError::NotFound { entity: "group" });
    }
    let Some(bin) = recycle_bin_uuid(&tx)? else {
        return Err(EngineError::NotFound {
            entity: "recycle_bin",
        });
    };
    let bin = Uuid::parse_str(&bin)
        .map_err(|e| EngineError::Sqlite(rusqlite::Error::ToSqlConversionFailure(Box::new(e))))?;
    reparent_group(&tx, uuid, bin, now)?;
    tx.commit()?;
    Ok(())
}

/// Counterpart to [`recycle_group`], with `restore_entry`'s rule: moves
/// the group, with its subtree, under `new_parent_uuid` when the caller
/// chooses one. Otherwise a group directly in the bin goes back under its
/// recorded previous parent (KDBX 4.1 `<PreviousParentGroup>`, which the
/// move into the bin stamped) when that group still exists outside the bin;
/// anything else, including a group restored out of a deleted group (it
/// came from that group, still in the bin), goes to the top level (under the
/// root). A destination too deep for a vault file is refused
/// ([`EngineError::GroupTooDeep`]), never swapped for another. With no
/// parent chosen, a group not inside the bin (the bin itself included)
/// stays where it is and nothing is written.
///
/// Errors as [`move_group`] does, and [`EngineError::CycleDetected`] for the
/// root.
pub(crate) fn restore_group(
    conn: &mut Connection,
    uuid: Uuid,
    new_parent_uuid: Option<Uuid>,
    now: i64,
) -> Result<GroupRestore, EngineError> {
    let uuid_str = uuid.to_string();
    let tx = conn.transaction()?;
    let current: Option<String> = tx
        .query_row(
            "SELECT parent_uuid FROM \"group\" WHERE uuid = ?1",
            params![uuid_str],
            |r| r.get(0),
        )
        .optional()?
        .ok_or(EngineError::NotFound { entity: "group" })?;
    let current = parse_group_uuid(&current.ok_or(EngineError::CycleDetected)?)?;
    let (parent, placement) = match new_parent_uuid {
        Some(parent) => (parent, GroupRestorePlacement::ChosenParent),
        None if recycle_bin_uuid(&tx)?.as_deref() == Some(uuid_str.as_str())
            || !group_in_bin_subtree(&tx, &uuid_str)? =>
        {
            return Ok(GroupRestore {
                parent: current,
                placement: GroupRestorePlacement::NotInBin,
            });
        }
        None => match recorded_origin(&tx, &current.to_string(), || {
            crate::facets::group_previous_parent(&tx, &uuid_str)
        })? {
            Some(prev)
                if group_exists(&tx, &prev.to_string())?
                    && !group_in_bin_subtree(&tx, &prev.to_string())? =>
            {
                (prev, GroupRestorePlacement::OriginalParent)
            }
            _ => {
                let root: String = tx.query_row(
                    "SELECT uuid FROM \"group\" WHERE parent_uuid IS NULL LIMIT 1",
                    [],
                    |r| r.get(0),
                )?;
                (
                    parse_group_uuid(&root)?,
                    GroupRestorePlacement::TopLevelOriginalUnavailable,
                )
            }
        },
    };
    reparent_group(&tx, uuid, parent, now)?;
    tx.commit()?;
    Ok(GroupRestore { parent, placement })
}

/// Where a group now under `current_parent` in the bin came from, for a
/// restore: its recorded `<PreviousParentGroup>` (`recorded`) when it sits
/// directly in the bin, as a delete puts what it moves there. A group under
/// another group in the bin usually went in with it, so its own recorded
/// previous parent is from some earlier move and not where it was deleted
/// from. `None` then: the record alone can't tell that from a group moved
/// straight under a binned group from outside the bin, which also goes to
/// the top level (reported, never silent).
fn recorded_origin(
    tx: &Connection,
    current_parent: &str,
    recorded: impl FnOnce() -> Result<Option<Uuid>, EngineError>,
) -> Result<Option<Uuid>, EngineError> {
    if recycle_bin_uuid(tx)?.as_deref() == Some(current_parent) {
        recorded()
    } else {
        Ok(None)
    }
}

/// A group uuid read from the mirror, which stores them as text.
fn parse_group_uuid(s: &str) -> Result<Uuid, EngineError> {
    Uuid::parse_str(s)
        .map_err(|e| EngineError::Sqlite(rusqlite::Error::ToSqlConversionFailure(Box::new(e))))
}

/// Hard-delete a group and every descendant group / entry.
///
/// The schema's group self-FK does not declare `ON DELETE CASCADE`, and
/// `entry.group_uuid` references `"group"(uuid)` without cascade either,
/// so we recursively delete children manually. Entry child tables
/// (`entry_protected`, `entry_attachment`, `entry_custom_field`,
/// `entry_history`, `entry_tag`) cascade off `entry`.
pub(crate) fn delete_group(
    conn: &mut Connection,
    uuid: Uuid,
    now: i64,
) -> Result<DeleteGroupOutcome, EngineError> {
    let uuid_str = uuid.to_string();
    let tx = conn.transaction()?;
    // Pull the target group's parent up front so the outcome carries the
    // pre-delete attachment point. `parent_uuid` is NULL only for the
    // root group.
    let previous_parent_str: Option<String> = match tx
        .query_row(
            "SELECT parent_uuid FROM \"group\" WHERE uuid = ?1",
            params![uuid_str],
            |r| r.get::<_, Option<String>>(0),
        )
        .optional()?
    {
        Some(p) => p,
        None => return Err(EngineError::NotFound { entity: "group" }),
    };
    let previous_parent = match previous_parent_str {
        Some(s) => Some(Uuid::parse_str(&s).map_err(|e| {
            EngineError::Sqlite(rusqlite::Error::ToSqlConversionFailure(Box::new(e)))
        })?),
        None => None,
    };

    let mut outcome = DeleteGroupOutcome::default();
    delete_group_recursive(&tx, &uuid_str, previous_parent, &mut outcome, now)?;
    // The recursive cascade may have deleted entries that were the
    // last referencers of one or more tag rows. Sweep here once at the
    // end of the cascade rather than per recursive frame — every
    // `entry_tag` row affected by the cascade has already been removed
    // (cascade from `entry`), so a single pass cleans the lot.
    gc_orphan_tags(&tx)?;
    tx.commit()?;
    Ok(outcome)
}

/// Outcome of [`discard_group`]: what it did, plus the cascade it deleted
/// when the group went permanently, for the engine's change events.
#[derive(Debug)]
pub(crate) struct DiscardGroupOutcome {
    pub plan: GroupDiscardPlan,
    /// The delete's cascade; empty when the group moved to the bin.
    pub deleted: DeleteGroupOutcome,
}

/// The group `uuid_str` and every group under it, the group first.
/// `UNION` (not `UNION ALL`) ends the walk in a damaged tree with a parent
/// loop.
fn group_subtree(tx: &Connection, uuid_str: &str) -> Result<Vec<String>, EngineError> {
    let mut stmt = tx.prepare(
        "WITH RECURSIVE sub(uuid) AS (\
            SELECT ?1 \
            UNION \
            SELECT g.uuid FROM \"group\" g JOIN sub ON g.parent_uuid = sub.uuid\
         ) SELECT uuid FROM sub",
    )?;
    let groups = stmt
        .query_map(params![uuid_str], |r| r.get::<_, String>(0))?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(groups)
}

/// What [`discard_group`] would do to group `uuid_str`, read inside the
/// caller's transaction, refusing as [`discard_group`] documents.
fn read_discard_plan(tx: &Connection, uuid_str: &str) -> Result<GroupDiscardPlan, EngineError> {
    let parent: Option<String> = tx
        .query_row(
            "SELECT parent_uuid FROM \"group\" WHERE uuid = ?1",
            params![uuid_str],
            |r| r.get(0),
        )
        .optional()?
        .ok_or(EngineError::NotFound { entity: "group" })?;
    // The root holds every group, the bin's place included; it is never
    // deleted (as it is never moved: `reparent_group`).
    if parent.is_none() {
        return Err(EngineError::CycleDetected);
    }
    // The bin itself counts: deleting it takes everything in it.
    let bin = recycle_bin_uuid(tx)?;
    if let Some(bin) = &bin
        && group_and_ancestors(tx, bin)?.iter().any(|g| g == uuid_str)
    {
        return Err(EngineError::RecycleBinInsideGroup);
    }
    let groups = group_subtree(tx, uuid_str)?;
    let mut entry_count = 0;
    {
        let mut stmt = tx.prepare("SELECT COUNT(*) FROM entry WHERE group_uuid = ?1")?;
        for group in &groups {
            let n: i64 = stmt.query_row(params![group], |r| r.get(0))?;
            entry_count += crate::reads::u64_from_db_column(n, 0)?;
        }
    }
    let fate = if !group_in_bin_subtree(tx, uuid_str)? && recycling_keeps_entries(tx)? {
        // The move must fit a vault file, as any group move must. A bin yet
        // to be minted sits directly under the root.
        let bin_level = match &bin {
            Some(bin) => group_and_ancestors(tx, bin)?.len(),
            None => MINTED_BIN_LEVEL,
        };
        refuse_past_max_depth(bin_level, subtree_height(tx, uuid_str)?)?;
        GroupDiscardFate::MovedToRecycleBin
    } else {
        GroupDiscardFate::DeletedPermanently
    };
    Ok(GroupDiscardPlan {
        entry_count,
        subgroup_count: (groups.len() - 1) as u64,
        fate,
    })
}

/// The level ([`group_and_ancestors`]'s length) of a recycle bin
/// [`mint_recycle_bin`] makes: a child of the root.
const MINTED_BIN_LEVEL: usize = 2;

/// What [`discard_group`] would do to group `uuid`, without doing it. Fails
/// as [`discard_group`] would.
pub(crate) fn discard_group_plan(
    conn: &Connection,
    uuid: Uuid,
) -> Result<GroupDiscardPlan, EngineError> {
    read_discard_plan(conn, &uuid.to_string())
}

/// A user's delete of group `uuid`, in one transaction, with `KeePass`'s
/// semantics: the group moves into the Recycle Bin whole, its subgroups and
/// entries inside it, so the folder structure is kept and the group can be
/// restored from there (minting the bin when it is enabled but has no group).
/// The move is [`recycle_group`]'s, stamping the group's
/// `<PreviousParentGroup>`. Everything under a group in the bin reads as
/// recycled by ancestry, as for a file another `KeePass` client wrote.
///
/// With no bin and none kept, or with the group already inside the bin, the
/// group, its subgroups and their entries are deleted permanently, with
/// tombstones, as [`delete_group`] deletes them, if `permanent` allows it.
///
/// Refuses, writing nothing: [`EngineError::WouldDeletePermanently`] when the
/// delete would be permanent and `permanent` is [`PermanentDelete::Refuse`],
/// [`EngineError::RecycleBinInsideGroup`] when the group is the bin or the
/// bin sits inside it (the delete would take the bin and all it holds),
/// [`EngineError::CycleDetected`] for the root, and
/// [`EngineError::GroupTooDeep`] when the group's subtree would nest too
/// deep under the bin for a vault file.
pub(crate) fn discard_group(
    conn: &mut Connection,
    uuid: Uuid,
    permanent: PermanentDelete,
    now: i64,
) -> Result<DiscardGroupOutcome, EngineError> {
    let uuid_str = uuid.to_string();
    let tx = conn.transaction()?;
    let plan = read_discard_plan(&tx, &uuid_str)?;
    let mut deleted = DeleteGroupOutcome::default();
    match plan.fate {
        GroupDiscardFate::MovedToRecycleBin => {
            let bin = bin_for_recycling(&tx, now)?.ok_or(EngineError::NotFound {
                entity: "recycle_bin",
            })?;
            reparent_group(&tx, uuid, parse_group_uuid(&bin)?, now)?;
        }
        GroupDiscardFate::DeletedPermanently if permanent == PermanentDelete::Refuse => {
            return Err(EngineError::WouldDeletePermanently);
        }
        GroupDiscardFate::DeletedPermanently => {
            let parent: String = tx.query_row(
                "SELECT parent_uuid FROM \"group\" WHERE uuid = ?1",
                params![uuid_str],
                |r| r.get(0),
            )?;
            let parent = parse_group_uuid(&parent)?;
            delete_group_recursive(&tx, &uuid_str, Some(parent), &mut deleted, now)?;
            gc_orphan_tags(&tx)?;
        }
    }
    tx.commit()?;
    Ok(DiscardGroupOutcome { plan, deleted })
}

/// Permanently purge the recycle bin's CONTENTS — hard-delete every entry and
/// subgroup sitting inside the bin, recording a `<DeletedObjects>` tombstone
/// for each so the purge propagates cross-peer, while KEEPING the bin group
/// itself (emptying the bin is not the same as disabling it).
///
/// A no-op returning an empty outcome when the vault has no recycle bin group
/// (bin disabled, or never created). This is a pure composition of the
/// existing permanent-delete primitives — `delete_group_recursive` for the
/// bin's subgroups, the shared `delete_direct_child_entries` tombstone+delete
/// for entries sitting directly in the bin — so it inherits the same tombstone
/// semantics and introduces no new merge or tombstone policy.
pub(crate) fn empty_recycle_bin(
    conn: &mut Connection,
    now: i64,
) -> Result<DeleteGroupOutcome, EngineError> {
    let tx = conn.transaction()?;
    let Some(bin_str) = recycle_bin_uuid(&tx)? else {
        // No bin group → nothing to purge.
        tx.commit()?;
        return Ok(DeleteGroupOutcome::default());
    };
    let bin_uuid = Uuid::parse_str(&bin_str)
        .map_err(|e| EngineError::Sqlite(rusqlite::Error::ToSqlConversionFailure(Box::new(e))))?;

    let mut outcome = DeleteGroupOutcome::default();

    // Subgroups of the bin (where a recycled *group* lands): cascade-delete
    // each — entries, nested groups, and every tombstone — but never the bin
    // itself.
    let child_groups: Vec<String> = {
        let mut stmt = tx.prepare("SELECT uuid FROM \"group\" WHERE parent_uuid = ?1")?;
        stmt.query_map(params![bin_str], |r| r.get::<_, String>(0))?
            .collect::<Result<Vec<_>, _>>()?
    };
    for child in child_groups {
        delete_group_recursive(&tx, &child, Some(bin_uuid), &mut outcome, now)?;
    }

    // Entries sitting directly in the bin, attributed to the bin.
    delete_direct_child_entries(&tx, &bin_str, bin_uuid, &mut outcome, now)?;

    // One orphan-tag sweep at the end of the whole purge (mirrors
    // `delete_group`): every `entry_tag` row the purge could orphan is gone.
    gc_orphan_tags(&tx)?;
    tx.commit()?;
    Ok(outcome)
}

/// Hard-delete every entry sitting directly in `group_uuid`, recording a
/// `<DeletedObjects>` tombstone for each (Phase 5b — the owner-rows ingest
/// reconciles deletes per entry uuid, so without a tombstone a peer would
/// resurrect these entries, re-parented to root, on the next sync) and
/// pushing each onto `outcome.deleted_entries` attributed to
/// `attributed_parent` (the group it sat in immediately before deletion).
///
/// Shared by the `delete_group` cascade and `empty_recycle_bin` so the two
/// bulk-delete paths tombstone identically. The caller owns the orphan-tag
/// sweep (`gc_orphan_tags`) — run it once at the end of a cascade, not per
/// frame.
fn delete_direct_child_entries(
    tx: &Transaction<'_>,
    group_uuid: &str,
    attributed_parent: Uuid,
    outcome: &mut DeleteGroupOutcome,
    now: i64,
) -> Result<(), EngineError> {
    // Collect uuids first for the event.
    let child_entries: Vec<String> = {
        let mut stmt = tx.prepare("SELECT uuid FROM entry WHERE group_uuid = ?1")?;
        stmt.query_map(params![group_uuid], |r| r.get::<_, String>(0))?
            .collect::<Result<Vec<_>, _>>()?
    };
    for entry_uuid_str in child_entries {
        let entry_uuid = Uuid::parse_str(&entry_uuid_str).map_err(|e| {
            EngineError::Sqlite(rusqlite::Error::ToSqlConversionFailure(Box::new(e)))
        })?;
        outcome
            .deleted_entries
            .push((entry_uuid, attributed_parent));
        let deleted_at = entry_change_stamps(tx, &entry_uuid_str, now)?.modified;
        record_tombstone(tx, &entry_uuid_str, deleted_at)?;
    }
    tx.execute(
        "DELETE FROM entry WHERE group_uuid = ?1",
        params![group_uuid],
    )?;
    Ok(())
}

fn delete_group_recursive(
    tx: &Transaction<'_>,
    uuid: &str,
    parent_uuid: Option<Uuid>,
    outcome: &mut DeleteGroupOutcome,
    now: i64,
) -> Result<(), EngineError> {
    let self_uuid = Uuid::parse_str(uuid)
        .map_err(|e| EngineError::Sqlite(rusqlite::Error::ToSqlConversionFailure(Box::new(e))))?;

    // Children first so the cascade order is leaves-up.
    let children: Vec<String> = {
        let mut stmt = tx.prepare("SELECT uuid FROM \"group\" WHERE parent_uuid = ?1")?;
        stmt.query_map(params![uuid], |r| r.get::<_, String>(0))?
            .collect::<Result<Vec<_>, _>>()?
    };
    for child in children {
        delete_group_recursive(tx, &child, Some(self_uuid), outcome, now)?;
    }

    // Direct child entries (tombstoned + recorded, attributed to this group).
    delete_direct_child_entries(tx, uuid, self_uuid, outcome, now)?;

    let deleted_at = group_change_stamps(tx, uuid, now)?.modified;
    tx.execute("DELETE FROM \"group\" WHERE uuid = ?1", params![uuid])?;
    outcome.deleted_groups.push((self_uuid, parent_uuid));
    // Tombstone the group itself too (kdbx-native `<DeletedObjects>` covers
    // entries *and* groups — sync-merge-strategies §4). Consuming group
    // tombstones to remove a peer's live group is Phase 5d; recording them now
    // is forward-compatible and stops the group resurrecting later.
    record_tombstone(tx, uuid, deleted_at)?;
    Ok(())
}

pub(crate) fn move_group(
    conn: &mut Connection,
    uuid: Uuid,
    new_parent_uuid: Uuid,
    now: i64,
) -> Result<MoveGroupOutcome, EngineError> {
    let tx = conn.transaction()?;
    let outcome = reparent_group(&tx, uuid, new_parent_uuid, now)?;
    tx.commit()?;
    Ok(outcome)
}

/// Move group `uuid` under `new_parent_uuid`, at the end of its children,
/// stamping the move. Refuses ([`EngineError::CycleDetected`]) a move under
/// itself or a descendant, and any move of the root, and
/// ([`EngineError::GroupTooDeep`]) a move that would nest the group's
/// subtree past [`MAX_GROUP_DEPTH`]. The body shared by [`move_group`] and
/// [`recycle_group`]; the caller owns the transaction.
fn reparent_group(
    tx: &Connection,
    uuid: Uuid,
    new_parent_uuid: Uuid,
    now: i64,
) -> Result<MoveGroupOutcome, EngineError> {
    let uuid_str = uuid.to_string();
    let new_parent_str = new_parent_uuid.to_string();

    if uuid_str == new_parent_str {
        return Err(EngineError::CycleDetected);
    }
    let previous_parent_str: Option<String> = match tx
        .query_row(
            "SELECT parent_uuid FROM \"group\" WHERE uuid = ?1",
            params![uuid_str],
            |r| r.get::<_, Option<String>>(0),
        )
        .optional()?
    {
        Some(p) => p,
        None => return Err(EngineError::NotFound { entity: "group" }),
    };
    if !group_exists(tx, &new_parent_str)? {
        return Err(EngineError::NotFound { entity: "group" });
    }
    // The root has no parent, and every group descends from it: moving it
    // anywhere would be a cycle.
    let Some(previous_parent_str) = previous_parent_str else {
        return Err(EngineError::CycleDetected);
    };
    let from_parent = Uuid::parse_str(&previous_parent_str)
        .map_err(|e| EngineError::Sqlite(rusqlite::Error::ToSqlConversionFailure(Box::new(e))))?;

    // The new parent's ancestors holding `uuid` means a move under itself.
    let new_parent_path = group_and_ancestors(tx, &new_parent_str)?;
    if new_parent_path.contains(&uuid_str) {
        return Err(EngineError::CycleDetected);
    }
    refuse_past_max_depth(new_parent_path.len(), subtree_height(tx, &uuid_str)?)?;

    // Append at the end of the new parent's children. `MAX(sort_order)`
    // is NULL when the destination is empty; COALESCE-to-(-1) makes the
    // first child land at 0.
    let next_sort_order: i64 = tx.query_row(
        "SELECT COALESCE(MAX(sort_order), -1) + 1 FROM \"group\" WHERE parent_uuid = ?1",
        params![new_parent_str],
        |r| r.get(0),
    )?;
    // Stamp <LocationChanged> (5d group re-parent LWW key) as well as
    // modified_at — a move is a location event distinct from a metadata
    // edit, so the two facets carry independent LWW stamps (mirrors
    // entry move).
    let stamps = group_change_stamps(tx, &uuid_str, now)?;
    tx.execute(
        "UPDATE \"group\" \
         SET parent_uuid = ?1, sort_order = ?2, modified_at = ?3, location_changed_at = ?4 \
         WHERE uuid = ?5",
        params![
            new_parent_str,
            next_sort_order,
            stamps.modified,
            stamps.location,
            uuid_str
        ],
    )?;
    // `<PreviousParentGroup>`: the parent this move took the group from, as
    // the entry moves record in `previous_parent_uuid`.
    if from_parent != new_parent_uuid {
        crate::facets::set_group_previous_parent(tx, &uuid_str, Some(from_parent))?;
    }
    Ok(MoveGroupOutcome {
        from_parent,
        to_parent: new_parent_uuid,
    })
}

/// Reorder `uuid` within its current parent's child list. `new_position`
/// is the 0-based final index in the parent's sibling sequence; values
/// past the last index clamp to the end.
///
/// Returns the full ordered list of sibling uuids under the parent so
/// the engine can publish a [`crate::events::ChangeEvent::GroupsReordered`]
/// event covering every row whose `sort_order` changed.
///
/// Strategy: pull all sibling uuids ordered by current `sort_order`,
/// remove the target from its old slot, splice it at `new_position`,
/// then rewrite every sibling's `sort_order` as its new index.
/// Renumbering everything is the simplest correct approach and is
/// trivially cheap — a single parent rarely holds more than a few
/// dozen direct children.
///
/// Cross-parent moves go through [`move_group`] instead; this method
/// refuses to alter parentage.
pub(crate) fn reorder_group(
    conn: &mut Connection,
    uuid: Uuid,
    new_position: u32,
    now: i64,
) -> Result<ReorderGroupOutcome, EngineError> {
    let uuid_str = uuid.to_string();
    let tx = conn.transaction()?;

    // Look up the target group + its parent. The root group has
    // `parent_uuid IS NULL` and cannot be reordered (it has no siblings
    // by construction); we reject that case as a no-op error rather
    // than silently doing nothing.
    let parent_str: Option<String> = match tx
        .query_row(
            "SELECT parent_uuid FROM \"group\" WHERE uuid = ?1",
            params![uuid_str],
            |r| r.get::<_, Option<String>>(0),
        )
        .optional()?
    {
        Some(p) => p,
        None => return Err(EngineError::NotFound { entity: "group" }),
    };
    let Some(parent_str) = parent_str else {
        // The root group has no siblings — reordering it is degenerate.
        // Treat as not-found rather than introducing a new error
        // variant; the FFI layer maps that cleanly to a foreign error
        // and the surface stays minimal.
        return Err(EngineError::NotFound { entity: "group" });
    };

    // Pull current sibling order (ascending by sort_order, with the
    // same tie-breakers as `group_tree` so the read and write paths
    // agree on order when sort_order values collide).
    let mut siblings: Vec<String> = {
        let mut stmt = tx.prepare(
            "SELECT uuid FROM \"group\" \
             WHERE parent_uuid = ?1 \
             ORDER BY sort_order ASC, name ASC, uuid ASC",
        )?;
        stmt.query_map(params![parent_str], |r| r.get::<_, String>(0))?
            .collect::<Result<Vec<_>, _>>()?
    };

    // Splice the target into its new position. Position values past
    // the end clamp to "last" — drag-reorder UIs often pass
    // `siblings.len()` to mean "put it at the end".
    let Some(current_idx) = siblings.iter().position(|s| s == &uuid_str) else {
        // The row exists (we read its parent above) but isn't under
        // its own parent in the sibling list — impossible without
        // schema corruption. Surface as not-found rather than panicking.
        return Err(EngineError::NotFound { entity: "group" });
    };
    let target = siblings.remove(current_idx);
    let clamped = (new_position as usize).min(siblings.len());
    siblings.insert(clamped, target);

    // Rewrite every sibling's sort_order to its new index. A single
    // statement per row keeps the SQL trivial; bulk-update via a CTE
    // would be cleverer but not measurably faster at these row counts.
    for (idx, sibling_uuid) in siblings.iter().enumerate() {
        let pos = i64::try_from(idx).unwrap_or(i64::MAX);
        tx.execute(
            "UPDATE \"group\" SET sort_order = ?1 WHERE uuid = ?2",
            params![pos, sibling_uuid],
        )?;
    }
    // Bump modified_at only on the row the user actually moved; the
    // other siblings keep their original modified_at because their
    // logical contents didn't change.
    bump_group_modified(&tx, &uuid_str, now)?;
    tx.commit()?;

    let siblings_in_order = siblings
        .into_iter()
        .map(|s| {
            Uuid::parse_str(&s).map_err(|e| {
                EngineError::Sqlite(rusqlite::Error::ToSqlConversionFailure(Box::new(e)))
            })
        })
        .collect::<Result<Vec<_>, _>>()?;

    Ok(ReorderGroupOutcome { siblings_in_order })
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusqlite::Connection;

    /// Minimal fixed-key protector for the low-level mutation tests.
    #[derive(Debug)]
    struct FixedProtector([u8; 32]);

    impl FieldProtector for FixedProtector {
        fn acquire_session_key(
            &self,
        ) -> Result<SessionKey, keepass_core::protector::ProtectorError> {
            Ok(SessionKey::from_bytes(self.0))
        }
    }

    /// A `prune_history` call for the structural tests: parse the entry uuid.
    fn prune(tx: &Transaction<'_>, entry: &str) {
        let uuid = Uuid::parse_str(entry).expect("valid uuid");
        prune_history(tx, uuid).unwrap();
    }

    /// Spin up a minimal `SQLite` DB with the engine's schema and a single
    /// group + entry row so we can hand-craft history rows for prune
    /// tests without going through the full Engine wiring.
    fn bare_db_with_entry() -> (Connection, String) {
        let mut conn = Connection::open_in_memory().expect("in-memory db");
        crate::migrations::apply_pending(&mut conn).expect("migrate");
        let root = Uuid::new_v4().to_string();
        let entry = Uuid::new_v4().to_string();
        conn.execute(
            "INSERT INTO \"group\" (uuid, parent_uuid, name, created_at, modified_at) \
             VALUES (?1, NULL, 'r', 0, 0)",
            params![root],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO entry (uuid, group_uuid, created_at, modified_at, accessed_at) \
             VALUES (?1, ?2, 0, 0, 0)",
            params![entry, root],
        )
        .unwrap();
        // The canonical Password slot row is part of the engine's
        // baseline invariant — create_entry always inserts one. We
        // include it here so `build_live_snapshot` could be called
        // (none of these prune tests need it, but the invariant is
        // preserved).
        conn.execute(
            "INSERT INTO entry_protected (entry_uuid, field_name, wrapped_blob) \
             VALUES (?1, 'Password', X'')",
            params![entry],
        )
        .unwrap();
        (conn, entry)
    }

    /// Insert a hand-crafted history row at `index`. Marker rows carry
    /// a `keys.field_conflict.v1` `custom_data` entry; unmarked rows
    /// have an empty list.
    fn insert_history_row(conn: &Connection, entry_uuid: &str, index: i64, marker: bool) {
        let cd = if marker {
            r#"[{"key":"keys.field_conflict.v1","value":"x"}]"#
        } else {
            "[]"
        };
        let json = format!(
            r#"{{"title":"row-{index}","username":"","url":"","modified_at":{index},"custom_data":{cd}}}"#
        );
        conn.execute(
            "INSERT INTO entry_history (entry_uuid, history_index, snapshot_json) \
             VALUES (?1, ?2, ?3)",
            params![entry_uuid, index, json],
        )
        .unwrap();
    }

    /// A *legacy* parked-conflict marker snapshot is an ordinary eviction
    /// candidate — nothing pins it. Pre-redesign builds pinned these forever
    /// (a marker never counted against the quota and never got dropped), so an
    /// old vault's marker lived on immortally; removing the pin lets it age out
    /// through the normal quota trim. Here: 5 marker-tagged (oldest) + 2
    /// unmarked (newest), cap = 3 → the three most-recent rows survive
    /// regardless of the marker tag, and four of the five markers are evicted.
    #[test]
    fn prune_history_evicts_legacy_markers_like_any_other() {
        let (mut conn, entry) = bare_db_with_entry();
        crate::meta::write_history_max_items(&conn, 3).unwrap();
        crate::meta::write_history_max_size(&conn, -1).unwrap();
        for i in 0..5 {
            insert_history_row(&conn, &entry, i, true);
        }
        for i in 5..7 {
            insert_history_row(&conn, &entry, i, false);
        }
        let tx = conn.transaction().unwrap();
        prune(&tx, &entry);
        tx.commit().unwrap();

        // Trimmed to the cap; markers carry no special protection.
        let mut stmt = conn
            .prepare("SELECT snapshot_json FROM entry_history WHERE entry_uuid = ?1")
            .unwrap();
        let survivors: Vec<String> = stmt
            .query_map(params![entry], |r| r.get::<_, String>(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(survivors.len(), 3, "trimmed to cap regardless of markers");

        // The survivors are the three most-recent rows (indices 4, 5, 6):
        // one marker (`row-4`) plus the two unmarked rows. The four oldest
        // markers (`row-0`..`row-3`) were evicted — proof the pin is gone.
        for title in ["row-4", "row-5", "row-6"] {
            assert!(
                survivors.iter().any(|json| json.contains(title)),
                "expected recent row {title} to survive; got {survivors:?}",
            );
        }
        assert!(
            survivors
                .iter()
                .any(|json| json.contains("keys.field_conflict.v1")),
            "the one recent marker (row-4) should survive on recency alone",
        );
    }

    /// Pruning re-packs `history_index` into a dense `0..N` after
    /// eviction.
    #[test]
    fn prune_history_repacks_indices_densely() {
        let (mut conn, entry) = bare_db_with_entry();
        crate::meta::write_history_max_items(&conn, 2).unwrap();
        crate::meta::write_history_max_size(&conn, -1).unwrap();
        for i in 0..5 {
            insert_history_row(&conn, &entry, i, false);
        }
        let tx = conn.transaction().unwrap();
        prune(&tx, &entry);
        tx.commit().unwrap();

        let mut stmt = conn
            .prepare(
                "SELECT history_index FROM entry_history WHERE entry_uuid = ?1 \
                 ORDER BY history_index ASC",
            )
            .unwrap();
        let idxs: Vec<i64> = stmt
            .query_map(params![entry], |r| r.get::<_, i64>(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        assert_eq!(idxs, vec![0, 1], "re-packed to dense 0..N");
    }

    /// One blob per root class plus a genuine orphan: the sweep must
    /// reap exactly the orphan and spare live links, history-snapshot
    /// shas, and parked-conflict rows (the Finding-#7 GC root).
    #[test]
    fn gc_attachment_blobs_reaps_only_unrooted() {
        let (mut conn, entry) = bare_db_with_entry();
        let put_blob = |conn: &Connection, byte: u8| -> [u8; 32] {
            let sha = [byte; 32];
            conn.execute(
                "INSERT INTO attachment_blob (sha256, bytes, size) VALUES (?1, x'00', 1)",
                params![sha.as_slice()],
            )
            .unwrap();
            sha
        };
        let live = put_blob(&conn, 1);
        let hist = put_blob(&conn, 2);
        let parked = put_blob(&conn, 3);
        let orphan = put_blob(&conn, 4);

        conn.execute(
            "INSERT INTO entry_attachment (entry_uuid, attachment_name, blob_sha256) \
             VALUES (?1, 'live.txt', ?2)",
            params![entry, live.as_slice()],
        )
        .unwrap();
        let hist_hex = hist.iter().fold(String::with_capacity(64), |mut acc, b| {
            use std::fmt::Write as _;
            let _ = write!(acc, "{b:02x}");
            acc
        });
        let json = format!(
            r#"{{"title":"t","username":"","url":"","attachments":[{{"name":"h.txt","size":1,"sha256_hex":"{hist_hex}"}}]}}"#
        );
        conn.execute(
            "INSERT INTO entry_history (entry_uuid, history_index, snapshot_json) \
             VALUES (?1, 0, ?2)",
            params![entry, json],
        )
        .unwrap();
        // The GC reads only the blob-ref root, never the record itself.
        conn.execute(
            "INSERT INTO conflict_entry (owner, entry_uuid, entry_json) VALUES ('peer', ?1, '{}')",
            params![entry],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO conflict_entry_blob_ref (owner, entry_uuid, blob_sha256) \
             VALUES ('peer', ?1, ?2)",
            params![entry, parked.as_slice()],
        )
        .unwrap();

        let removed = gc_attachment_blobs(&mut conn).expect("gc");
        assert_eq!(removed, 1, "exactly the orphan is reaped");
        let remaining: i64 = conn
            .query_row("SELECT COUNT(*) FROM attachment_blob", [], |r| r.get(0))
            .unwrap();
        assert_eq!(remaining, 3, "live + history + parked roots survive");
        let orphan_left: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM attachment_blob WHERE sha256 = ?1",
                params![orphan.as_slice()],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(orphan_left, 0, "the orphan is the one that went");
    }

    #[test]
    fn an_entry_already_holding_an_unstorable_attachment_name_still_projects_and_can_remove_it() {
        // The invariant the add-guard must preserve: refusing unstorable names
        // on ADD must never strip the right to keep saving — or to remove — an
        // entry that already holds one (a vault written by another tool, or by
        // an earlier build before this guard). The guard lives only in
        // `apply_attachment_put`, so neither projection (the first step of every
        // KDBX write) nor `remove_attachment` rejects such a name. keyhole can't
        // reach this case — no verb will store the bad name — so it's seeded
        // directly here.
        let (mut conn, entry) = bare_db_with_entry();
        // bare_db_with_entry leaves the Password slot empty (X''), which can't
        // be projected; a real save wraps it with FixedProtector([0x9c; 32]) so
        // projection — the first step of every KDBX write — can run. That save
        // archives the empty pre-save Password into history, so drop that one
        // snapshot too, leaving only the valid live entry for projection.
        save_with(&mut conn, &entry, Vec::new());
        conn.execute(
            "DELETE FROM entry_history WHERE entry_uuid = ?1",
            params![entry],
        )
        .unwrap();

        let bad = "bad\u{1}.txt"; // a U+0001 no KDBX (XML 1.0) can store verbatim
        assert!(
            !keepass_core::model::is_kdbx_text(bad),
            "test premise: the name is genuinely unstorable",
        );
        // Seed the link row directly, bypassing the add guard.
        let sha = [0xaa_u8; 32];
        conn.execute(
            "INSERT INTO attachment_blob (sha256, bytes, size) VALUES (?1, x'00', 1)",
            params![sha.as_slice()],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO entry_attachment (entry_uuid, attachment_name, blob_sha256) \
             VALUES (?1, ?2, ?3)",
            params![entry, bad, sha.as_slice()],
        )
        .unwrap();

        let protector = FixedProtector([0x9c; 32]);
        // Still saves: projection does not choke on the pre-existing name.
        crate::projection::project(&conn, &protector)
            .expect("an entry holding an unstorable attachment name must still project");

        // And the attachment can be removed, by its exact stored name.
        let uuid = Uuid::parse_str(&entry).unwrap();
        remove_attachment(&mut conn, uuid, bad, 1)
            .expect("removing a pre-existing unstorable-named attachment must work");
        let left: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM entry_attachment WHERE entry_uuid = ?1",
                params![entry],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(left, 0, "the unstorable-named attachment was removed");
        crate::projection::project(&conn, &protector).expect("projection after removal");
    }

    fn history_len(conn: &Connection, entry: &str) -> i64 {
        conn.query_row(
            "SELECT COUNT(*) FROM entry_history WHERE entry_uuid = ?1",
            params![entry],
            |r| r.get(0),
        )
        .unwrap()
    }

    fn field(name: &str, value: &str, protected: bool) -> crate::model::NewCustomField {
        crate::model::NewCustomField {
            name: name.to_owned(),
            value: SecretString::from(value.to_owned()),
            protected,
        }
    }

    fn save_with(conn: &mut Connection, entry: &str, fields: Vec<crate::model::NewCustomField>) {
        let save = EntrySave {
            title: String::new(),
            username: String::new(),
            url: String::new(),
            notes: String::new(),
            password: SecretString::from("pw".to_owned()),
            icon: IconRef::Builtin(0),
            expires_at: None,
            custom_fields: fields,
            tags: Vec::new(),
            base_revision: EntryRevision([0; 32]),
        };
        let uuid = Uuid::parse_str(entry).expect("valid uuid");
        let protector = FixedProtector([0x9c; 32]);
        let save = EntrySave {
            base_revision: entry_revision(conn, &[0; 32], &protector, uuid).unwrap(),
            ..save
        };
        save_entry(conn, &[0; 32], &protector, uuid, save, 1).unwrap();
    }

    #[test]
    fn standard_names_are_refused_as_custom_fields_but_the_password_stays_settable() {
        let (mut conn, entry) = bare_db_with_entry();
        let uuid = Uuid::parse_str(&entry).expect("valid uuid");
        let protector = FixedProtector([0x9c; 32]);
        assert!(matches!(
            set_protected_field(
                &mut conn,
                &[0; 32],
                &protector,
                uuid,
                "UserName",
                SecretString::from("shadow".to_owned()),
                1,
            ),
            Err(EngineError::ReservedFieldName { .. })
        ));
        assert!(matches!(
            set_non_protected_custom_field(&mut conn, uuid, "Notes", "shadow", 1,),
            Err(EngineError::ReservedFieldName { .. })
        ));
        let save = EntrySave {
            title: String::new(),
            username: String::new(),
            url: String::new(),
            notes: String::new(),
            password: SecretString::from("pw".to_owned()),
            icon: IconRef::Builtin(0),
            expires_at: None,
            custom_fields: vec![field("Password", "shadow", true)],
            tags: Vec::new(),
            base_revision: EntryRevision([0; 32]),
        };
        assert!(matches!(
            save_entry(&mut conn, &[0; 32], &protector, uuid, save, 1),
            Err(EngineError::ReservedFieldName { .. })
        ));
        // A name a KDBX file can't hold as written is refused too.
        for name in ["A\u{B}B", "Pin\r", "\u{FFFF}"] {
            assert!(
                matches!(
                    set_non_protected_custom_field(&mut conn, uuid, name, "v", 1),
                    Err(EngineError::ReservedFieldName { .. })
                ),
                "{name:?}"
            );
        }
        assert_eq!(history_len(&conn, &entry), 0, "a refusal writes nothing");

        // The entry's own password is set under the same name, and must be.
        set_protected_field(
            &mut conn,
            &[0; 32],
            &protector,
            uuid,
            "Password",
            SecretString::from("new-pw".to_owned()),
            1,
        )
        .expect("the password itself stays settable");
    }

    #[test]
    fn save_over_an_unreadable_secret_proceeds() {
        // A Password blob that doesn't open under the session key (corrupt,
        // or sealed under another key). Its value can't be shown equal to
        // the new one, so the save must replace it (archiving one
        // snapshot), not fail on the comparison.
        let (mut conn, entry) = bare_db_with_entry();
        conn.execute(
            "UPDATE entry_protected SET wrapped_blob = X'DEADBEEFDEADBEEF' \
             WHERE entry_uuid = ?1",
            params![entry],
        )
        .unwrap();
        // Everything else already matches the save, so only the secret
        // decides the comparison.
        conn.execute(
            "UPDATE entry SET icon_index = 0 WHERE uuid = ?1",
            params![entry],
        )
        .unwrap();
        save_with(&mut conn, &entry, Vec::new());
        assert_eq!(history_len(&conn, &entry), 1);
    }

    #[test]
    fn protected_and_plain_fields_of_one_name_compare_apart() {
        // A mirror written before every write kept a field to one table can
        // hold a protected and a plain field of one name. The two compare
        // apart: a save that changes only the protected value archives the
        // old state, and it leaves one field of that name.
        let (mut conn, entry) = bare_db_with_entry();
        save_with(&mut conn, &entry, vec![field("X", "a", true)]);
        conn.execute(
            "INSERT INTO entry_custom_field (entry_uuid, field_name, value) VALUES (?1, 'X', 'b')",
            params![entry],
        )
        .unwrap();
        let before = history_len(&conn, &entry);
        save_with(
            &mut conn,
            &entry,
            vec![field("X", "c", true), field("X", "b", false)],
        );
        assert_eq!(history_len(&conn, &entry), before + 1);
        // The save collapses the pair to the later field in its list.
        let plain: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM entry_custom_field WHERE entry_uuid = ?1",
                params![entry],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(plain, 1);
        let protected: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM entry_protected WHERE entry_uuid = ?1 AND field_name = 'X'",
                params![entry],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(protected, 0);
    }

    /// A limit that leaves `room` bytes for attachments once the allowance
    /// for everything else is taken off.
    fn limit_with_room(room: usize) -> usize {
        XML_ALLOWANCE_BYTES + room
    }

    /// Attach `bytes` to `entry` under `name` in a file with `room` bytes for
    /// attachments.
    fn attach(
        conn: &mut Connection,
        entry: &str,
        name: &str,
        bytes: &[u8],
        room: usize,
    ) -> Result<(), EngineError> {
        let uuid = Uuid::parse_str(entry).expect("valid uuid");
        set_attachment(conn, uuid, name, bytes, 1, limit_with_room(room))
    }

    /// Assert `result` is the refusal of a vault whose attachments come to
    /// `held` bytes, in a file with `room` for them.
    fn assert_refused(result: Result<(), EngineError>, held: usize, room: usize) {
        match result {
            Err(EngineError::VaultTooLarge(too_large)) => assert_eq!(
                too_large,
                SaveTooLarge::Payload {
                    size: held,
                    limit: room,
                }
            ),
            other => panic!("expected VaultTooLarge, got {other:?}"),
        }
    }

    fn count(conn: &Connection, table: &str) -> i64 {
        conn.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0))
            .unwrap()
    }

    #[test]
    fn an_attachment_is_refused_once_the_file_has_no_room_for_it() {
        const ROOM: usize = 10;
        let (mut conn, entry) = bare_db_with_entry();
        attach(&mut conn, &entry, "a", b"1234", ROOM).expect("fits");
        attach(&mut conn, &entry, "b", b"1234", ROOM).expect("the same bytes take no more room");
        attach(&mut conn, &entry, "a", b"567890", ROOM).expect("fills the file exactly");

        let before = ["attachment_blob", "entry_attachment", "entry_history"]
            .map(|table| count(&conn, table));
        assert_refused(attach(&mut conn, &entry, "c", b"x", ROOM), 11, ROOM);
        let after = ["attachment_blob", "entry_attachment", "entry_history"]
            .map(|table| count(&conn, table));
        assert_eq!(after, before, "a refused attachment writes nothing");

        // Off the entry, but the versions before still hold both.
        let uuid = Uuid::parse_str(&entry).unwrap();
        remove_attachment(&mut conn, uuid, "a", 2).expect("remove");
        remove_attachment(&mut conn, uuid, "b", 3).expect("remove");
        assert_refused(attach(&mut conn, &entry, "c", b"x", ROOM), 11, ROOM);

        // With those versions gone no save writes the bytes, though the pool
        // keeps them until the next one.
        conn.execute("DELETE FROM entry_history", []).unwrap();
        assert_eq!(count(&conn, "attachment_blob"), 2);
        attach(&mut conn, &entry, "c", b"x", ROOM).expect("there is room again");
    }

    // ── Atomic fields+attachments save: the engine-level guarantees the
    //    keyhole scenarios can't reach (a mid-write failure, a tiny limit). ──

    fn blank_save(base: EntryRevision) -> EntrySave {
        EntrySave {
            title: String::new(),
            username: String::new(),
            url: String::new(),
            notes: String::new(),
            password: SecretString::from("pw".to_owned()),
            icon: IconRef::Builtin(0),
            expires_at: None,
            custom_fields: Vec::new(),
            tags: Vec::new(),
            base_revision: base,
        }
    }

    fn new_fields(title: &str) -> crate::model::NewEntryFields {
        crate::model::NewEntryFields {
            title: title.to_owned(),
            username: String::new(),
            url: String::new(),
            notes: String::new(),
            password: SecretString::from("pw".to_owned()),
            icon: IconRef::Builtin(0),
            custom_fields: Vec::new(),
            tags: Vec::new(),
        }
    }

    fn root_of(conn: &Connection) -> Uuid {
        let s: String = conn
            .query_row("SELECT uuid FROM \"group\" LIMIT 1", [], |r| r.get(0))
            .unwrap();
        Uuid::parse_str(&s).unwrap()
    }

    fn notes_of(conn: &Connection, entry: &str) -> String {
        conn.query_row(
            "SELECT notes FROM entry WHERE uuid = ?1",
            params![entry],
            |r| r.get(0),
        )
        .unwrap()
    }

    /// All-or-none past the first write: a save that fails midway through its
    /// attachment writes rolls back the fields, the earlier attachment, its
    /// blob and the history snapshot — nothing persists. A trigger aborts the
    /// second attachment write, standing in for any mid-transaction failure.
    /// (The keyhole `AttachmentNotFound` case is refused *before* any write,
    /// so only this exercises rollback after a write has landed.)
    #[test]
    fn an_atomic_save_that_fails_after_a_write_rolls_everything_back() {
        let (mut conn, entry) = bare_db_with_entry();
        let uuid = Uuid::parse_str(&entry).unwrap();
        let key = [0u8; 32];
        let protector = FixedProtector([0x9c; 32]);
        conn.execute_batch(
            "CREATE TRIGGER boom BEFORE INSERT ON entry_attachment \
             WHEN NEW.attachment_name = 'boom' \
             BEGIN SELECT RAISE(ABORT, 'boom'); END",
        )
        .unwrap();

        let before =
            ["attachment_blob", "entry_attachment", "entry_history"].map(|t| count(&conn, t));
        let base = entry_revision(&mut conn, &key, &protector, uuid).unwrap();
        let save = EntrySave {
            notes: "should-roll-back".to_owned(),
            ..blank_save(base)
        };
        // "ok" writes a link + blob, then "boom" trips the trigger.
        let edits = AttachmentEdits {
            put: vec![
                crate::model::NewAttachment {
                    name: "ok".to_owned(),
                    bytes: b"ok".to_vec(),
                },
                crate::model::NewAttachment {
                    name: "boom".to_owned(),
                    bytes: b"x".to_vec(),
                },
            ],
            remove: Vec::new(),
        };
        let res = save_entry_with_attachments(
            &mut conn,
            &key,
            &protector,
            uuid,
            save,
            edits,
            2,
            limit_with_room(1000),
        );
        assert!(res.is_err(), "the aborted second write must fail the save");
        let after =
            ["attachment_blob", "entry_attachment", "entry_history"].map(|t| count(&conn, t));
        assert_eq!(
            after, before,
            "a save that fails after a write rolls fields, blobs, links and history all back"
        );
        assert_eq!(
            notes_of(&conn, &entry),
            "",
            "the rolled-back save left no notes behind"
        );
    }

    /// The size check guards both new calls: a `put` that doesn't fit is
    /// refused, with nothing written and no entry created. (Deleting either
    /// `ensure_room_for` call would turn one of these red.)
    #[test]
    fn an_atomic_save_or_create_past_the_limit_writes_nothing() {
        const ROOM: usize = 10;
        let key = [0u8; 32];
        let protector = FixedProtector([0x9c; 32]);

        // --- save path ---
        let (mut conn, entry) = bare_db_with_entry();
        let uuid = Uuid::parse_str(&entry).unwrap();
        let before =
            ["attachment_blob", "entry_attachment", "entry_history"].map(|t| count(&conn, t));
        let base = entry_revision(&mut conn, &key, &protector, uuid).unwrap();
        let save = EntrySave {
            notes: "too-big".to_owned(),
            ..blank_save(base)
        };
        let edits = AttachmentEdits {
            put: vec![crate::model::NewAttachment {
                name: "big".to_owned(),
                bytes: b"12345678901".to_vec(), // 11 > ROOM
            }],
            remove: Vec::new(),
        };
        assert_refused(
            save_entry_with_attachments(
                &mut conn,
                &key,
                &protector,
                uuid,
                save,
                edits,
                2,
                limit_with_room(ROOM),
            )
            .map(|_| ()),
            11,
            ROOM,
        );
        let after =
            ["attachment_blob", "entry_attachment", "entry_history"].map(|t| count(&conn, t));
        assert_eq!(after, before, "a refused atomic save writes nothing");
        assert_eq!(
            notes_of(&conn, &entry),
            "",
            "a refused atomic save left no notes behind"
        );

        // --- create path ---
        let root = root_of(&conn);
        let before_entries = count(&conn, "entry");
        let edits = AttachmentEdits {
            put: vec![crate::model::NewAttachment {
                name: "big".to_owned(),
                bytes: b"12345678901".to_vec(), // 11 > ROOM
            }],
            remove: Vec::new(),
        };
        assert_refused(
            create_entry_with_attachments(
                &mut conn,
                &key,
                &protector,
                root,
                new_fields("New"),
                None,
                edits,
                1,
                Uuid::new_v4(),
                false,
                None,
                limit_with_room(ROOM),
            )
            .map(|_| ()),
            11,
            ROOM,
        );
        assert_eq!(
            count(&conn, "entry"),
            before_entries,
            "a refused create makes no entry"
        );
    }

    /// A byte-identical atomic save — the same fields and a `put` of the same
    /// bytes under a name the entry already holds — archives nothing, leaves
    /// `modified_at` untouched and returns the base revision unchanged
    /// (`finish_entry_edit` rolls the no-op back). A save that always archived
    /// would turn this red.
    #[test]
    fn a_no_op_atomic_save_archives_nothing_and_returns_the_base_revision() {
        let (mut conn, entry) = bare_db_with_entry();
        let uuid = Uuid::parse_str(&entry).unwrap();
        let key = [0u8; 32];
        let protector = FixedProtector([0x9c; 32]);

        // Establish a known state: blank fields, notes "state", one attachment.
        let base0 = entry_revision(&mut conn, &key, &protector, uuid).unwrap();
        let setup = EntrySave {
            notes: "state".to_owned(),
            ..blank_save(base0)
        };
        let put_a = AttachmentEdits {
            put: vec![crate::model::NewAttachment {
                name: "a".to_owned(),
                bytes: b"hello".to_vec(),
            }],
            remove: Vec::new(),
        };
        let (changed0, rev1) = save_entry_with_attachments(
            &mut conn,
            &key,
            &protector,
            uuid,
            setup,
            put_a,
            1,
            limit_with_room(1000),
        )
        .unwrap();
        assert!(changed0, "the setup save changes the entry");

        let history_before = count(&conn, "entry_history");
        let modified_before: i64 = conn
            .query_row(
                "SELECT modified_at FROM entry WHERE uuid = ?1",
                params![entry],
                |r| r.get(0),
            )
            .unwrap();

        // The same fields and the same bytes under the same name: a no-op.
        let same = EntrySave {
            notes: "state".to_owned(),
            ..blank_save(rev1)
        };
        let (changed, rev2) = save_entry_with_attachments(
            &mut conn,
            &key,
            &protector,
            uuid,
            same,
            AttachmentEdits {
                put: vec![crate::model::NewAttachment {
                    name: "a".to_owned(),
                    bytes: b"hello".to_vec(),
                }],
                remove: Vec::new(),
            },
            2,
            limit_with_room(1000),
        )
        .unwrap();

        assert!(!changed, "a byte-identical re-save is a no-op");
        assert_eq!(rev2, rev1, "a no-op returns the unchanged revision");
        assert_eq!(
            count(&conn, "entry_history"),
            history_before,
            "a no-op archives nothing"
        );
        let modified_after: i64 = conn
            .query_row(
                "SELECT modified_at FROM entry WHERE uuid = ?1",
                params![entry],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(
            modified_after, modified_before,
            "a no-op leaves modified_at untouched"
        );
    }

    /// All-or-none on create too: a create whose second attachment write
    /// aborts leaves no entry, blob or link. The same trigger stands in for
    /// any mid-transaction failure.
    #[test]
    fn a_create_that_fails_after_a_write_makes_no_entry() {
        let (mut conn, _entry) = bare_db_with_entry();
        let key = [0u8; 32];
        let protector = FixedProtector([0x9c; 32]);
        conn.execute_batch(
            "CREATE TRIGGER boom_c BEFORE INSERT ON entry_attachment \
             WHEN NEW.attachment_name = 'boom' \
             BEGIN SELECT RAISE(ABORT, 'boom'); END",
        )
        .unwrap();
        let root = root_of(&conn);
        let before = ["entry", "attachment_blob", "entry_attachment"].map(|t| count(&conn, t));
        let edits = AttachmentEdits {
            put: vec![
                crate::model::NewAttachment {
                    name: "ok".to_owned(),
                    bytes: b"ok".to_vec(),
                },
                crate::model::NewAttachment {
                    name: "boom".to_owned(),
                    bytes: b"x".to_vec(),
                },
            ],
            remove: Vec::new(),
        };
        let res = create_entry_with_attachments(
            &mut conn,
            &key,
            &protector,
            root,
            new_fields("New"),
            None,
            edits,
            1,
            Uuid::new_v4(),
            false,
            None,
            limit_with_room(1000),
        );
        assert!(res.is_err(), "the aborted write fails the create");
        let after = ["entry", "attachment_blob", "entry_attachment"].map(|t| count(&conn, t));
        assert_eq!(
            after, before,
            "a failed create rolls the entry, blob and link all back"
        );
    }

    /// A create can't remove an attachment the new entry doesn't hold: refused
    /// `AttachmentNotFound`, with no entry made (the check precedes the write).
    #[test]
    fn a_create_removing_an_absent_attachment_is_refused() {
        let (mut conn, _entry) = bare_db_with_entry();
        let key = [0u8; 32];
        let protector = FixedProtector([0x9c; 32]);
        let root = root_of(&conn);
        let before = count(&conn, "entry");
        let res = create_entry_with_attachments(
            &mut conn,
            &key,
            &protector,
            root,
            new_fields("New"),
            None,
            AttachmentEdits {
                put: Vec::new(),
                remove: vec!["ghost".to_owned()],
            },
            1,
            Uuid::new_v4(),
            false,
            None,
            limit_with_room(1000),
        );
        assert!(
            matches!(res, Err(EngineError::AttachmentNotFound { .. })),
            "got {res:?}"
        );
        assert_eq!(
            count(&conn, "entry"),
            before,
            "a refused create makes no entry"
        );
    }

    /// A create whose `put` names one attachment twice is refused
    /// `ConflictingAttachmentEdit` before any write, with no entry made.
    #[test]
    fn a_create_with_a_repeated_put_name_is_refused() {
        let (mut conn, _entry) = bare_db_with_entry();
        let key = [0u8; 32];
        let protector = FixedProtector([0x9c; 32]);
        let root = root_of(&conn);
        let before = count(&conn, "entry");
        let res = create_entry_with_attachments(
            &mut conn,
            &key,
            &protector,
            root,
            new_fields("New"),
            None,
            AttachmentEdits {
                put: vec![
                    crate::model::NewAttachment {
                        name: "dup".to_owned(),
                        bytes: b"one".to_vec(),
                    },
                    crate::model::NewAttachment {
                        name: "dup".to_owned(),
                        bytes: b"two".to_vec(),
                    },
                ],
                remove: Vec::new(),
            },
            1,
            Uuid::new_v4(),
            false,
            None,
            limit_with_room(1000),
        );
        assert!(
            matches!(res, Err(EngineError::ConflictingAttachmentEdit { .. })),
            "got {res:?}"
        );
        assert_eq!(
            count(&conn, "entry"),
            before,
            "a refused create makes no entry"
        );
    }

    /// The size check measures the live pool plus the `put` set, and doesn't
    /// credit a file this same save replaces or removes — those bytes aren't
    /// freed until the save has committed. So a save that replaces a file with
    /// different bytes, or removes one to make room for another, is refused
    /// when the pool can't briefly hold both. (Deliberately conservative; a
    /// later save reclaims the freed room.)
    #[test]
    fn a_replaced_or_removed_file_still_counts_toward_the_limit() {
        const ROOM: usize = 10;
        let key = [0u8; 32];
        let protector = FixedProtector([0x9c; 32]);

        // --- replace: old (6) + new (6) can't both fit in ROOM 10 ---
        let (mut conn, entry) = bare_db_with_entry();
        let uuid = Uuid::parse_str(&entry).unwrap();
        attach(&mut conn, &entry, "a", b"567890", 1000).expect("seed a=6");
        let base = entry_revision(&mut conn, &key, &protector, uuid).unwrap();
        assert_refused(
            save_entry_with_attachments(
                &mut conn,
                &key,
                &protector,
                uuid,
                blank_save(base),
                AttachmentEdits {
                    put: vec![crate::model::NewAttachment {
                        name: "a".to_owned(),
                        bytes: b"abcdef".to_vec(), // 6 different bytes
                    }],
                    remove: Vec::new(),
                },
                2,
                limit_with_room(ROOM),
            )
            .map(|_| ()),
            12,
            ROOM,
        );

        // --- remove doesn't free room in the same save: pool a(6)+b(4)=10,
        //     removing b while putting c(4) still measures b, so 14 > 10 ---
        let (mut conn, entry) = bare_db_with_entry();
        let uuid = Uuid::parse_str(&entry).unwrap();
        attach(&mut conn, &entry, "a", b"567890", 1000).expect("seed a=6");
        attach(&mut conn, &entry, "b", b"1234", 1000).expect("seed b=4");
        let base = entry_revision(&mut conn, &key, &protector, uuid).unwrap();
        assert_refused(
            save_entry_with_attachments(
                &mut conn,
                &key,
                &protector,
                uuid,
                blank_save(base),
                AttachmentEdits {
                    put: vec![crate::model::NewAttachment {
                        name: "c".to_owned(),
                        bytes: b"wxyz".to_vec(), // 4 new bytes
                    }],
                    remove: vec!["b".to_owned()],
                },
                2,
                limit_with_room(ROOM),
            )
            .map(|_| ()),
            14,
            ROOM,
        );
    }

    #[test]
    fn bytes_the_file_holds_already_are_never_refused() {
        let (mut conn, entry) = bare_db_with_entry();
        attach(&mut conn, &entry, "a", b"1234", 4).expect("fits");
        // As after a merge, the vault is now over the limit.
        attach(&mut conn, &entry, "b", b"1234", 3).expect("takes no more room");
        assert_refused(attach(&mut conn, &entry, "c", b"5", 3), 5, 3);
        ensure_room_for(&conn, &[], limit_with_room(3)).expect("adding nothing");
    }

    #[test]
    fn a_parked_conflicts_bytes_take_no_room_until_attached() {
        let (mut conn, entry) = bare_db_with_entry();
        conn.execute(
            "INSERT INTO attachment_blob (sha256, bytes, size) VALUES (?1, ?2, 4)",
            params![Sha256::digest(b"1234").as_slice(), b"1234"],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO conflict_entry (owner, entry_uuid, entry_json) VALUES ('peer', ?1, '{}')",
            params![entry],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO conflict_entry_blob_ref (owner, entry_uuid, blob_sha256) \
             VALUES ('peer', ?1, ?2)",
            params![entry, Sha256::digest(b"1234").as_slice()],
        )
        .unwrap();
        ensure_attachments_fit(&conn, Version::V4, CompressionFlags::Gzip, 0)
            .expect("the file holds none of it");
        assert_refused(attach(&mut conn, &entry, "a", b"1234", 3), 4, 3);
        attach(&mut conn, &entry, "a", b"1234", 4).expect("fits");
    }

    #[test]
    fn a_kdbx3_file_has_room_for_a_third_less() {
        assert_eq!(room_in_file(0, Version::V3), 0);
        assert_eq!(room_in_file(1, Version::V3), 4);
        assert_eq!(room_in_file(3, Version::V3), 4);
        assert_eq!(room_in_file(4, Version::V3), 8);
        assert_eq!(room_in_file(4, Version::V4), 4);

        let (mut conn, entry) = bare_db_with_entry();
        conn.execute(
            "INSERT INTO setting (key, value) VALUES (?1, ?2)",
            params![
                crate::meta::KEY_KDBX_TRANSFORM_ROUNDS,
                60_000_i64.to_le_bytes().as_slice()
            ],
        )
        .unwrap();
        assert_refused(attach(&mut conn, &entry, "a", b"123", 3), 4, 3);
        attach(&mut conn, &entry, "a", b"123", 4).expect("fits");
    }

    #[test]
    fn a_save_is_refused_only_past_the_limit() {
        let (mut conn, entry) = bare_db_with_entry();
        attach(&mut conn, &entry, "a", b"1234", 4).expect("fits");
        for compression in [CompressionFlags::Gzip, CompressionFlags::None] {
            // Gzip can't shrink 4 bytes, so they count the same either way.
            for (version, size) in [(Version::V4, 4), (Version::V3, 8)] {
                let fits = |limit| ensure_attachments_fit(&conn, version, compression, limit);
                fits(size).expect("at the limit");
                assert_refused(fits(size - 1), size, size - 1);
            }
        }
    }

    /// `len` bytes gzip shrinks to almost nothing.
    fn compressible(len: usize) -> Vec<u8> {
        vec![b'0'; len]
    }

    #[test]
    fn a_compressed_kdbx3_vault_over_the_limit_is_measured_gzipped() {
        const LEN: usize = 3_000;
        let (mut conn, entry) = bare_db_with_entry();
        attach(&mut conn, &entry, "a", &compressible(LEN), LEN).expect("fits");
        attach(&mut conn, &entry, "b", b"1234", LEN + 4).expect("fits");
        let gzipped = compress(CompressionFlags::Gzip, &compressible(LEN)).unwrap();
        // Gzip can't shrink the 4 bytes, which take 8 as they are.
        let measured = room_in_file(gzipped.len(), Version::V3) + 8;
        let as_they_are = LEN / 3 * 4 + 8;
        assert!(measured < as_they_are);

        let fits =
            |compression, limit| ensure_attachments_fit(&conn, Version::V3, compression, limit);
        fits(CompressionFlags::Gzip, measured).expect("at the limit");
        let limit = measured - 1;
        assert_refused(fits(CompressionFlags::Gzip, limit), measured, limit);
        // `keepass-core` writes them as they are in an uncompressed vault.
        let limit = as_they_are - 1;
        assert_refused(fits(CompressionFlags::None, limit), as_they_are, limit);
    }

    #[test]
    fn gzipped_attachments_the_reader_wouldnt_unpack_are_refused() {
        let (mut conn, entry) = bare_db_with_entry();
        attach(&mut conn, &entry, "a", &compressible(2_000), 2_000).expect("fits");
        attach(&mut conn, &entry, "b", &compressible(3_000), 5_000).expect("fits");
        room_for_file_attachments(&conn, Version::V3).unwrap();
        let unpacks = |one, total| room_once_gzipped(&conn, one, total).map(|_| ());
        unpacks(3_000, 5_000).expect("at both limits");
        assert_refused(unpacks(2_999, 5_000), 3_000, 2_999);
        assert_refused(unpacks(3_000, 4_999), 5_000, 4_999);
    }

    /// Gzipping the attachments takes reading them. With text in place of
    /// their bytes, which has a length but can't be read as bytes, only a
    /// check that reads them fails.
    #[test]
    fn attachments_are_read_only_to_measure_a_compressed_kdbx3_vault_over_the_limit() {
        const LEN: usize = 3_000;
        const IN_KDBX3: usize = LEN / 3 * 4;
        let (mut conn, entry) = bare_db_with_entry();
        attach(&mut conn, &entry, "a", &compressible(LEN), LEN).expect("fits");
        conn.execute("UPDATE attachment_blob SET bytes = CAST(bytes AS TEXT)", [])
            .unwrap();

        let fits = |version, compression, limit| {
            ensure_attachments_fit(&conn, version, compression, limit)
        };
        for compression in [CompressionFlags::Gzip, CompressionFlags::None] {
            fits(Version::V3, compression, IN_KDBX3).expect("within the limit");
            fits(Version::V4, compression, LEN).expect("within the limit");
            assert_refused(fits(Version::V4, compression, LEN - 1), LEN, LEN - 1);
        }
        let limit = IN_KDBX3 - 1;
        assert_refused(
            fits(Version::V3, CompressionFlags::None, limit),
            IN_KDBX3,
            limit,
        );
        let read = fits(Version::V3, CompressionFlags::Gzip, limit);
        assert!(matches!(read, Err(EngineError::Sqlite(_))), "{read:?}");
    }

    #[test]
    fn an_entry_whose_attachments_dont_all_fit_is_not_imported() {
        const ROOM: usize = 10;
        let (mut conn, _) = bare_db_with_entry();
        let root: String = conn
            .query_row("SELECT uuid FROM \"group\"", [], |r| r.get(0))
            .unwrap();
        let root = Uuid::parse_str(&root).unwrap();
        let import = |conn: &mut Connection, second: &[u8]| {
            let attachment = |name: &str, bytes: &[u8]| crate::portable::PortableAttachment {
                name: name.to_owned(),
                bytes: bytes.to_vec(),
                mime: None,
            };
            let entry = crate::portable::PortableEntry {
                title: "t".into(),
                username: String::new(),
                url: String::new(),
                notes: String::new(),
                icon: IconRef::Builtin(0),
                tags: Vec::new(),
                created_at: None,
                modified_at: None,
                accessed_at: None,
                last_used_at: None,
                expires_at: None,
                custom_fields: Vec::new(),
                password: SecretString::from("p"),
                protected_fields: Vec::new(),
                attachments: vec![attachment("a", b"123456"), attachment("b", second)],
                custom_icon_png: None,
            };
            crate::portable::import_entry(
                conn,
                &[0; 32],
                &FixedProtector([7; 32]),
                root,
                entry,
                1,
                Uuid::new_v4(),
                limit_with_room(ROOM),
            )
            .map(|_| ())
        };
        assert_refused(import(&mut conn, b"abcde"), 11, ROOM);
        assert_eq!(count(&conn, "entry"), 1, "nothing of the entry arrived");
        import(&mut conn, b"abcd").expect("fits exactly");
        assert_eq!(count(&conn, "entry_attachment"), 2);
    }

    #[test]
    fn a_size_refused_import_leaves_no_custom_icon_row() {
        const ROOM: usize = 10;
        let (mut conn, _) = bare_db_with_entry();
        let root = root_group(&conn);
        assert_eq!(count(&conn, "meta_custom_icon"), 0, "the pool starts empty");
        // A carrier with a custom icon and an attachment that overflows the
        // vault. The icon is rehomed inside the create-entry transaction, so a
        // refused import — the in-transaction room check rejects the oversized
        // attachment before the icon is written — strands no orphan icon.
        let mut entry = importable(vec![att("big", &[0_u8; 20])]);
        entry.icon = IconRef::Custom(Uuid::new_v4());
        entry.custom_icon_png = Some(b"icon-bytes".to_vec());
        let res = crate::portable::import_entry(
            &mut conn,
            &[0; 32],
            &FixedProtector([7; 32]),
            root,
            entry,
            1,
            Uuid::new_v4(),
            limit_with_room(ROOM),
        );
        assert!(matches!(res, Err(EngineError::VaultTooLarge(_))), "{res:?}");
        assert_eq!(
            count(&conn, "meta_custom_icon"),
            0,
            "a size-refused import writes no icon row"
        );
    }

    #[test]
    fn a_reserved_field_refused_import_leaves_no_custom_icon_row() {
        // A carrier with a custom icon and a custom field that takes a standard
        // field's name. The create is refused, and because the icon is now
        // rehomed inside that same transaction it strands no orphan row in the
        // pool — before the rehoming moved in-transaction the icon committed
        // first and was left behind here.
        let (mut conn, _) = bare_db_with_entry();
        let root = root_group(&conn);
        assert_eq!(count(&conn, "meta_custom_icon"), 0, "the pool starts empty");
        let mut entry = importable(Vec::new());
        entry.icon = IconRef::Custom(Uuid::new_v4());
        entry.custom_icon_png = Some(b"icon-bytes".to_vec());
        entry.custom_fields = vec![("Title".to_owned(), "x".to_owned())];
        let res = crate::portable::import_entry(
            &mut conn,
            &[0; 32],
            &FixedProtector([7; 32]),
            root,
            entry,
            1,
            Uuid::new_v4(),
            limit_with_room(10_000),
        );
        assert!(
            matches!(res, Err(EngineError::ReservedFieldName { .. })),
            "{res:?}"
        );
        assert_eq!(
            count(&conn, "meta_custom_icon"),
            0,
            "a refused import writes no icon row"
        );
    }

    /// The rehomed custom icon rolls back with a create that fails AFTER the
    /// in-transaction icon insert. The sibling "refused import" tests above
    /// refuse before the icon is inserted (an oversized attachment, a reserved
    /// field name), so they prove "no orphan"; this forces a failure INSIDE the
    /// transaction and so proves the rollback.
    ///
    /// The lever is a duplicate entry UUID: `create_entry_with_attachments`
    /// inserts the deduped custom icon first, then inserts the entry row, which
    /// collides with the entry already in the vault and aborts — rolling the
    /// whole transaction, icon row included, back.
    #[test]
    fn a_duplicate_uuid_create_rolls_the_rehomed_custom_icon_back() {
        let (mut conn, existing) = bare_db_with_entry();
        let root = root_group(&conn);
        assert_eq!(count(&conn, "meta_custom_icon"), 0, "the pool starts empty");
        let existing = Uuid::parse_str(&existing).expect("parse the existing entry's uuid");

        // A carrier with a custom icon, imported under the UUID of the entry
        // already in the vault. The icon is rehomed inside the create-entry
        // transaction, then the entry-row insert collides on the primary key.
        let mut entry = importable(Vec::new());
        entry.icon = IconRef::Custom(Uuid::new_v4());
        entry.custom_icon_png = Some(b"icon-bytes".to_vec());
        let res = crate::portable::import_entry(
            &mut conn,
            &[0; 32],
            &FixedProtector([7; 32]),
            root,
            entry,
            1,
            existing,
            limit_with_room(10_000),
        );
        assert!(
            matches!(res, Err(EngineError::Sqlite(_))),
            "a duplicate-UUID create must fail on the entry insert: {res:?}",
        );
        assert_eq!(
            count(&conn, "meta_custom_icon"),
            0,
            "the failed create rolled the rehomed icon row back",
        );
    }

    // Build a minimal importable carrier with the given attachments.
    #[cfg(test)]
    fn importable(
        attachments: Vec<crate::portable::PortableAttachment>,
    ) -> crate::portable::PortableEntry {
        crate::portable::PortableEntry {
            title: "t".into(),
            username: String::new(),
            url: String::new(),
            notes: String::new(),
            icon: IconRef::Builtin(0),
            tags: Vec::new(),
            created_at: None,
            modified_at: None,
            accessed_at: None,
            last_used_at: None,
            expires_at: None,
            custom_fields: Vec::new(),
            password: SecretString::from("p"),
            protected_fields: Vec::new(),
            attachments,
            custom_icon_png: None,
        }
    }

    #[cfg(test)]
    fn root_group(conn: &Connection) -> Uuid {
        let root: String = conn
            .query_row("SELECT uuid FROM \"group\"", [], |r| r.get(0))
            .unwrap();
        Uuid::parse_str(&root).unwrap()
    }

    #[cfg(test)]
    fn att(name: &str, bytes: &[u8]) -> crate::portable::PortableAttachment {
        crate::portable::PortableAttachment {
            name: name.to_owned(),
            bytes: bytes.to_vec(),
            mime: None,
        }
    }

    #[test]
    fn a_late_attachment_failure_during_import_writes_nothing() {
        let (mut conn, _) = bare_db_with_entry();
        let root = root_group(&conn);
        let entry = importable(vec![att("a", b"first"), att("boom", b"second")]);
        // The import writes its entry and first attachment, then "boom" fails
        // inside the same transaction — the whole thing must roll back.
        let before = count(&conn, "entry");
        arm_attachment_put_failure("boom");
        let res = crate::portable::import_entry(
            &mut conn,
            &[0; 32],
            &FixedProtector([7; 32]),
            root,
            entry,
            1,
            Uuid::new_v4(),
            limit_with_room(10_000),
        );
        assert!(matches!(res, Err(EngineError::Serialise(_))), "{res:?}");
        assert_eq!(
            count(&conn, "entry"),
            before,
            "the half-imported entry rolled back"
        );
        assert_eq!(
            count(&conn, "entry_attachment"),
            0,
            "its first attachment rolled back too"
        );
    }

    #[test]
    fn an_entry_with_an_unstorable_attachment_name_still_imports() {
        let bad = "bad\u{1}.txt";
        let (mut conn, _) = bare_db_with_entry();
        let root = root_group(&conn);
        let entry = importable(vec![att(bad, b"x")]);
        // A guarded add would refuse this name; import carries it forward like
        // history-restore and peer-ingest, so a legacy-named entry can still
        // be moved between vaults.
        crate::portable::import_entry(
            &mut conn,
            &[0; 32],
            &FixedProtector([7; 32]),
            root,
            entry,
            1,
            Uuid::new_v4(),
            limit_with_room(10_000),
        )
        .expect("import carries an already-stored name forward");
        let held: i64 = conn
            .query_row(
                "SELECT count(*) FROM entry_attachment WHERE attachment_name = ?1",
                params![bad],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(held, 1, "the carried name is stored verbatim");
    }

    #[test]
    fn creating_with_an_unstorable_attachment_name_is_refused() {
        let (mut conn, _) = bare_db_with_entry();
        let root = root_group(&conn);
        let key = [0; 32];
        let protector = FixedProtector([7; 32]);
        let before = count(&conn, "entry");
        // The normal (non-carry) create path guards the name, so a freshly
        // minted unstorable name is refused and nothing is written.
        let res = create_entry_with_attachments(
            &mut conn,
            &key,
            &protector,
            root,
            new_fields("New"),
            None,
            AttachmentEdits {
                put: vec![crate::model::NewAttachment {
                    name: "bad\u{1}.txt".to_owned(),
                    bytes: b"x".to_vec(),
                }],
                remove: Vec::new(),
            },
            1,
            Uuid::new_v4(),
            false,
            None,
            limit_with_room(10_000),
        );
        assert!(
            matches!(res, Err(EngineError::UnstorableAttachmentName { .. })),
            "{res:?}"
        );
        assert_eq!(
            count(&conn, "entry"),
            before,
            "a refused name leaves nothing written"
        );
    }
}
