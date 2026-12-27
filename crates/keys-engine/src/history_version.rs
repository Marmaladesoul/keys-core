//! Which old version of an entry a caller means.
//!
//! A version's position in the history list isn't an identity: a merge can
//! remove or add versions between a caller listing them and acting on one,
//! and the position then names a different version, or none. So the listing
//! gives each version a [`HistoryVersionId`], and everything that acts on a
//! version takes that.

use std::collections::HashMap;
use std::fmt;
use std::ops::Deref;

use chrono::DateTime;
use keepass_core::model::{Binary, CustomDataItem, Entry, EntryId, GroupId, Vault};
use keepass_core::protector::FieldProtector;
use keepass_merge::{HistoryTombstone, TombstoneKind, add_history_tombstone, parse_tombstones};
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::Zeroize;

use crate::error::{EngineError, ProjectionError};
use crate::history_snapshot::HistorySnapshotIo;
use crate::util::codec::bytes_to_hex;
use crate::util::sql::entry_exists;

/// The identity of one version in an entry's history: the modified time and
/// content hash that a history tombstone names it by, as one opaque string.
/// It stays the same wherever the version sits in the list, across saves and
/// merges, and on every device.
///
/// Two versions with the same content, modified in the same second, share
/// an identity, as they do for a tombstone: a deletion covers both, on every
/// device. They can differ only in what isn't content (the icon, for one),
/// and anything else that takes an identity uses the newer.
///
/// The hash covers the password, so its `Debug` hides it. Don't log an
/// identity, or keep it outside the vault.
#[derive(Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct HistoryVersionId(String);

impl HistoryVersionId {
    /// The identity as the string to hand across a seam.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The time is in whole seconds, all a KDBX file keeps, so a version
    /// has the same identity before and after it goes through the file.
    pub(crate) fn from_tombstone(tombstone: &HistoryTombstone) -> Self {
        let modified = tombstone
            .mtime
            .map_or_else(String::new, |t| t.timestamp().to_string());
        Self(format!(
            "{modified}:{}",
            bytes_to_hex(&tombstone.fingerprint)
        ))
    }
}

impl fmt::Debug for HistoryVersionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("HistoryVersionId(..)")
    }
}

/// Takes any string: one that names no version simply matches none.
impl From<String> for HistoryVersionId {
    fn from(id: String) -> Self {
        Self(id)
    }
}

/// A version with its protected fields in plaintext, wiped when dropped:
/// telling versions apart means unwrapping every one's secrets, so they
/// mustn't be left in freed memory.
pub(crate) struct RevealedVersion(Entry);

impl RevealedVersion {
    /// Holds the text a saved file will, as `projection::project` does:
    /// that's the version every other copy of the vault knows.
    fn new(record: Entry) -> Self {
        let mut vault = Vault::empty(GroupId(Uuid::nil()));
        vault.root.entries.push(record);
        vault.retain_kdbx_text();
        Self(vault.root.entries.swap_remove(0))
    }
}

impl Deref for RevealedVersion {
    type Target = Entry;

    fn deref(&self) -> &Entry {
        &self.0
    }
}

impl Drop for RevealedVersion {
    fn drop(&mut self) {
        self.0.password.zeroize();
        for field in &mut self.0.custom_fields {
            field.value.zeroize();
        }
    }
}

/// One version of an entry, with where it is in the list right now.
pub(crate) struct HistoryVersion {
    pub(crate) index: u32,
    pub(crate) id: HistoryVersionId,
    pub(crate) record: RevealedVersion,
    /// The row it was read from, its protected fields still sealed.
    pub(crate) snapshot: HistorySnapshotIo,
}

/// An entry's versions, oldest first, with the pool their attachments
/// refer to.
pub(crate) struct HistoryVersions {
    pub(crate) versions: Vec<HistoryVersion>,
    pub(crate) binaries: Vec<Binary>,
}

impl HistoryVersions {
    /// Read and identify every version of `entry_uuid`. Fetches the session
    /// key once, and only for an entry that has versions.
    pub(crate) fn load(
        conn: &Connection,
        protector: &dyn FieldProtector,
        entry_uuid: Uuid,
    ) -> Result<Self, EngineError> {
        let uuid_str = entry_uuid.to_string();
        if !entry_exists(conn, &uuid_str)? {
            return Err(EngineError::NotFound { entity: "entry" });
        }
        let rows = conn
            .prepare(
                "SELECT history_index, snapshot_json FROM entry_history \
                 WHERE entry_uuid = ?1 ORDER BY history_index ASC",
            )?
            .query_map(params![uuid_str], |r| {
                Ok((
                    crate::reads::u32_from_db_column(r.get(0)?, 0)?,
                    r.get::<_, String>(1)?,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        if rows.is_empty() {
            return Ok(Self {
                versions: Vec::new(),
                binaries: Vec::new(),
            });
        }

        let session_key = protector
            .acquire_session_key()
            .map_err(|e| EngineError::Projection(ProjectionError::SessionKey(e.to_string())))?;
        let mut binaries = Vec::new();
        let mut sha_to_ref = HashMap::new();
        let mut versions = Vec::with_capacity(rows.len());
        for (index, json) in rows {
            let snapshot: HistorySnapshotIo = serde_json::from_str(&json)
                .map_err(|e| EngineError::Projection(ProjectionError::Json(e)))?;
            let record = RevealedVersion::new(crate::projection::snapshot_to_entry(
                entry_uuid,
                &snapshot,
                &session_key,
                conn,
                &mut binaries,
                &mut sha_to_ref,
            )?);
            versions.push(HistoryVersion {
                index,
                id: identify(&record, &binaries)?,
                record,
                snapshot,
            });
        }
        Ok(Self { versions, binaries })
    }

    /// Every version `id` names, oldest first.
    pub(crate) fn matching(&self, id: &HistoryVersionId) -> Vec<&HistoryVersion> {
        self.versions.iter().filter(|v| v.id == *id).collect()
    }

    /// The newest version `id` names.
    pub(crate) fn newest(&self, id: &HistoryVersionId) -> Result<&HistoryVersion, EngineError> {
        self.versions
            .iter()
            .rfind(|v| v.id == *id)
            .ok_or(EngineError::HistoryVersionGone)
    }
}

/// The identity of `record`, read off the tombstone that deleting it would
/// write, so the two can't come to disagree.
pub(crate) fn identify(
    record: &Entry,
    binaries: &[Binary],
) -> Result<HistoryVersionId, EngineError> {
    let unidentified = || {
        EngineError::Projection(ProjectionError::SchemaInvariant(
            "a history version's tombstone can't be read back".into(),
        ))
    };
    let mut probe = Entry::empty(record.id);
    add_history_tombstone(
        &mut probe,
        record,
        binaries,
        TombstoneKind::Removed,
        DateTime::UNIX_EPOCH,
    )
    .map_err(|_| unidentified())?;
    parse_tombstones(&probe.custom_data)
        .map_err(|_| unidentified())?
        .first()
        .map(HistoryVersionId::from_tombstone)
        .ok_or_else(unidentified)
}

/// Entry `uuid`'s tombstone list as it is once `records` have left its
/// history for the reason `kind`, as the custom data item to store.
///
/// # Errors
///
/// [`EngineError::HistoryTombstonesUnreadable`] when the list it has now
/// can't be read.
pub(crate) fn tombstones_with<'a>(
    conn: &Connection,
    uuid: Uuid,
    records: impl IntoIterator<Item = &'a Entry>,
    binaries: &[Binary],
    kind: TombstoneKind,
    now: i64,
) -> Result<Option<CustomDataItem>, EngineError> {
    let key = keepass_merge::TOMBSTONE_CUSTOM_DATA_KEY;
    let now = DateTime::from_timestamp_millis(now).unwrap_or_else(chrono::Utc::now);
    // Holds only the list, for the merge crate to add to.
    let mut holder = Entry::empty(EntryId(uuid));
    holder
        .custom_data
        .extend(crate::reads::entry_custom_data_item(conn, uuid, key)?);
    for record in records {
        add_history_tombstone(&mut holder, record, binaries, kind, now)
            .map_err(|_| EngineError::HistoryTombstonesUnreadable)?;
    }
    Ok(holder.custom_data.pop())
}

/// Note that the versions at `indices` are leaving `uuid`'s history to fit
/// its limits. Call it while their rows are still there.
///
/// A list too damaged to read is left as it is: that mustn't stop an edit,
/// and a merge goes without it too.
pub(crate) fn note_trimmed(
    conn: &Connection,
    uuid: Uuid,
    indices: &[i64],
    protector: &dyn FieldProtector,
    now: i64,
) -> Result<(), EngineError> {
    let held = HistoryVersions::load(conn, protector, uuid)?;
    let trimmed = held
        .versions
        .iter()
        .filter(|v| indices.contains(&i64::from(v.index)))
        .map(|v| &*v.record);
    let kind = TombstoneKind::Trimmed;
    match tombstones_with(conn, uuid, trimmed, &held.binaries, kind, now) {
        Ok(list) => {
            crate::ingest::write_entry_tombstone_custom_data(conn, &uuid.to_string(), list.as_ref())
        }
        Err(EngineError::HistoryTombstonesUnreadable) => Ok(()),
        Err(e) => Err(e),
    }
}

/// Does `holder`'s copy of an entry know the version `id` names: does its
/// history hold it, or a tombstone of its say it once did?
///
/// # Errors
///
/// [`EngineError::HistoryTombstonesUnreadable`] when the tombstone list can't
/// be read: that is no answer, not a "no".
pub(crate) fn knows_version(
    holder: &Entry,
    binaries: &[Binary],
    id: &HistoryVersionId,
) -> Result<bool, EngineError> {
    for record in &holder.history {
        if identify(record, binaries)? == *id {
            return Ok(true);
        }
    }
    Ok(parse_tombstones(&holder.custom_data)
        .map_err(|_| EngineError::HistoryTombstonesUnreadable)?
        .iter()
        .any(|t| HistoryVersionId::from_tombstone(t) == *id))
}
