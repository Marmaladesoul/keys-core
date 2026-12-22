//! Which attachments take the most room in the vault file, and where they
//! are held: what someone needs to see to make room.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use keepass_core::protector::FieldProtector;
use rusqlite::{Connection, params};
use uuid::Uuid;

use crate::HistoryVersionId;
use crate::error::{EngineError, ProjectionError};
use crate::history_version::HistoryVersions;
use crate::mutations::{collect_file_attachments, hex_decode32, snapshot_attachments};
use crate::reads::ENTRY_IN_BIN;
use crate::util::row::parse_uuid_col;

/// An attachment the vault file holds, once however many places refer to it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredAttachment {
    /// Its size in bytes. A KDBX3 file takes a third more for it.
    pub size: u64,
    /// Every place that holds it. The file keeps it until all of them have
    /// let it go.
    pub holders: Vec<AttachmentHolder>,
}

/// One entry that holds an attachment under one name, now or in an old
/// version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttachmentHolder {
    /// The entry.
    pub entry_uuid: Uuid,
    /// The entry's title now.
    pub entry_title: String,
    /// Whether the entry is in the Recycle Bin, or in a group that is.
    pub is_recycled: bool,
    /// The attachment's name.
    pub name: String,
    /// Whether the entry has it now, not only in old versions.
    pub on_entry: bool,
    /// The old versions that have it, oldest first: what
    /// [`crate::Engine::delete_history_version`] takes.
    pub versions: Vec<HistoryVersionId>,
}

/// Where in an entry an attachment is, before its versions are identified.
#[derive(Default)]
struct Places {
    on_entry: bool,
    history_indices: BTreeSet<u32>,
}

/// The `limit` largest attachments a save would write, largest first. Bytes
/// only a parked conflict holds aren't in the file, so aren't here.
///
/// Identifying a version unwraps the secrets of every version of its entry,
/// as listing the entry's history does, and hashes the attachments of each,
/// so an entry with several versions of a large one takes a while.
pub(crate) fn largest_attachments(
    conn: &Connection,
    protector: &dyn FieldProtector,
    limit: u32,
) -> Result<Vec<StoredAttachment>, EngineError> {
    collect_file_attachments(conn)?;
    let largest = conn
        .prepare(
            "SELECT sha256, length(bytes) AS len FROM attachment_blob \
             WHERE sha256 IN (SELECT sha FROM attachment_roots) \
             ORDER BY len DESC, sha256 LIMIT ?1",
        )?
        .query_map(params![limit], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<Result<Vec<([u8; 32], u64)>, _>>()?;
    let rank: HashMap<[u8; 32], usize> = largest
        .iter()
        .enumerate()
        .map(|(rank, (sha, _))| (*sha, rank))
        .collect();

    // Per attachment, by entry and name.
    let mut places: Vec<BTreeMap<(Uuid, String), Places>> = Vec::new();
    places.resize_with(largest.len(), BTreeMap::new);

    let mut live = conn.prepare(
        "SELECT entry_uuid, attachment_name FROM entry_attachment WHERE blob_sha256 = ?1",
    )?;
    for ((sha, _), places) in largest.iter().zip(&mut places) {
        for holder in live.query_map(params![sha], |r| Ok((parse_uuid_col(r, 0)?, r.get(1)?)))? {
            places.entry(holder?).or_default().on_entry = true;
        }
    }

    let mut history =
        conn.prepare("SELECT entry_uuid, history_index, snapshot_json FROM entry_history")?;
    let rows = history.query_map([], |r| {
        Ok((
            parse_uuid_col(r, 0)?,
            r.get::<_, u32>(1)?,
            r.get::<_, String>(2)?,
        ))
    })?;
    for row in rows {
        let (entry, index, json) = row?;
        for att in snapshot_attachments(&json) {
            let Some(rank) = hex_decode32(&att.sha256_hex).and_then(|sha| rank.get(&sha)) else {
                continue;
            };
            places[*rank]
                .entry((entry, att.name))
                .or_default()
                .history_indices
                .insert(index);
        }
    }

    let mut entries: HashMap<Uuid, HeldEntry> = HashMap::new();
    let mut out = Vec::with_capacity(largest.len());
    for ((_, size), places) in largest.iter().zip(places) {
        let mut holders = Vec::with_capacity(places.len());
        for ((entry_uuid, name), places) in places {
            let entry = match entries.entry(entry_uuid) {
                std::collections::hash_map::Entry::Occupied(known) => known.into_mut(),
                std::collections::hash_map::Entry::Vacant(new) => {
                    new.insert(HeldEntry::load(conn, protector, entry_uuid)?)
                }
            };
            // Versions with the same time and content share an identity, and
            // are deleted together.
            let mut versions: Vec<HistoryVersionId> = Vec::new();
            for index in &places.history_indices {
                let id = entry.versions.get(index).ok_or_else(|| {
                    ProjectionError::SchemaInvariant("an old version has no identity".into())
                })?;
                if !versions.contains(id) {
                    versions.push(id.clone());
                }
            }
            holders.push(AttachmentHolder {
                entry_uuid,
                entry_title: entry.title.clone(),
                is_recycled: entry.is_recycled,
                name,
                on_entry: places.on_entry,
                versions,
            });
        }
        out.push(StoredAttachment {
            size: *size,
            holders,
        });
    }
    Ok(out)
}

/// What the listing says about an entry that holds an attachment.
struct HeldEntry {
    title: String,
    is_recycled: bool,
    /// Its versions' identities, by where each is in the history list.
    versions: HashMap<u32, HistoryVersionId>,
}

impl HeldEntry {
    fn load(
        conn: &Connection,
        protector: &dyn FieldProtector,
        entry_uuid: Uuid,
    ) -> Result<Self, EngineError> {
        let (title, is_recycled) = conn.query_row(
            &format!("SELECT title, {ENTRY_IN_BIN} FROM entry WHERE uuid = ?1"),
            params![entry_uuid.to_string()],
            |r| Ok((r.get(0)?, r.get::<_, i64>(1)? != 0)),
        )?;
        Ok(Self {
            title,
            is_recycled,
            versions: HistoryVersions::load(conn, protector, entry_uuid)?
                .versions
                .into_iter()
                .map(|v| (v.index, v.id))
                .collect(),
        })
    }
}
