//! The facet bundle: every Entry / Group facet a KDBX can carry that the
//! mirror has no column for, kept so a save (which rebuilds the whole file
//! from the mirror) loses none of them.
//!
//! The values are keepass-core's typed values, serialised to JSON field by
//! field — not raw XML — plus each object's unknown XML (elements no spec
//! lists), which keepass-core keeps verbatim. One bundle per entry
//! (`entry_facets`), per group (`group_facets`) and per history snapshot
//! (inside its `snapshot_json`). Migration 0015 adds the tables.
//!
//! **Sparse:** a row exists only when an object's facets differ from the
//! defaults ([`EntryFacets::default`], [`GroupFacets::default`]), which are
//! what projection writes for an object Keys created itself. So "no row"
//! always means "default facets".
//!
//! **Permanent home:** a facet Keys later learns to edit is read and written
//! here, never moved into a column of its own. Adding one means a new field
//! with `#[serde(default)]`, so older bundles still decode.

use keepass_core::model::{
    AutoType, AutoTypeAssociation, CustomDataItem, Entry, Group, GroupId, Timestamps,
    UnknownElement,
};
use std::cmp::Ordering;
use std::collections::HashMap;

use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::{EngineError, ProjectionError};
use crate::util::codec::{b64_decode, b64_encode};
use crate::util::sql::{clamp_ms_to_kdbx_range, expiry_ms};

// ───────────────────────── shared pieces ─────────────────────────

/// One unknown XML element: its tag and its captured bytes (base64).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub(crate) struct UnknownXmlIo {
    tag: String,
    raw_xml: String,
}

fn unknown_to_io(elements: &[UnknownElement]) -> Vec<UnknownXmlIo> {
    elements
        .iter()
        .map(|e| UnknownXmlIo {
            tag: e.tag.clone(),
            raw_xml: b64_encode(&e.raw_xml),
        })
        .collect()
}

fn unknown_from_io(records: &[UnknownXmlIo]) -> Result<Vec<UnknownElement>, String> {
    records
        .iter()
        .map(|r| {
            b64_decode(&r.raw_xml)
                .map(|bytes| UnknownElement::new(r.tag.clone(), bytes))
                .map_err(|e| format!("unknown_xml {}: {e}", r.tag))
        })
        .collect()
}

/// A KDBX time as the bundle stores it: Unix milliseconds at the
/// whole-second precision a KDBX file holds, so a vault read from memory
/// and the same vault read back from its file give the same bundle (the
/// sync settle and the digest compare these values).
fn time_to_ms(t: Option<chrono::DateTime<chrono::Utc>>) -> Option<i64> {
    t.map(|d| d.timestamp() * 1000)
}

/// The inverse of [`time_to_ms`], clamped into the range a KDBX file can
/// hold ([`clamp_ms_to_kdbx_range`]) like every other projected time, so a
/// bundle can never make a save fail.
fn ms_to_time(ms: Option<i64>) -> Option<chrono::DateTime<chrono::Utc>> {
    ms.map(clamp_ms_to_kdbx_range)
        .and_then(chrono::DateTime::from_timestamp_millis)
}

/// The expiry date a KDBX carries while expiry is switched off. `KeePass`
/// always writes `<ExpiryTime>`; the mirror's `expires_at` column only holds
/// it while `<Expires>` is true, so a date the user set and then disabled
/// lives here.
fn disabled_expiry_ms(times: &Timestamps) -> Option<i64> {
    if times.expires {
        None
    } else {
        time_to_ms(times.expiry_time)
    }
}

// ───────────────────────── AutoType ─────────────────────────

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
struct AutoTypeAssociationIo {
    window: String,
    keystroke_sequence: String,
    #[serde(default)]
    unknown_xml: Vec<UnknownXmlIo>,
}

/// keepass-core's [`AutoType`], field by field.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
struct AutoTypeIo {
    enabled: bool,
    data_transfer_obfuscation: u32,
    default_sequence: String,
    associations: Vec<AutoTypeAssociationIo>,
    #[serde(default)]
    unknown_xml: Vec<UnknownXmlIo>,
}

impl AutoTypeIo {
    fn from_model(at: &AutoType) -> Self {
        Self {
            enabled: at.enabled,
            data_transfer_obfuscation: at.data_transfer_obfuscation,
            default_sequence: at.default_sequence.clone(),
            associations: at
                .associations
                .iter()
                .map(|a| AutoTypeAssociationIo {
                    window: a.window.clone(),
                    keystroke_sequence: a.keystroke_sequence.clone(),
                    unknown_xml: unknown_to_io(&a.unknown_xml),
                })
                .collect(),
            unknown_xml: unknown_to_io(&at.unknown_xml),
        }
    }

    fn to_model(&self) -> Result<AutoType, String> {
        let mut at = AutoType::new();
        at.enabled = self.enabled;
        at.data_transfer_obfuscation = self.data_transfer_obfuscation;
        at.default_sequence.clone_from(&self.default_sequence);
        at.associations = self
            .associations
            .iter()
            .map(|a| {
                let mut m =
                    AutoTypeAssociation::new(a.window.clone(), a.keystroke_sequence.clone());
                m.unknown_xml = unknown_from_io(&a.unknown_xml)?;
                Ok(m)
            })
            .collect::<Result<_, String>>()?;
        at.unknown_xml = unknown_from_io(&self.unknown_xml)?;
        Ok(at)
    }
}

impl Default for AutoTypeIo {
    fn default() -> Self {
        Self::from_model(&AutoType::default())
    }
}

// ───────────────────────── sync settle ─────────────────────────

/// Which replica's content facets a sync settles on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Winner {
    Local,
    Peer,
}

/// A modification time at the whole-second precision a KDBX file holds, so
/// both replicas compare what the other can see.
pub(crate) fn whole_seconds(ms: i64) -> i64 {
    ms - ms.rem_euclid(1000)
}

fn json_key<C: Serialize>(content: &C) -> Result<String, EngineError> {
    serde_json::to_string(content)
        .map_err(|e| EngineError::Sqlite(rusqlite::Error::ToSqlConversionFailure(Box::new(e))))
}

/// The content-facet rule shared by entries and groups. `KeePass` and
/// `KeePassXC` move `LastModificationTime` on every content edit, so the
/// later whole-second time wins. At the same second, content that is all
/// default never beats content that isn't: that is a replica that never
/// captured the facets, not an edit. Otherwise the larger serialised
/// content wins, which is arbitrary but the same choice on both replicas.
fn content_winner<C: Serialize + PartialEq>(
    local: &C,
    peer: &C,
    default: &C,
    local_mod_ms: i64,
    peer_mod_ms: i64,
) -> Result<Winner, EngineError> {
    Ok(
        match whole_seconds(peer_mod_ms).cmp(&whole_seconds(local_mod_ms)) {
            Ordering::Greater => Winner::Peer,
            Ordering::Less => Winner::Local,
            Ordering::Equal if local == peer || peer == default => Winner::Local,
            Ordering::Equal if local == default => Winner::Peer,
            Ordering::Equal => {
                if json_key(peer)? > json_key(local)? {
                    Winner::Peer
                } else {
                    Winner::Local
                }
            }
        },
    )
}

/// Which of two copies' expiry a group ends with, when they differ: the one its
/// other content facets come from ([`content_winner`]), no expiry being the
/// default.
pub(crate) fn takes_peer_expiry(
    local: Option<i64>,
    peer: Option<i64>,
    local_mod_ms: i64,
    peer_mod_ms: i64,
) -> Result<bool, EngineError> {
    let (local, peer) = (local.map(whole_seconds), peer.map(whole_seconds));
    Ok(local != peer
        && content_winner(&local, &peer, &None, local_mod_ms, peer_mod_ms)? == Winner::Peer)
}

// ───────────────────────── entry ─────────────────────────

/// An entry's facets that have no mirror column.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(default)]
pub(crate) struct EntryFacets {
    foreground_color: String,
    background_color: String,
    override_url: String,
    quality_check: bool,
    usage_count: u64,
    disabled_expiry_ms: Option<i64>,
    /// The file's tag order. The mirror keeps tags as a set (`entry_tag`);
    /// projection restores this order for the tags still present.
    tag_order: Vec<String>,
    auto_type: AutoTypeIo,
    unknown_xml: Vec<UnknownXmlIo>,
}

impl Default for EntryFacets {
    fn default() -> Self {
        Self::from_entry(&Entry::empty(keepass_core::model::EntryId(Uuid::nil())))
    }
}

impl EntryFacets {
    /// The facets `entry` carries.
    pub(crate) fn from_entry(entry: &Entry) -> Self {
        Self {
            foreground_color: entry.foreground_color.clone(),
            background_color: entry.background_color.clone(),
            override_url: entry.override_url.clone(),
            quality_check: entry.quality_check,
            usage_count: entry.times.usage_count,
            disabled_expiry_ms: disabled_expiry_ms(&entry.times),
            tag_order: entry.tags.clone(),
            auto_type: AutoTypeIo::from_model(&entry.auto_type),
            unknown_xml: unknown_to_io(&entry.unknown_xml),
        }
    }

    /// Put these facets on `entry`, whose mirror-column fields (tags
    /// included) are already set.
    pub(crate) fn apply_to(&self, entry: &mut Entry) -> Result<(), String> {
        entry.foreground_color.clone_from(&self.foreground_color);
        entry.background_color.clone_from(&self.background_color);
        entry.override_url.clone_from(&self.override_url);
        entry.quality_check = self.quality_check;
        entry.times.usage_count = self.usage_count;
        if !entry.times.expires && self.disabled_expiry_ms.is_some() {
            entry.times.expiry_time = ms_to_time(self.disabled_expiry_ms);
        }
        entry.tags = ordered_tags(&self.tag_order, &entry.tags);
        entry.auto_type = self.auto_type.to_model()?;
        entry.unknown_xml = unknown_from_io(&self.unknown_xml)?;
        Ok(())
    }

    pub(crate) fn is_default(&self) -> bool {
        *self == Self::default()
    }

    /// The facets other clients edit with a new modification time: what the
    /// sync rule decides on.
    fn content(&self) -> EntryContent<'_> {
        EntryContent {
            foreground_color: &self.foreground_color,
            background_color: &self.background_color,
            override_url: &self.override_url,
            quality_check: self.quality_check,
            disabled_expiry_ms: self.disabled_expiry_ms,
            auto_type: &self.auto_type,
            unknown_xml: &self.unknown_xml,
        }
    }

    /// These facets with `other`'s content facets.
    pub(crate) fn with_content_of(&self, other: &Self) -> Self {
        Self {
            foreground_color: other.foreground_color.clone(),
            background_color: other.background_color.clone(),
            override_url: other.override_url.clone(),
            quality_check: other.quality_check,
            disabled_expiry_ms: other.disabled_expiry_ms,
            auto_type: other.auto_type.clone(),
            unknown_xml: other.unknown_xml.clone(),
            ..self.clone()
        }
    }

    /// The bundle two replicas of one entry converge on. `local` is the
    /// mirror's bundle now; the times are each side's modification time
    /// before the sync touched either.
    ///
    /// Content facets follow [`content_winner`]. The usage count is a counter
    /// other clients bump without a modification time, so the larger one
    /// stands. The tag order moves only with a strictly later version: a
    /// replica that never captured it still lists the tags, in its own order.
    pub(crate) fn settle(
        local: &Self,
        peer: &Self,
        local_mod_ms: i64,
        peer_mod_ms: i64,
    ) -> Result<Self, EngineError> {
        let winner = content_winner(
            &local.content(),
            &peer.content(),
            &Self::default().content(),
            local_mod_ms,
            peer_mod_ms,
        )?;
        let mut out = match winner {
            Winner::Local => local.clone(),
            Winner::Peer => peer.clone(),
        };
        if whole_seconds(peer_mod_ms) <= whole_seconds(local_mod_ms) {
            out.tag_order.clone_from(&local.tag_order);
        }
        out.usage_count = local.usage_count.max(peer.usage_count);
        Ok(out)
    }

    /// These facets with `live`'s usage count: a restored version brings back
    /// the content, while the count of uses keeps running.
    pub(crate) fn with_usage_of(mut self, live: &Self) -> Self {
        self.usage_count = live.usage_count;
        self
    }
}

#[derive(Serialize, PartialEq)]
struct EntryContent<'a> {
    foreground_color: &'a str,
    background_color: &'a str,
    override_url: &'a str,
    quality_check: bool,
    disabled_expiry_ms: Option<i64>,
    auto_type: &'a AutoTypeIo,
    unknown_xml: &'a [UnknownXmlIo],
}

/// `current` (the mirror's tag set) in the file's order: tags from `order`
/// still present, in that order, then any others in `current`'s order.
fn ordered_tags(order: &[String], current: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::with_capacity(current.len());
    for t in order {
        if current.contains(t) && !out.contains(t) {
            out.push(t.clone());
        }
    }
    for t in current {
        if !out.contains(t) {
            out.push(t.clone());
        }
    }
    out
}

// ───────────────────────── group ─────────────────────────

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
struct CustomDataItemIo {
    key: String,
    value: String,
    last_modified_ms: Option<i64>,
}

/// A group's facets that have no mirror column.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(default)]
pub(crate) struct GroupFacets {
    /// `<LastAccessTime>`. `None`: the mirror's modified time stands in
    /// (what projection always wrote for groups).
    last_access_ms: Option<i64>,
    usage_count: u64,
    disabled_expiry_ms: Option<i64>,
    is_expanded: bool,
    default_auto_type_sequence: String,
    enable_auto_type: Option<bool>,
    enable_searching: Option<bool>,
    last_top_visible_entry: Option<Uuid>,
    previous_parent_group: Option<Uuid>,
    custom_data: Vec<CustomDataItemIo>,
    unknown_xml: Vec<UnknownXmlIo>,
    /// The file's order of this group's entries (`KeePass` lists them in file
    /// order when the view is unsorted). The mirror keeps entries unordered.
    entry_order: Vec<Uuid>,
}

impl Default for GroupFacets {
    fn default() -> Self {
        let mut d = Self::from_group(&Group::empty(GroupId(Uuid::nil())));
        d.last_access_ms = None;
        d
    }
}

impl GroupFacets {
    pub(crate) fn from_group(group: &Group) -> Self {
        Self {
            last_access_ms: time_to_ms(group.times.last_access_time),
            usage_count: group.times.usage_count,
            disabled_expiry_ms: disabled_expiry_ms(&group.times),
            is_expanded: group.is_expanded,
            default_auto_type_sequence: group.default_auto_type_sequence.clone(),
            enable_auto_type: group.enable_auto_type,
            enable_searching: group.enable_searching,
            last_top_visible_entry: group.last_top_visible_entry.map(|e| e.0),
            previous_parent_group: group.previous_parent_group.map(|g| g.0),
            custom_data: group
                .custom_data
                .iter()
                .map(|c| CustomDataItemIo {
                    key: c.key.clone(),
                    value: c.value.clone(),
                    last_modified_ms: time_to_ms(c.last_modified),
                })
                .collect(),
            unknown_xml: unknown_to_io(&group.unknown_xml),
            entry_order: group.entries.iter().map(|e| e.id.0).collect(),
        }
    }

    /// Order `entries` (a group's, as projected) by the file's order: those
    /// it lists first, in its order, then the rest as they were.
    pub(crate) fn order_entries(&self, entries: &mut [Entry]) {
        let position: HashMap<Uuid, usize> = self
            .entry_order
            .iter()
            .enumerate()
            .map(|(i, id)| (*id, i))
            .collect();
        entries.sort_by_key(|e| position.get(&e.id.0).copied().unwrap_or(usize::MAX));
    }

    /// Put these facets on `group`, whose mirror-column fields are set.
    pub(crate) fn apply_to(&self, group: &mut Group) -> Result<(), String> {
        if self.last_access_ms.is_some() {
            group.times.last_access_time = ms_to_time(self.last_access_ms);
        }
        group.times.usage_count = self.usage_count;
        if !group.times.expires && self.disabled_expiry_ms.is_some() {
            group.times.expiry_time = ms_to_time(self.disabled_expiry_ms);
        }
        group.is_expanded = self.is_expanded;
        group
            .default_auto_type_sequence
            .clone_from(&self.default_auto_type_sequence);
        group.enable_auto_type = self.enable_auto_type;
        group.enable_searching = self.enable_searching;
        group.last_top_visible_entry = self
            .last_top_visible_entry
            .map(keepass_core::model::EntryId);
        group.previous_parent_group = self.previous_parent_group.map(GroupId);
        group.custom_data = self
            .custom_data
            .iter()
            .map(|c| {
                CustomDataItem::new(
                    c.key.clone(),
                    c.value.clone(),
                    ms_to_time(c.last_modified_ms),
                )
            })
            .collect();
        group.unknown_xml = unknown_from_io(&self.unknown_xml)?;
        Ok(())
    }

    pub(crate) fn is_default(&self) -> bool {
        *self == Self::default()
    }

    fn content(&self) -> GroupContent<'_> {
        GroupContent {
            disabled_expiry_ms: self.disabled_expiry_ms,
            default_auto_type_sequence: &self.default_auto_type_sequence,
            enable_auto_type: self.enable_auto_type,
            enable_searching: self.enable_searching,
            custom_data: &self.custom_data,
            unknown_xml: &self.unknown_xml,
        }
    }

    /// The bundle two replicas of one group converge on. `local` is the
    /// mirror's bundle now; the times are each side's metadata modification
    /// time before the sync touched either.
    ///
    /// Content facets follow [`content_winner`]. Usage state other clients
    /// change without a modification time converges on the larger value
    /// (the usage count, the last access). View state (expanded, the top
    /// visible entry, the entry order) is each replica's own and stays local,
    /// as does the previous parent, which moves with the group's location.
    pub(crate) fn settle(
        local: &Self,
        peer: &Self,
        local_mod_ms: i64,
        peer_mod_ms: i64,
    ) -> Result<Self, EngineError> {
        let mut out = local.clone();
        let winner = content_winner(
            &local.content(),
            &peer.content(),
            &Self::default().content(),
            local_mod_ms,
            peer_mod_ms,
        )?;
        if winner == Winner::Peer {
            out.disabled_expiry_ms = peer.disabled_expiry_ms;
            out.default_auto_type_sequence
                .clone_from(&peer.default_auto_type_sequence);
            out.enable_auto_type = peer.enable_auto_type;
            out.enable_searching = peer.enable_searching;
            out.custom_data.clone_from(&peer.custom_data);
            out.unknown_xml.clone_from(&peer.unknown_xml);
        }
        out.usage_count = local.usage_count.max(peer.usage_count);
        // Local's last access is the modified time when it has none of its
        // own (what projection writes), so only a later peer value is news.
        let local_access = local.last_access_ms.unwrap_or(local_mod_ms);
        if let Some(peer_access) = peer.last_access_ms
            && whole_seconds(peer_access) > whole_seconds(local_access)
        {
            out.last_access_ms = Some(peer_access);
        }
        Ok(out)
    }
}

#[derive(Serialize, PartialEq)]
struct GroupContent<'a> {
    disabled_expiry_ms: Option<i64>,
    default_auto_type_sequence: &'a str,
    enable_auto_type: Option<bool>,
    enable_searching: Option<bool>,
    custom_data: &'a [CustomDataItemIo],
    unknown_xml: &'a [UnknownXmlIo],
}

/// Group `uuid`'s `<PreviousParentGroup>`: the parent its last move took it
/// from, if one is recorded.
pub(crate) fn group_previous_parent(
    conn: &Connection,
    uuid: &str,
) -> Result<Option<Uuid>, EngineError> {
    Ok(read_group_facets(conn, uuid)?.previous_parent_group)
}

/// Record `previous` as group `uuid`'s `<PreviousParentGroup>`: the parent a
/// move took it from, or the peer's when its location wins.
pub(crate) fn set_group_previous_parent(
    conn: &Connection,
    uuid: &str,
    previous: Option<Uuid>,
) -> Result<(), EngineError> {
    let mut facets = read_group_facets(conn, uuid)?;
    if facets.previous_parent_group != previous {
        facets.previous_parent_group = previous;
        write_group_facets(conn, uuid, &facets)?;
    }
    Ok(())
}

// ───────────────────────── storage ─────────────────────────

fn projection_err(what: &str, uuid: &str, e: impl std::fmt::Display) -> EngineError {
    EngineError::Projection(ProjectionError::SchemaInvariant(format!(
        "{what} facets for {uuid}: {e}"
    )))
}

/// Store `facets` as `uuid`'s entry bundle: a row when they differ from the
/// defaults, none otherwise.
pub(crate) fn write_entry_facets(
    conn: &Connection,
    uuid: &str,
    facets: &EntryFacets,
) -> Result<(), rusqlite::Error> {
    conn.execute(
        "DELETE FROM entry_facets WHERE entry_uuid = ?1",
        params![uuid],
    )?;
    if !facets.is_default() {
        let json = serde_json::to_string(facets)
            .map_err(|e| rusqlite::Error::ToSqlConversionFailure(Box::new(e)))?;
        conn.execute(
            "INSERT INTO entry_facets (entry_uuid, facets_json) VALUES (?1, ?2)",
            params![uuid, json],
        )?;
    }
    Ok(())
}

/// Store `facets` as `uuid`'s group bundle (sparse, as for entries).
pub(crate) fn write_group_facets(
    conn: &Connection,
    uuid: &str,
    facets: &GroupFacets,
) -> Result<(), rusqlite::Error> {
    conn.execute(
        "DELETE FROM group_facets WHERE group_uuid = ?1",
        params![uuid],
    )?;
    if !facets.is_default() {
        let json = serde_json::to_string(facets)
            .map_err(|e| rusqlite::Error::ToSqlConversionFailure(Box::new(e)))?;
        conn.execute(
            "INSERT INTO group_facets (group_uuid, facets_json) VALUES (?1, ?2)",
            params![uuid, json],
        )?;
    }
    Ok(())
}

/// `uuid`'s entry bundle (the defaults when it has no row).
pub(crate) fn read_entry_facets(conn: &Connection, uuid: &str) -> Result<EntryFacets, EngineError> {
    let json: Option<String> = conn
        .query_row(
            "SELECT facets_json FROM entry_facets WHERE entry_uuid = ?1",
            params![uuid],
            |r| r.get(0),
        )
        .optional()?;
    json.map_or_else(
        || Ok(EntryFacets::default()),
        |j| serde_json::from_str(&j).map_err(|e| projection_err("entry", uuid, e)),
    )
}

/// `uuid`'s group bundle (the defaults when it has no row).
pub(crate) fn read_group_facets(conn: &Connection, uuid: &str) -> Result<GroupFacets, EngineError> {
    let json: Option<String> = conn
        .query_row(
            "SELECT facets_json FROM group_facets WHERE group_uuid = ?1",
            params![uuid],
            |r| r.get(0),
        )
        .optional()?;
    json.map_or_else(
        || Ok(GroupFacets::default()),
        |j| serde_json::from_str(&j).map_err(|e| projection_err("group", uuid, e)),
    )
}

/// Every stored entry bundle, by entry uuid.
pub(crate) fn load_all_entry_facets(
    conn: &Connection,
) -> Result<std::collections::HashMap<Uuid, EntryFacets>, EngineError> {
    load_all(
        conn,
        "SELECT entry_uuid, facets_json FROM entry_facets",
        "entry",
    )
}

/// Every stored group bundle, by group uuid.
pub(crate) fn load_all_group_facets(
    conn: &Connection,
) -> Result<std::collections::HashMap<Uuid, GroupFacets>, EngineError> {
    load_all(
        conn,
        "SELECT group_uuid, facets_json FROM group_facets",
        "group",
    )
}

fn load_all<T: serde::de::DeserializeOwned>(
    conn: &Connection,
    sql: &str,
    what: &str,
) -> Result<std::collections::HashMap<Uuid, T>, EngineError> {
    let mut stmt = conn.prepare(sql)?;
    let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
    let mut out = std::collections::HashMap::new();
    for row in rows {
        let (uuid, json) = row?;
        let id = Uuid::parse_str(&uuid).map_err(|e| projection_err(what, &uuid, e))?;
        let facets = serde_json::from_str(&json).map_err(|e| projection_err(what, &uuid, e))?;
        out.insert(id, facets);
    }
    Ok(out)
}

/// A tombstone's unknown XML as stored in `meta_deleted_object`.
pub(crate) fn unknown_xml_json(elements: &[UnknownElement]) -> Result<String, serde_json::Error> {
    serde_json::to_string(&unknown_to_io(elements))
}

/// The inverse of [`unknown_xml_json`].
pub(crate) fn unknown_xml_from_json(json: &str) -> Result<Vec<UnknownElement>, String> {
    let records: Vec<UnknownXmlIo> =
        serde_json::from_str(json).map_err(|e| format!("decode json: {e}"))?;
    unknown_from_io(&records)
}

// ───────────────────────── convergence digest ─────────────────────────

/// Domain tag for [`vault_digest`], so its bytes can't be mistaken for
/// keepass-merge's digest on its own.
const DIGEST_DOMAIN: &[u8] = b"keys-engine vault digest v1";

/// The engine's convergence digest: keepass-merge's
/// [`keepass_merge::vault_content_digest`] (fields, locations, icons, the
/// group tree, recycle-bin state), plus every group's and entry's content
/// facets, the ones the engine converges through this bundle, and every
/// group's expiry, which it converges with them. keepass-merge
/// leaves facets out because its own merge doesn't converge them; the
/// engine does, so replicas that differ in one have not converged.
///
/// Usage and view state, and the tag order, stay out: they converge
/// differently or not at all by design (see [`EntryFacets::settle`],
/// [`GroupFacets::settle`]). Unknown XML counts byte for byte: two writers
/// can spell one element differently, but the settle converges the bytes
/// themselves. Deterministic per build, never persisted.
pub(crate) fn vault_digest(vault: &keepass_core::model::Vault) -> Result<[u8; 32], EngineError> {
    use sha2::{Digest, Sha256};
    fn groups<'a>(g: &'a Group, out: &mut Vec<&'a Group>) {
        out.push(g);
        for child in &g.groups {
            groups(child, out);
        }
    }
    let mut all_groups = Vec::new();
    groups(&vault.root, &mut all_groups);
    all_groups.sort_by_key(|g| g.id.0);
    let mut all_entries = crate::util::tree::collect_entries(&vault.root);
    all_entries.sort_by_key(|e| e.id.0);

    let mut hasher = Sha256::new();
    hasher.update(DIGEST_DOMAIN);
    hasher.update(keepass_merge::vault_content_digest(vault));
    let mut part = |id: Uuid, json: &str| {
        hasher.update(id.as_bytes());
        hasher.update((json.len() as u64).to_le_bytes());
        hasher.update(json.as_bytes());
    };
    for g in all_groups {
        let expiry = expiry_ms(&g.times).map(whole_seconds);
        part(
            g.id.0,
            &json_key(&(GroupFacets::from_group(g).content(), expiry))?,
        );
    }
    for e in all_entries {
        part(e.id.0, &json_key(&EntryFacets::from_entry(e).content())?);
    }
    Ok(hasher.finalize().into())
}

// ───────────────────────── capture state ─────────────────────────

/// The setting row recording that the bundle tables hold the facets of the
/// file the mirror was last built from. Not under `meta.`, which every
/// replace clears.
const FACETS_CAPTURED_KEY: &str = "facets.captured";

/// Whether this mirror's bundle tables were filled from its vault file.
///
/// A mirror built before the bundle existed has empty bundle tables that
/// say nothing: "no row" there does not mean "default facets", because
/// nothing ever looked. Only a replace from the vault file captures them, so
/// only that writes the marker; a replace from the mirror's own projection
/// leaves it as it was (that projection holds only what the mirror had).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FacetCapture {
    /// The bundle tables were filled from the vault file: a missing row
    /// means default facets.
    Captured,
    /// The mirror predates the bundle: its tables are empty because nothing
    /// was captured, and a save rebuilt from it would drop the file's facets.
    PredatesBundle,
}

/// Record that the bundle tables now hold the vault file's facets.
pub(crate) fn mark_captured(conn: &Connection) -> Result<(), EngineError> {
    conn.execute(
        "INSERT OR REPLACE INTO setting(key, value) VALUES (?1, 1)",
        params![FACETS_CAPTURED_KEY],
    )?;
    Ok(())
}

/// Forget the marker [`mark_captured`] wrote: test scaffolding standing in
/// for a mirror built before the bundle.
#[cfg(feature = "test-hooks")]
pub(crate) fn forget_captured(conn: &Connection) -> Result<(), EngineError> {
    conn.execute(
        "DELETE FROM setting WHERE key = ?1",
        params![FACETS_CAPTURED_KEY],
    )?;
    Ok(())
}

/// This mirror's [`FacetCapture`].
pub(crate) fn capture_state(conn: &Connection) -> Result<FacetCapture, EngineError> {
    let marked = conn
        .query_row(
            "SELECT 1 FROM setting WHERE key = ?1",
            params![FACETS_CAPTURED_KEY],
            |_| Ok(()),
        )
        .optional()?
        .is_some();
    Ok(if marked {
        FacetCapture::Captured
    } else {
        FacetCapture::PredatesBundle
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A bundle time outside KDBX's range (a disabled expiry, a group's
    /// last access) projects to the range's nearest end, as every other
    /// projected time does, so the save can't fail on it.
    #[test]
    fn bundle_times_project_inside_the_kdbx_range() {
        use keepass_core::model::is_in_kdbx_range;
        for ms in [i64::MIN, -62_135_596_800_001, 253_402_300_800_000, i64::MAX] {
            let dt = ms_to_time(Some(ms)).expect("every ms projects");
            assert!(is_in_kdbx_range(dt), "{ms} projected to {dt}");
        }
    }

    /// Sub-second precision never reaches the bundle: the file can't hold
    /// it, so a bundle captured from memory must equal one read back.
    #[test]
    fn bundle_times_keep_whole_seconds() {
        let t = chrono::DateTime::from_timestamp_millis(1_700_000_000_123);
        assert_eq!(time_to_ms(t), Some(1_700_000_000_000));
    }

    #[test]
    fn defaults_match_what_keys_creates() {
        let e = Entry::empty(keepass_core::model::EntryId(Uuid::new_v4()));
        assert!(EntryFacets::from_entry(&e).is_default());
        let mut g = Group::empty(GroupId(Uuid::new_v4()));
        g.times.last_access_time = None;
        assert!(GroupFacets::from_group(&g).is_default());
    }

    #[test]
    fn tag_order_keeps_file_order_and_appends_new() {
        let order = vec!["zeta".to_string(), "alpha".to_string(), "gone".to_string()];
        let current = vec!["alpha".to_string(), "new".to_string(), "zeta".to_string()];
        assert_eq!(ordered_tags(&order, &current), vec!["zeta", "alpha", "new"]);
    }

    #[test]
    fn tag_order_drops_a_repeat_that_is_not_adjacent() {
        let order = vec!["a".to_string(), "b".to_string(), "a".to_string()];
        let current = vec!["a".to_string(), "b".to_string()];
        assert_eq!(ordered_tags(&order, &current), vec!["a", "b"]);
    }

    fn one_entry_vault() -> keepass_core::model::Vault {
        let mut v = keepass_core::model::Vault::empty(GroupId(Uuid::from_u128(1)));
        let mut child = Group::empty(GroupId(Uuid::from_u128(2)));
        let mut e = Entry::empty(keepass_core::model::EntryId(Uuid::from_u128(3)));
        e.tags = vec!["a".into(), "b".into()];
        child.entries.push(e);
        v.root.groups.push(child);
        v
    }

    fn digest(v: &keepass_core::model::Vault) -> [u8; 32] {
        vault_digest(v).expect("digest")
    }

    /// A content facet the engine converges moves the digest, on entries and
    /// on groups below the root.
    #[test]
    fn content_facets_move_the_digest() {
        let base = one_entry_vault();
        let mut coloured = base.clone();
        coloured.root.groups[0].entries[0].foreground_color = "#FF0000".into();
        assert_ne!(digest(&base), digest(&coloured));
        let mut sequenced = base.clone();
        sequenced.root.groups[0].default_auto_type_sequence = "{USERNAME}".into();
        assert_ne!(digest(&base), digest(&sequenced));
    }

    /// So does a group's expiry, at the whole seconds a file holds. An
    /// entry's doesn't: a merge leaves it out.
    #[test]
    fn a_groups_expiry_moves_the_digest() {
        let base = one_entry_vault();
        let expiring = |ms| {
            let mut v = base.clone();
            v.root.groups[0].times.expires = true;
            v.root.groups[0].times.expiry_time = chrono::DateTime::from_timestamp_millis(ms);
            digest(&v)
        };
        assert_ne!(digest(&base), expiring(T1));
        assert_ne!(expiring(T1), expiring(T2));
        assert_eq!(expiring(T1), expiring(T1 + 999));
    }

    /// Usage and view state, and the tag order, converge differently or not
    /// at all, so they never make replicas read as unconverged.
    #[test]
    fn usage_view_and_tag_order_leave_the_digest_alone() {
        let base = one_entry_vault();
        let mut other = base.clone();
        let group = &mut other.root.groups[0];
        group.is_expanded = !group.is_expanded;
        group.times.usage_count += 1;
        group.last_top_visible_entry = Some(keepass_core::model::EntryId(Uuid::from_u128(3)));
        group.entries[0].times.usage_count += 1;
        group.entries[0].tags.reverse();
        assert_eq!(digest(&base), digest(&other));
    }

    const T1: i64 = 1_700_000_000_000;
    const T2: i64 = T1 + 5_000;

    fn coloured(colour: &str) -> EntryFacets {
        EntryFacets {
            foreground_color: colour.to_string(),
            ..EntryFacets::default()
        }
    }

    #[test]
    fn the_later_entry_version_carries_its_content() {
        let (local, peer) = (coloured("#111111"), coloured("#222222"));
        let out = EntryFacets::settle(&local, &peer, T1, T2).expect("settle");
        assert_eq!(out, peer);
        let out = EntryFacets::settle(&local, &peer, T2, T1).expect("settle");
        assert_eq!(out, local);
    }

    /// At the same second, a bundle with default content is a replica that
    /// never captured the facets: it loses, whichever side it is on, even
    /// where its serialised form would sort higher (`null` above a number).
    #[test]
    fn default_content_never_wins_a_tie() {
        let captured = EntryFacets {
            disabled_expiry_ms: Some(T1),
            quality_check: false,
            ..EntryFacets::default()
        };
        let blank = EntryFacets::default();
        let out = EntryFacets::settle(&captured, &blank, T1, T1).expect("settle");
        assert_eq!(out, captured);
        let out = EntryFacets::settle(&blank, &captured, T1, T1).expect("settle");
        assert_eq!(out, captured);
    }

    /// Two different captured bundles at the same second: both replicas
    /// pick the same one.
    #[test]
    fn a_tie_between_captured_bundles_is_the_same_on_both_sides() {
        let (a, b) = (coloured("#111111"), coloured("#222222"));
        let from_a = EntryFacets::settle(&a, &b, T1, T1).expect("settle");
        let from_b = EntryFacets::settle(&b, &a, T1, T1).expect("settle");
        assert_eq!(from_a, from_b);
    }

    /// The usage count changes without a modification time: the larger
    /// stands, never the larger string ("9" > "10").
    #[test]
    fn the_usage_count_converges_on_the_larger() {
        let local = EntryFacets {
            usage_count: 10,
            ..EntryFacets::default()
        };
        let peer = EntryFacets {
            usage_count: 9,
            ..EntryFacets::default()
        };
        for (l, p) in [(&local, &peer), (&peer, &local)] {
            let out = EntryFacets::settle(l, p, T1, T1).expect("settle");
            assert_eq!(out.usage_count, 10);
        }
    }

    /// A replica that never captured the tag order still lists the tags, so
    /// only a strictly later version moves the order.
    #[test]
    fn the_tag_order_moves_only_with_a_later_version() {
        let local = EntryFacets {
            tag_order: vec!["b".into(), "a".into()],
            ..EntryFacets::default()
        };
        let peer = EntryFacets {
            tag_order: vec!["a".into(), "b".into()],
            ..EntryFacets::default()
        };
        let out = EntryFacets::settle(&local, &peer, T1, T1).expect("settle");
        assert_eq!(out.tag_order, local.tag_order);
        let out = EntryFacets::settle(&local, &peer, T1, T2).expect("settle");
        assert_eq!(out.tag_order, peer.tag_order);
    }

    /// Group view state stays each replica's own and the previous parent
    /// moves with the location, while content follows the later version and
    /// usage state the larger value.
    #[test]
    fn a_group_settles_content_usage_and_view_apart() {
        let local = GroupFacets {
            is_expanded: true,
            usage_count: 3,
            last_access_ms: Some(T2),
            previous_parent_group: Some(Uuid::from_u128(1)),
            ..GroupFacets::default()
        };
        let peer = GroupFacets {
            is_expanded: false,
            usage_count: 7,
            last_access_ms: Some(T1),
            default_auto_type_sequence: "{USERNAME}".into(),
            previous_parent_group: Some(Uuid::from_u128(2)),
            ..GroupFacets::default()
        };
        let out = GroupFacets::settle(&local, &peer, T1, T2).expect("settle");
        assert_eq!(out.default_auto_type_sequence, "{USERNAME}");
        assert!(out.is_expanded);
        assert_eq!(out.previous_parent_group, Some(Uuid::from_u128(1)));
        assert_eq!((out.usage_count, out.last_access_ms), (7, Some(T2)));

        // A local group with no last access of its own (it stands in its
        // modified time) takes no earlier or equal peer value as news.
        let stand_in = GroupFacets::default();
        let echoed = GroupFacets {
            last_access_ms: Some(T1),
            ..GroupFacets::default()
        };
        let out = GroupFacets::settle(&stand_in, &echoed, T1, T1).expect("settle");
        assert_eq!(out, stand_in);

        // At a tie the expanded flag no longer decides anything.
        let out = GroupFacets::settle(&local, &peer, T1, T1).expect("settle");
        assert_eq!(out.default_auto_type_sequence, "{USERNAME}");
        assert!(out.is_expanded);
    }
}
