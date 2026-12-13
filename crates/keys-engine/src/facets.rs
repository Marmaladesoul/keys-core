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
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::error::{EngineError, ProjectionError};
use crate::util::codec::{b64_decode, b64_encode};
use crate::util::sql::clamp_ms_to_kdbx_range;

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

/// A KDBX time as the mirror stores times: Unix milliseconds.
fn time_to_ms(t: Option<chrono::DateTime<chrono::Utc>>) -> Option<i64> {
    t.map(|d| d.timestamp_millis())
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
}

/// `current` (the mirror's tag set) in the file's order: tags from `order`
/// still present, in that order, then any others in `current`'s order.
fn ordered_tags(order: &[String], current: &[String]) -> Vec<String> {
    let mut out: Vec<String> = order
        .iter()
        .filter(|t| current.contains(t))
        .cloned()
        .collect();
    out.dedup();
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
        let rank = |e: &Entry| {
            self.entry_order
                .iter()
                .position(|id| *id == e.id.0)
                .unwrap_or(usize::MAX)
        };
        entries.sort_by_key(rank);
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
}
