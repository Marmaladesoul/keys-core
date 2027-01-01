//! Quiet values: what an entry carries that the field merge doesn't compare
//! and no conflict can show. Its expiry, its built-in icon, its content
//! facets (colours, URL override, auto-type settings, ...) and other apps'
//! `<CustomData>` items.
//!
//! A vault doesn't say when one of these changed, so each change is recorded,
//! in milliseconds, in one custom data item on the live entry
//! ([`CHANGED_AT_KEY`]). A copy then holds a pair for each value, its record
//! and itself, either of which can be missing, and **a merge keeps the larger
//! pair**: the later record; none is before any; with the same record a value
//! set beats one unset, then the larger text. That is one total order, so any
//! number of copies merged in any order, any number of times, end the same.
//! Clearing a value is a change like any other.
//!
//! The list is about the live entry, so old versions, and copies under
//! another UUID, don't hold it. One that doesn't parse counts as empty.

mod app_edit;

use std::collections::{BTreeMap, BTreeSet};

use keepass_core::model::{CustomDataItem, Entry};
use keepass_merge::TOMBSTONE_CUSTOM_DATA_KEY;
use rusqlite::{Connection, Transaction, params};
use uuid::Uuid;

use crate::error::EngineError;
use crate::facets::{EntryFacets, json_key, ms_to_time, whole_seconds, write_entry_facets};
use crate::history_snapshot::HistorySnapshotIo;
use crate::util::row::builtin_icon_index;
use crate::util::sql::{dt_to_ms, expiry_ms};

/// The custom data item holding an entry's records: value name to time.
pub(crate) const CHANGED_AT_KEY: &str = "keys.changed_at.v1";

const EXPIRY: &str = "expiry";
const ICON: &str = "icon";
/// The time stamp `KeePassXC` adds to custom data, and moves on every load.
const LAST_MODIFIED: &str = "_LAST_MODIFIED";
/// Before the key of a custom data item, in its value's name.
const CUSTOM_DATA: &str = "custom_data.";

/// An entry's quiet values, and when each was last changed.
#[derive(Clone, Default, PartialEq)]
pub(crate) struct Quiet {
    expiry: Option<i64>,
    icon: u32,
    facets: EntryFacets,
    /// Key to value and the item's own modification time.
    custom_data: BTreeMap<String, (String, Option<i64>)>,
    changed_at: BTreeMap<String, i64>,
    /// When the entry itself was last edited, in the whole seconds a file holds.
    modified: i64,
}

impl Quiet {
    pub(crate) fn of(entry: &Entry) -> Self {
        let items = entry.custom_data.iter().map(|item| {
            let modified = item.last_modified.map(|d| d.timestamp_millis());
            (item.key.as_str(), item.value.as_str(), modified)
        });
        Self::new(
            expiry_ms(&entry.times),
            entry.icon_id,
            EntryFacets::from_entry(entry),
            items,
            dt_to_ms(entry.times.last_modification_time),
        )
    }

    fn of_snapshot(snapshot: &HistorySnapshotIo) -> Self {
        let items = snapshot.custom_data.iter();
        Self::new(
            snapshot.expires_at,
            builtin_icon_index(snapshot.icon_index.map(i64::from)),
            snapshot.facets.clone(),
            items.map(|item| {
                (
                    item.key.as_str(),
                    item.value.as_str(),
                    item.last_modified_at,
                )
            }),
            snapshot.modified_at,
        )
    }

    fn new<'a>(
        expiry: Option<i64>,
        icon: u32,
        facets: EntryFacets,
        items: impl Iterator<Item = (&'a str, &'a str, Option<i64>)>,
        modified: i64,
    ) -> Self {
        let mut custom_data = BTreeMap::new();
        let mut changed_at = BTreeMap::new();
        for (key, value, modified) in items {
            if key == CHANGED_AT_KEY {
                changed_at = parse(value);
            } else if key != TOMBSTONE_CUSTOM_DATA_KEY {
                custom_data.insert(key.to_owned(), (value.to_owned(), modified));
            }
        }
        Self {
            expiry,
            icon,
            facets,
            custom_data,
            changed_at,
            modified: whole_seconds(modified),
        }
    }

    /// Every value that is set, by name, as text to compare. Left out is what
    /// other apps write with nothing changed, though it goes along when its
    /// value is taken: the date an entry that doesn't expire has all the same,
    /// a custom data item's own time, and [`LAST_MODIFIED`].
    fn values(&self) -> Result<BTreeMap<String, String>, EngineError> {
        let mut values = self.facets.content_set()?;
        if let Some(expiry) = self.expiry {
            values.insert(EXPIRY.to_owned(), whole_seconds(expiry).to_string());
        }
        if self.icon != 0 {
            values.insert(ICON.to_owned(), self.icon.to_string());
        }
        for (key, (value, _)) in &self.custom_data {
            if key == LAST_MODIFIED {
                continue;
            }
            values.insert(format!("{CUSTOM_DATA}{key}"), value.clone());
        }
        Ok(values)
    }

    /// These values merged with `other`'s (see the module docs). Where neither
    /// has a record, another app changed one of them before Keys had the entry
    /// here, so the later entry's stands. That date isn't recorded: the entry
    /// may have been edited for something else, and a change Keys did record
    /// goes before it.
    pub(crate) fn merged_with(&self, other: &Self) -> Result<Self, EngineError> {
        let mut merged = self.clone();
        if self == other {
            return Ok(merged);
        }
        let (ours, theirs) = (self.values()?, other.values()?);
        let names: BTreeSet<&String> = ours
            .keys()
            .chain(theirs.keys())
            .chain(self.changed_at.keys())
            .chain(other.changed_at.keys())
            .collect();
        for name in names {
            let (our_value, their_value) = (ours.get(name), theirs.get(name));
            let our_record = self.changed_at.get(name);
            let their_record = other.changed_at.get(name);
            let theirs_stands = match (our_record, their_record) {
                (None, None) => (other.modified, their_value) > (self.modified, our_value),
                _ => (their_record, their_value) > (our_record, our_value),
            };
            if theirs_stands && our_value != their_value {
                merged.take(name, other)?;
            }
            if let Some(at) = our_record.max(their_record) {
                merged.changed_at.insert(name.clone(), *at);
            }
        }
        Ok(merged)
    }

    /// Take the value `name`, set or not, from `other`.
    fn take(&mut self, name: &str, other: &Self) -> Result<(), EngineError> {
        if name == EXPIRY {
            self.expiry = other.expiry;
            self.facets.take_disabled_expiry(&other.facets);
        } else if name == ICON {
            self.icon = other.icon;
        } else if let Some(key) = name.strip_prefix(CUSTOM_DATA) {
            for key in [key, LAST_MODIFIED] {
                match other.custom_data.get(key) {
                    Some(item) => self.custom_data.insert(key.to_owned(), item.clone()),
                    None => self.custom_data.remove(key),
                };
            }
        } else {
            self.facets.take_content(name, &other.facets)?;
        }
        Ok(())
    }

    /// The values and records, for the convergence digest.
    pub(crate) fn digest_part(&self) -> Result<String, EngineError> {
        json_key(&(self.values()?, &self.changed_at))
    }

    pub(crate) fn facets(&self) -> &EntryFacets {
        &self.facets
    }

    /// Put these on `entry`, in place of its own.
    pub(crate) fn apply_to(&self, entry: &mut Entry) -> Result<(), EngineError> {
        entry.icon_id = self.icon;
        entry.times.expires = self.expiry.is_some();
        entry.times.expiry_time = ms_to_time(self.expiry);
        EntryFacets::from_entry(entry)
            .with_content_of(&self.facets)
            .apply_to(entry)
            .map_err(EngineError::Serialise)?;
        entry
            .custom_data
            .retain(|item| item.key == TOMBSTONE_CUSTOM_DATA_KEY);
        for (key, value, modified) in self.items()? {
            entry
                .custom_data
                .push(CustomDataItem::new(key, value, ms_to_time(modified)));
        }
        Ok(())
    }

    /// Store these as entry `uuid`'s, with `facets` for its bundle.
    pub(crate) fn write(
        &self,
        tx: &Connection,
        uuid: &str,
        facets: &EntryFacets,
    ) -> Result<(), EngineError> {
        tx.execute(
            "UPDATE entry SET expires_at = ?1, icon_index = ?2 WHERE uuid = ?3",
            params![self.expiry, i64::from(self.icon), uuid],
        )?;
        write_entry_facets(tx, uuid, facets)?;
        tx.execute(
            "DELETE FROM entry_custom_data WHERE entry_uuid = ?1 AND key <> ?2",
            params![uuid, TOMBSTONE_CUSTOM_DATA_KEY],
        )?;
        for (key, value, modified) in self.items()? {
            insert_item(tx, uuid, &key, &value, modified)?;
        }
        Ok(())
    }

    /// The custom data items these are stored as, the list of records with them.
    fn items(&self) -> Result<Vec<(String, String, Option<i64>)>, EngineError> {
        let mut items: Vec<_> = self
            .custom_data
            .iter()
            .map(|(key, (value, modified))| (key.clone(), value.clone(), *modified))
            .collect();
        if !self.changed_at.is_empty() {
            items.push((CHANGED_AT_KEY.to_owned(), json_key(&self.changed_at)?, None));
        }
        Ok(items)
    }
}

/// Note in `changed_at` that `name` changed at `at`, or just after the change it
/// replaces if that is later.
fn record(changed_at: &mut BTreeMap<String, i64>, name: &str, at: i64) {
    let replaced = changed_at.get(name).map(|at| at.saturating_add(1));
    changed_at.insert(name.to_owned(), replaced.map_or(at, |after| after.max(at)));
}

/// Record at `now` each quiet value an edit changed: those in which entry
/// `uuid` differs from `before`, as it was when the edit began.
pub(crate) fn record_changes(
    tx: &Transaction<'_>,
    uuid: Uuid,
    before: &HistorySnapshotIo,
    now: i64,
) -> Result<(), EngineError> {
    let uuid_str = uuid.to_string();
    let after = crate::mutations::build_live_snapshot(tx, &uuid_str)?;
    let before = Quiet::of_snapshot(before).values()?;
    let after = Quiet::of_snapshot(&after).values()?;
    if before == after {
        return Ok(());
    }
    let list = crate::reads::entry_custom_data_item(tx, uuid, CHANGED_AT_KEY)?;
    let mut changed_at = list.map(|item| parse(&item.value)).unwrap_or_default();
    let names: BTreeSet<&String> = before.keys().chain(after.keys()).collect();
    for name in names {
        if before.get(name) != after.get(name) {
            record(&mut changed_at, name, now);
        }
    }
    tx.execute(
        "DELETE FROM entry_custom_data WHERE entry_uuid = ?1 AND key = ?2",
        params![uuid_str, CHANGED_AT_KEY],
    )?;
    insert_item(tx, &uuid_str, CHANGED_AT_KEY, &json_key(&changed_at)?, None)?;
    Ok(())
}

fn parse(list: &str) -> BTreeMap<String, i64> {
    serde_json::from_str(list).unwrap_or_default()
}

fn insert_item(
    tx: &Connection,
    uuid: &str,
    key: &str,
    value: &str,
    modified: Option<i64>,
) -> Result<(), rusqlite::Error> {
    tx.execute(
        "INSERT INTO entry_custom_data (entry_uuid, key, value, last_modified_at) \
         VALUES (?1, ?2, ?3, ?4)",
        params![uuid, key, value, modified],
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use keepass_core::model::EntryId;

    const COLOR: &str = "foreground_color";

    /// An entry with one colour, one other app's item, and a record for each.
    pub(super) fn copy(color: &str, item: Option<&str>, at: Option<i64>) -> Quiet {
        let mut entry = Entry::empty(EntryId(Uuid::from_u128(1)));
        entry.foreground_color = color.to_owned();
        let mut add = |key: &str, value: &str| {
            entry
                .custom_data
                .push(CustomDataItem::new(key.to_owned(), value.to_owned(), None));
        };
        if let Some(item) = item {
            add("App", item);
        }
        if let Some(at) = at {
            add(
                CHANGED_AT_KEY,
                &format!(r#"{{"{COLOR}":{at},"{CUSTOM_DATA}App":{at}}}"#),
            );
        }
        Quiet::of(&entry)
    }

    fn merged(a: &Quiet, b: &Quiet) -> String {
        a.merged_with(b)
            .expect("merge")
            .digest_part()
            .expect("digest")
    }

    /// `a` and `b` merged, in the later of their entries, which is the one the
    /// entry merge keeps.
    fn later_of(a: &Quiet, b: &Quiet) -> Quiet {
        let mut merged = a.merged_with(b).expect("merge");
        merged.modified = a.modified.max(b.modified);
        merged
    }

    /// Every record (none, or one of two times) with every value (unset, or one
    /// of two), in an entry of either of two dates: any two merge the same from either side, any three in
    /// any order, and a copy merged again changes nothing. So devices end the
    /// same however they pull.
    #[test]
    fn copies_merged_in_any_order_end_the_same() {
        let mut copies = Vec::new();
        for at in [None, Some(1), Some(2)] {
            for (color, item) in [("", None), ("#111111", Some("9")), ("#222222", Some("10"))] {
                for modified in [1_000, 2_000] {
                    let mut quiet = copy(color, item, at);
                    quiet.modified = modified;
                    copies.push(quiet);
                }
            }
        }
        for a in &copies {
            assert_eq!(merged(a, a), a.digest_part().expect("digest"));
            for b in &copies {
                assert_eq!(merged(a, b), merged(b, a));
                let ab = later_of(a, b);
                assert_eq!(merged(&ab, b), ab.digest_part().expect("digest"));
                for c in &copies {
                    let bc = later_of(b, c);
                    assert_eq!(merged(&ab, c), merged(a, &bc));
                }
            }
        }
    }

    /// A later record wins though it clears, and none is before any.
    #[test]
    fn the_later_change_stands() {
        let (set, cleared) = (copy("#222222", Some("x"), Some(1)), copy("", None, Some(2)));
        assert_eq!(
            merged(&set, &cleared),
            cleared.digest_part().expect("digest")
        );
        let unrecorded = copy("#222222", Some("x"), None);
        assert_eq!(
            merged(&unrecorded, &cleared),
            cleared.digest_part().expect("digest")
        );
    }

    /// Neither copy says when a value they differ in was changed: the later
    /// entry's stands, set or not, on both.
    #[test]
    fn with_no_record_the_later_entry_stands() {
        let dated = |mut quiet: Quiet, modified| {
            quiet.modified = modified;
            quiet
        };
        for (older, newer) in [("#222222", "#111111"), ("#111111", "")] {
            let (a, b) = (
                dated(copy(older, None, None), 1_000),
                dated(copy(newer, None, None), 2_000),
            );
            assert_eq!(merged(&a, &b), merged(&b, &a));
            let ab = a.merged_with(&b).expect("merge");
            assert_eq!(ab.values().expect("values"), b.values().expect("values"));
        }
    }

    /// The time stamp another app moves whenever it loads a file is no change.
    #[test]
    fn a_stamp_that_moves_by_itself_is_no_change() {
        let stamped = |stamp: &str| {
            let mut entry = Entry::empty(EntryId(Uuid::from_u128(1)));
            entry.custom_data = vec![CustomDataItem::new(
                LAST_MODIFIED.to_owned(),
                stamp.to_owned(),
                None,
            )];
            Quiet::of(&entry)
        };
        let (wednesday, friday) = (stamped("Wed"), stamped("Fri"));
        let digest = |q: &Quiet| q.digest_part().expect("digest");
        assert_eq!(digest(&wednesday), digest(&friday));
        assert!(wednesday.merged_with(&friday).expect("merge") == wednesday);
        let taken = wednesday.with_app_edit(&friday, Some(&wednesday));
        assert!(taken.expect("take") == wednesday);
    }

    #[test]
    fn a_list_that_cant_be_read_counts_as_empty() {
        for list in ["", "not json", "[1]", r#"{"expiry":"soon"}"#] {
            assert!(parse(list).is_empty(), "{list}");
        }
    }
}
