//! Nothing another app sets on an entry or a group in the vault file is lost.
//!
//! A save rebuilds the whole vault file from the mirror, so a field the mirror
//! never takes from the file is wiped by the next save. These tests set every
//! field of an entry and a group in the file of a vault the mirror already
//! holds, save, and compare every field with what was set. The fields are
//! listed by the model's own `Debug` output, so one added to the model later
//! fails [`every_field_is_set`] until it is given a value here.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use chrono::{DateTime, Utc};
use keepass_core::CompositeKey;
use keepass_core::kdbx::Kdbx;
use keepass_core::model::{
    Attachment, AutoTypeAssociation, Binary, CustomDataItem, CustomField, CustomIcon, Entry,
    EntryId, Group, GroupId, Timestamps, UnknownElement, Vault,
};
use keepass_core::protector::{FieldProtector, ProtectorError, SessionKey};
use keys_engine::{
    ConflictResolution, ConflictSide, DbKey, Engine, EntryUpdate, GroupUpdate, IconRef,
    KeyProvider, KeyProviderError, NewEntryFields, ParkConflictsResult,
};
use uuid::Uuid;

#[derive(Debug)]
struct FixedKey;
impl KeyProvider for FixedKey {
    fn acquire_db_key(&self) -> Result<DbKey, KeyProviderError> {
        Ok(DbKey::from_bytes([0x42; 32]))
    }
}

#[derive(Debug)]
struct FixedProtector;
impl FieldProtector for FixedProtector {
    fn acquire_session_key(&self) -> Result<SessionKey, ProtectorError> {
        Ok(SessionKey::from_bytes([0x9c; 32]))
    }
}

fn composite() -> CompositeKey {
    CompositeKey::from_password(b"pw")
}

const ICON: Uuid = Uuid::from_u128(0x1C07);
const CREATED: i64 = 1_600_000_000;
const EDITED: i64 = CREATED + 1_000;
const MOVED: i64 = CREATED + 900;
const USED: i64 = CREATED + 1_100;
const EXPIRES: i64 = 1_900_000_000;

fn at(seconds: i64) -> Option<DateTime<Utc>> {
    DateTime::from_timestamp(seconds, 0)
}

/// What a save keeps of each copy for itself, or settles by a rule of its own
/// that isn't "what was set last".
const ENTRY_EXEMPT: &[&str] = &[
    "id",       // Compared on its own: `Debug` prints each version whole.
    "history",  // Compared on its own: `Debug` redacts it.
    "password", // Compared field by field.
    "times",
];
/// When this device last read the entry: not taken from another copy.
const OWN_ACCESS_TIME: &str = "entry times: last_access_time";
const GROUP_EXEMPT: &[&str] = &[
    "id",
    "groups",
    "entries",
    "times",
    // How each device shows the group: its own business.
    "is_expanded",
    "last_top_visible_entry",
];

/// The fields of a struct and their values, from its `Debug` output: the lines
/// one level in, each with whatever is nested under it.
fn fields(value: &impl std::fmt::Debug) -> BTreeMap<String, String> {
    const LEVEL: &str = "    ";
    let mut out: BTreeMap<String, String> = BTreeMap::new();
    let mut name = String::new();
    for line in format!("{value:#?}").lines() {
        let Some(line) = line.strip_prefix(LEVEL) else {
            continue;
        };
        match line.split_once(": ") {
            Some((field, _)) if field.starts_with(|c: char| c.is_ascii_lowercase()) => {
                field.clone_into(&mut name);
            }
            _ => {}
        }
        out.entry(name.clone()).or_default().push_str(line);
    }
    out
}

fn compared(value: &impl std::fmt::Debug, exempt: &[&str]) -> BTreeMap<String, String> {
    let mut all = fields(value);
    all.retain(|name, _| !exempt.contains(&name.as_str()));
    all
}

/// The names of the fields whose values differ.
fn differing(a: &BTreeMap<String, String>, b: &BTreeMap<String, String>) -> Vec<String> {
    a.iter()
        .filter(|(name, value)| b.get(*name) != Some(value))
        .map(|(name, _)| name.clone())
        .collect()
}

fn set_times(times: &mut Timestamps) {
    times.creation_time = at(CREATED);
    times.last_modification_time = at(EDITED);
    times.last_access_time = at(USED);
    times.location_changed = at(MOVED);
    times.expiry_time = at(EXPIRES);
    times.expires = true;
    times.usage_count = 7;
}

fn unknown() -> Vec<UnknownElement> {
    vec![UnknownElement::new(
        "Later".into(),
        b"<Later>x</Later>".to_vec(),
    )]
}

fn custom_data() -> Vec<CustomDataItem> {
    vec![CustomDataItem::new(
        "app.setting".into(),
        "on".into(),
        at(EDITED),
    )]
}

/// `entry` with every field set, its old version in history.
fn set_every_entry_field(entry: &mut Entry, previous_parent: GroupId) {
    let old = entry.clone();
    entry.title = "title".into();
    entry.username = "username".into();
    entry.password = "password".into();
    entry.url = "https://example.com/".into();
    entry.notes = "notes".into();
    entry.custom_fields = vec![CustomField::new("PIN", "1234", false)];
    entry.tags = vec!["b".into(), "a".into()];
    entry.history = vec![old];
    entry.attachments = vec![Attachment::new("a.txt", 0)];
    entry.foreground_color = "#FF0000".into();
    entry.background_color = "#00FF00".into();
    entry.override_url = "cmd://open".into();
    entry.custom_icon_uuid = Some(ICON);
    entry.icon_id = 42;
    entry.custom_data = custom_data();
    entry.quality_check = false;
    entry.previous_parent_group = Some(previous_parent);
    entry.auto_type.enabled = false;
    entry.auto_type.data_transfer_obfuscation = 1;
    entry.auto_type.default_sequence = "{PASSWORD}".into();
    entry.auto_type.associations = vec![AutoTypeAssociation::new("window", "{USERNAME}")];
    entry.auto_type.unknown_xml = unknown();
    entry.unknown_xml = unknown();
    set_times(&mut entry.times);
    let mut earlier = entry.clone();
    earlier.title = "earlier title".into();
    earlier.times.last_modification_time = at(MOVED);
    earlier.history = Vec::new();
    entry.history.push(earlier);
}

fn set_every_group_field(group: &mut Group, previous_parent: GroupId) {
    group.name = "name".into();
    group.notes = "notes".into();
    group.is_expanded = false;
    group.default_auto_type_sequence = "{NOTES}".into();
    group.enable_auto_type = Some(false);
    group.enable_searching = Some(false);
    group.custom_data = custom_data();
    group.previous_parent_group = Some(previous_parent);
    group.last_top_visible_entry = group.entries.first().map(|e| e.id);
    group.custom_icon_uuid = Some(ICON);
    group.icon_id = 43;
    group.unknown_xml = unknown();
    set_times(&mut group.times);
}

fn entry(vault: &Vault) -> &Entry {
    &vault.root.groups[0].entries[0]
}

/// A vault of one group holding one entry, both as a new one is, and the same
/// vault after another app set every field of both.
fn plain_and_set() -> (Vault, Vault) {
    let mut plain = Kdbx::create_empty_v4(&composite(), "test")
        .expect("create")
        .vault()
        .clone();
    plain.meta.custom_icons = vec![CustomIcon::new(ICON, vec![1], String::new(), None)];
    let mut group = Group::empty(GroupId(Uuid::from_u128(2)));
    let mut only = Entry::empty(EntryId(Uuid::from_u128(3)));
    for times in [&mut group.times, &mut only.times] {
        times.creation_time = at(CREATED);
        times.last_modification_time = at(CREATED);
        times.location_changed = at(CREATED);
    }
    group.entries.push(only);
    plain.root.groups.push(group);

    let mut set = plain.clone();
    set.binaries = vec![Binary::new(b"bytes".to_vec(), false)];
    let root = set.root.id;
    set_every_entry_field(&mut set.root.groups[0].entries[0], root);
    set_every_group_field(&mut set.root.groups[0], root);
    (plain, set)
}

/// One device: a vault file and the engine that has it open.
struct Device {
    _dir: tempfile::TempDir,
    file: PathBuf,
    engine: Engine,
}

impl Device {
    fn opening(vault: &Vault) -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let file = dir.path().join("vault.kdbx");
        write(&file, vault);
        Self::opening_file(dir, file)
    }

    /// Another device with the same vault file.
    fn sharing(other: &Self) -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        Self::opening_file(dir, other.file.clone())
    }

    fn opening_file(dir: tempfile::TempDir, file: PathBuf) -> Self {
        let mut engine = Engine::open(
            &dir.path().join("keys.db"),
            &FixedKey,
            Arc::new(FixedProtector),
        )
        .expect("open engine");
        engine.ingest_from_kdbx(&read(&file)).expect("ingest");
        Self {
            _dir: dir,
            file,
            engine,
        }
    }

    /// Take in what the vault file holds now, as after another app's save.
    fn reconcile(&mut self) {
        self.engine
            .reconcile_with_disk_park_conflicts(&self.file, &composite(), Utc::now())
            .expect("reconcile");
    }

    /// The vault file after a save.
    fn saved(&mut self) -> Vault {
        self.engine
            .save_to_kdbx(&self.file, &mut read(&self.file), None)
            .expect("save");
        read(&self.file)
            .vault_with_unwrapped_protected()
            .expect("unwrap")
    }

    fn edit(&mut self, vault: &Vault, update: EntryUpdate) {
        self.engine
            .update_entry(entry(vault).id.0, update)
            .expect("edit");
    }

    fn add_entry(&mut self, vault: &Vault) {
        self.engine
            .create_entry(
                vault.root.groups[0].id.0,
                NewEntryFields {
                    title: "another".into(),
                    username: String::new(),
                    url: String::new(),
                    notes: String::new(),
                    password: String::new().into(),
                    icon: IconRef::Builtin(0),
                    expires_at: None,
                    custom_fields: Vec::new(),
                    tags: Vec::new(),
                },
            )
            .expect("create");
    }
}

fn write(file: &std::path::Path, vault: &Vault) {
    let mut kdbx = Kdbx::create_empty_v4(&composite(), "test").expect("create");
    kdbx.replace_vault(vault.clone());
    std::fs::write(file, kdbx.save_to_bytes().expect("save")).expect("write");
}

fn read(file: &std::path::Path) -> Kdbx<keepass_core::kdbx::Unlocked> {
    Kdbx::open(file)
        .expect("open")
        .read_header()
        .expect("header")
        .unlock_with_protector(&composite(), Some(Arc::new(FixedProtector)))
        .expect("unlock")
}

/// The entry without the list of when its values changed, which Keys adds.
fn without_records(entry: &Entry) -> Entry {
    let mut entry = entry.clone();
    entry
        .custom_data
        .retain(|item| item.key != "keys.changed_at.v1");
    entry
}

/// Every field of `got`'s entry and group is as it is in `want`, but for the
/// `edited` ones.
fn assert_kept(want: &Vault, got: &Vault, edited: &[&str]) {
    let (want_group, got_group) = (&want.root.groups[0], &got.root.groups[0]);
    let (want_entry, got_entry) = (entry(want), &without_records(entry(got)));
    let mut lost = Vec::new();
    for (what, fields) in [
        (
            "entry",
            differing(
                &compared(want_entry, ENTRY_EXEMPT),
                &compared(got_entry, ENTRY_EXEMPT),
            ),
        ),
        (
            "entry times",
            differing(&fields(&want_entry.times), &fields(&got_entry.times)),
        ),
        (
            "group",
            differing(
                &compared(want_group, GROUP_EXEMPT),
                &compared(got_group, GROUP_EXEMPT),
            ),
        ),
        (
            "group times",
            differing(&fields(&want_group.times), &fields(&got_group.times)),
        ),
    ] {
        lost.extend(
            fields
                .into_iter()
                .map(|field| format!("{what}: {field}"))
                .filter(|field| !edited.contains(&field.as_str())),
        );
    }
    assert!(lost.is_empty(), "changed by the save: {lost:#?}");
    assert_eq!(got_entry.password, want_entry.password);
    for version in &want_entry.history {
        let modified = version.times.last_modification_time;
        let kept = got_entry
            .history
            .iter()
            .find(|v| v.times.last_modification_time == modified)
            .unwrap_or_else(|| panic!("no version of {modified:?} in {got_entry:#?}"));
        let lost = differing(
            &compared(version, ENTRY_EXEMPT),
            &compared(kept, ENTRY_EXEMPT),
        );
        assert!(lost.is_empty(), "changed in history: {lost:#?}");
        assert_eq!(kept.password, version.password);
    }
    assert_eq!(got.binaries, want.binaries);
}

/// The other tests are only as good as this list: a field left at its default
/// there would read as kept.
#[test]
fn every_field_is_set() {
    let (_, set) = plain_and_set();
    let group = &set.root.groups[0];
    let empty_entry = Entry::empty(entry(&set).id);
    let empty_group = Group::empty(group.id);
    let unset = |a: BTreeMap<String, String>, b: BTreeMap<String, String>| -> Vec<String> {
        a.into_iter()
            .filter(|(name, value)| b.get(name) == Some(value))
            .map(|(name, _)| name)
            .collect()
    };
    let none: Vec<String> = Vec::new();
    assert_eq!(
        unset(fields(entry(&set)), fields(&empty_entry)),
        ["id", "password"],
        "an entry field isn't set (or `Debug` hides it)",
    );
    assert_eq!(unset(fields(group), fields(&empty_group)), ["groups", "id"]);
    let default = Timestamps::default();
    for times in [&entry(&set).times, &group.times] {
        assert_eq!(unset(fields(times), fields(&default)), none);
    }
}

#[test]
fn a_save_keeps_every_field() {
    let (_, set) = plain_and_set();
    let mut device = Device::opening(&set);
    assert_kept(&set, &device.saved(), &[]);
}

#[test]
fn a_save_keeps_every_field_another_app_set() {
    let (plain, set) = plain_and_set();
    let mut device = Device::opening(&plain);
    write(&device.file, &set);
    device.reconcile();
    assert_kept(&set, &device.saved(), &[OWN_ACCESS_TIME]);
}

/// Another app edits from `set`: the old version goes to history, as its
/// editor has it.
fn edited_elsewhere(vault: &Vault, modified: i64, edit: impl FnOnce(&mut Entry)) -> Vault {
    let mut out = vault.clone();
    let entry = entry_mut(&mut out);
    let mut old = entry.clone();
    old.history = Vec::new();
    entry.history.push(old);
    entry.times.last_modification_time = at(modified);
    edit(entry);
    out
}

fn clear(entry: &mut Entry) {
    entry.times.expires = false;
    entry.times.expiry_time = None;
    entry.icon_id = 0;
    entry.custom_data = Vec::new();
    entry.foreground_color = String::new();
}

/// The expiry, the built-in icon, the custom data and a colour, one of each
/// place the mirror keeps such a value.
fn quiet(vault: &Vault) -> (Option<DateTime<Utc>>, u32, Vec<String>, String) {
    let entry = entry(vault);
    (
        entry
            .times
            .expires
            .then_some(entry.times.expiry_time)
            .flatten(),
        entry.icon_id,
        without_records(entry)
            .custom_data
            .iter()
            .map(|c| c.key.clone())
            .collect(),
        entry.foreground_color.clone(),
    )
}

#[test]
fn a_value_another_app_clears_stays_cleared() {
    let (_, set) = plain_and_set();
    // At a later second, and within the same one.
    for modified in [EDITED + 1, EDITED] {
        let mut device = Device::opening(&set);
        write(&device.file, &edited_elsewhere(&set, modified, clear));
        device.reconcile();
        assert_eq!(quiet(&device.saved()), (None, 0, vec![], String::new()));
    }
}

/// Some apps save a change without keeping the old version, and some give the
/// new value a text that sorts before the old. The later edit is taken.
#[test]
fn a_change_another_app_keeps_no_old_version_of_is_taken() {
    let (_, set) = plain_and_set();
    let mut device = Device::opening(&set);
    let mut edited = set.clone();
    let theirs = entry_mut(&mut edited);
    theirs.times.last_modification_time = at(EDITED + 1);
    clear(theirs);
    write(&device.file, &edited);
    device.reconcile();
    assert_eq!(quiet(&device.saved()), (None, 0, vec![], String::new()));
}

/// The app edits again before it has loaded what Keys wrote after its first
/// edit, so its file lacks the record of that. The correction is taken.
#[test]
fn a_second_change_by_another_app_is_taken() {
    let (_, set) = plain_and_set();
    let mut device = Device::opening(&set);
    let expiring = |vault: &Vault, modified, expiry| {
        edited_elsewhere(vault, modified, |e| e.times.expiry_time = at(expiry))
    };
    let first = expiring(&set, EDITED + 1, EXPIRES + 1_000);
    write(&device.file, &first);
    device.reconcile();
    assert_eq!(quiet(&device.saved()).0, at(EXPIRES + 1_000));
    let second = expiring(&first, EDITED + 2, EXPIRES + 500);
    write(&device.file, &second);
    device.reconcile();
    assert_eq!(quiet(&device.saved()).0, at(EXPIRES + 500));
}

/// A date cleared on another device and pulled here isn't undone by an app that
/// had loaded this one's file before that, and changes something else in it.
#[test]
fn an_app_with_an_older_copy_does_not_undo_what_was_pulled() {
    let (_, vault) = plain_and_set();
    let [mut a, mut b] = [Device::opening(&vault), Device::opening(&vault)];
    let cleared = EntryUpdate {
        expires_at: Some(None),
        ..Default::default()
    };
    b.edit(&vault, cleared);
    std::thread::sleep(PAST_EARLIER_EDITS);
    let notes = EntryUpdate {
        notes: Some("of a".into()),
        ..Default::default()
    };
    a.edit(&vault, notes);
    let loaded = a.saved();
    a.engine.ingest_peer("b", &b.saved()).expect("pull");
    let soon = Utc::now().timestamp() + 60;
    let titled = edited_elsewhere(&loaded, soon, |e| e.title = "of the app".into());
    write(&a.file, &titled);
    a.reconcile();
    let saved = a.saved();
    assert_eq!(entry(&saved).title, "of the app");
    assert_eq!(quiet(&saved).0, None);
}

/// A date cleared here isn't brought back by a device that hasn't seen that,
/// though it edits the entry later. Nor does the conflict screen decide it.
#[test]
fn a_cleared_expiry_stays_cleared_through_a_clash() {
    let expiry = |expires_at| EntryUpdate {
        expires_at: Some(expires_at),
        ..username("from a")
    };
    let (_, vault) = plain_and_set();
    let [mut a, mut b] = devices_holding(&vault, expiry(None), username("from b"));
    // Already, while the username waits.
    for device in [&mut a, &mut b] {
        assert_eq!(quiet(&device.saved()).0, None);
    }
    a.edit(&vault, username("from b"));
    for _ in 0..2 {
        pull_both_ways(&mut a, &mut b);
    }
    for device in [&mut a, &mut b] {
        assert_eq!((held(device), quiet(&device.saved()).0), (0, None));
    }
}

/// A save owed for another entry doesn't cost this one what the other app set.
#[test]
fn an_unsaved_change_elsewhere_in_the_vault_loses_nothing() {
    let (plain, set) = plain_and_set();
    let mut device = Device::opening(&plain);
    device.add_entry(&plain);
    write(&device.file, &set);
    device.reconcile();
    assert_eq!(quiet(&device.saved()), quiet(&set));
}

/// Both changed the entry, so the mirror's unsaved values stand, whichever
/// was edited later.
#[test]
fn an_unsaved_change_to_the_entry_stands() {
    const OURS: i64 = EXPIRES + 1_000;
    let (plain, _) = plain_and_set();
    // Before the edit made here, and after it.
    for modified in [EDITED, Utc::now().timestamp() + 60] {
        let mut device = Device::opening(&plain);
        device.edit(
            &plain,
            EntryUpdate {
                expires_at: Some(Some(OURS * 1_000)),
                ..Default::default()
            },
        );
        let theirs = edited_elsewhere(&plain, modified, |e| {
            e.notes = "theirs".into();
            e.times.expires = true;
            e.times.expiry_time = at(EXPIRES);
        });
        write(&device.file, &theirs);
        device.reconcile();
        let saved = device.saved();
        assert_eq!(quiet(&saved).0, at(OURS), "modified at {modified}");
        assert_eq!(entry(&saved).notes, "theirs");
    }
}

/// Another device sharing the file writes its own unsaved change over what this
/// one saved, without taking the expiry. This one still has it, and its next
/// save puts it back.
#[test]
fn another_device_writing_over_a_saved_value_does_not_clear_it_here() {
    let (plain, _) = plain_and_set();
    let theirs = EntryUpdate {
        notes: Some("theirs".into()),
        ..Default::default()
    };
    let ours = EntryUpdate {
        expires_at: Some(Some(EXPIRES * 1_000)),
        ..Default::default()
    };
    let mut here = Device::opening(&plain);
    let mut there = Device::sharing(&here);
    there.edit(&plain, theirs);
    here.edit(&plain, ours);
    here.saved();
    there.reconcile();
    there.saved();
    here.reconcile();
    let saved = here.saved();
    assert_eq!(quiet(&saved).0, at(EXPIRES));
    assert_eq!(entry(&saved).notes, "theirs");
}

/// An older file put back doesn't undo what the mirror saved since.
#[test]
fn an_older_file_put_back_undoes_nothing() {
    let (plain, set) = plain_and_set();
    let mut device = Device::opening(&set);
    write(&device.file, &plain);
    device.reconcile();
    assert_eq!(quiet(&device.saved()), quiet(&set));
}

/// Another app gives the group an expiry and turns its searching off, in the
/// group's edit time as its editor does.
fn group_edited_elsewhere(vault: &Vault, modified: i64, expiry: Option<i64>) -> Vault {
    let mut out = vault.clone();
    let group = &mut out.root.groups[0];
    group.times.last_modification_time = at(modified);
    group.times.expires = expiry.is_some();
    group.times.expiry_time = expiry.and_then(at);
    group.enable_searching = Some(false);
    out
}

fn group_expiry(vault: &Vault) -> Option<DateTime<Utc>> {
    let times = &vault.root.groups[0].times;
    times.expires.then_some(times.expiry_time).flatten()
}

/// A group has no history, so between an unsaved edit here and the file's the
/// later one has all of the group's settings, the expiry with them.
#[test]
fn a_groups_settings_follow_its_later_edit() {
    const OURS: i64 = EXPIRES + 1_000;
    let (plain, _) = plain_and_set();
    let soon = Utc::now().timestamp() + 60;
    for (modified, theirs, want) in [
        (EDITED, Some(EXPIRES), OURS),
        (soon, Some(EXPIRES), EXPIRES),
    ] {
        let mut device = Device::opening(&plain);
        let update = GroupUpdate {
            name: Some("ours".into()),
            expires_at: Some(Some(OURS * 1_000)),
            ..Default::default()
        };
        device
            .engine
            .update_group(plain.root.groups[0].id.0, update)
            .expect("edit group");
        write(
            &device.file,
            &group_edited_elsewhere(&plain, modified, theirs),
        );
        device.reconcile();
        let saved = device.saved();
        assert_eq!(group_expiry(&saved), at(want), "modified at {modified}");
        let theirs_won = saved.root.groups[0].enable_searching == Some(false);
        assert_eq!(theirs_won, want == EXPIRES, "modified at {modified}");
    }
}

/// Edited in the same second, a group keeps its expiry over a copy without one,
/// and one the mirror never took is taken.
#[test]
fn an_expiry_beats_none_at_the_same_group_edit_time() {
    let (plain, _) = plain_and_set();
    let dated = group_edited_elsewhere(&plain, CREATED, Some(EXPIRES));
    for (mirror, file) in [(&plain, &dated), (&dated, &plain)] {
        let mut device = Device::opening(mirror);
        write(&device.file, file);
        device.reconcile();
        assert_eq!(group_expiry(&device.saved()), at(EXPIRES));
    }
}

/// A group's expiry before and after an edit: set, moved earlier, cleared.
const GROUP_EXPIRY_EDITS: [(Option<i64>, Option<i64>); 3] = [
    (None, Some(EXPIRES)),
    (Some(EXPIRES), Some(EXPIRES - 1_000)),
    (Some(EXPIRES), None),
];

/// Two devices share a vault file and also merge directly. A merge takes the
/// group's edit time, so it takes the expiry of that edit too: were it left
/// behind, the file would then show one edit with two expiries, and the older
/// could win on the device that changed it.
#[test]
fn a_groups_expiry_travels_with_its_edit_time() {
    let (plain, _) = plain_and_set();
    let group = plain.root.groups[0].id.0;
    let mut wrong = Vec::new();
    for (before, after) in GROUP_EXPIRY_EDITS {
        let mut a = Device::opening(&group_edited_elsewhere(&plain, CREATED, before));
        let mut b = Device::sharing(&a);
        let update = GroupUpdate {
            expires_at: Some(after.map(|secs| secs * 1_000)),
            ..Default::default()
        };
        a.engine.update_group(group, update).expect("edit group");
        let copy = a.saved();
        b.engine.ingest_peer("a", &copy).expect("pull");
        b.reconcile();
        let by_b = group_expiry(&b.saved());
        a.reconcile();
        let by_a = group_expiry(&a.saved());
        if [by_a, by_b] != [after.and_then(at); 2] {
            wrong.push(format!("{before:?} to {after:?}: a {by_a:?}, b {by_b:?}"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// A device that merged another's edit of a group's expiry, and then edits the
/// group itself before it reads their shared file, keeps that expiry.
#[test]
fn a_later_edit_keeps_the_group_expiry_it_merged() {
    let (plain, _) = plain_and_set();
    let group = plain.root.groups[0].id.0;
    let mut wrong = Vec::new();
    for (before, after) in GROUP_EXPIRY_EDITS {
        let mut a = Device::opening(&group_edited_elsewhere(&plain, CREATED, before));
        let mut b = Device::sharing(&a);
        let edited = group_edited_elsewhere(&plain, EDITED, after);
        write(&a.file, &edited);
        a.reconcile();
        b.engine.ingest_peer("a", &edited).expect("pull");
        let rename = GroupUpdate {
            name: Some("renamed".into()),
            ..Default::default()
        };
        b.engine.update_group(group, rename).expect("rename");
        b.reconcile();
        b.saved();
        a.reconcile();
        let by_a = group_expiry(&a.saved());
        if by_a != after.and_then(at) {
            wrong.push(format!("{before:?} to {after:?}: {by_a:?}"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// Two devices with a file each, which both change the one entry of the same
/// vault, `a`'s first, and then hold each other's version.
fn devices_holding(vault: &Vault, a_sets: EntryUpdate, b_sets: EntryUpdate) -> [Device; 2] {
    let [mut a, mut b] = [Device::opening(vault), Device::opening(vault)];
    a.edit(vault, a_sets);
    // Long enough for the clock to tell the two edits apart.
    std::thread::sleep(std::time::Duration::from_millis(5));
    b.edit(vault, b_sets);
    pull_both_ways(&mut a, &mut b);
    assert_eq!(
        [held(&a), held(&b)],
        [1, 1],
        "each holds the other's version"
    );
    [a, b]
}

/// Each device merges the other's saved copy, as `b` and then `a`.
fn pull_both_ways(a: &mut Device, b: &mut Device) {
    let (of_a, of_b) = (a.saved(), b.saved());
    b.engine.ingest_peer("a", &of_a).expect("pull");
    a.engine.ingest_peer("b", &of_b).expect("pull");
}

/// A count of uses that comes while the entry is held in conflict outlives the
/// choice of this device's version, on both devices.
#[test]
fn a_usage_count_that_comes_during_a_conflict_is_kept() {
    const USES: u64 = 9;
    let (vault, _) = plain_and_set();
    let [mut a, mut b] = devices_holding(&vault, username("by a"), username("by b"));
    let mut used = b.saved();
    used.root.groups[0].entries[0].times.usage_count = USES;
    write(&b.file, &used);
    b.reconcile();
    a.engine.ingest_peer("b", &b.saved()).expect("pull");

    let shown = a
        .engine
        .held_conflict_payload(&a.file, &composite(), None)
        .expect("held payload")
        .expect("a conflict is held");
    let mut ours = ConflictResolution::default();
    ours.entry_field_choices.insert(
        entry(&vault).id,
        [("UserName".to_owned(), ConflictSide::Local)].into(),
    );
    a.engine
        .apply_conflict_resolution(shown.id, &ours)
        .expect("resolve");
    b.engine.ingest_peer("a", &a.saved()).expect("pull");
    for device in [&mut a, &mut b] {
        let saved = device.saved();
        assert_eq!(entry(&saved).username, "by a");
        assert_eq!(entry(&saved).times.usage_count, USES);
    }
}

fn held(device: &Device) -> usize {
    let held = device.engine.entries_with_parked_conflict().expect("held");
    held.len()
}

fn username(name: &str) -> EntryUpdate {
    EntryUpdate {
        username: Some(name.into()),
        ..Default::default()
    }
}

/// A custom icon picked again is a choice as any value put back is, though a
/// version's identity leaves the icon out: it stands on both devices, and
/// neither asks again.
#[test]
fn a_custom_icon_put_back_stands_on_both_devices() {
    let (mut vault, _) = plain_and_set();
    vault.root.groups[0].entries[0].custom_icon_uuid = Some(ICON);
    let pick = |icon| EntryUpdate {
        icon: Some(IconRef::Custom(icon)),
        ..Default::default()
    };
    let [mut a, mut b] = [Device::opening(&vault), Device::opening(&vault)];
    for (device, png) in [(&mut a, b"of a"), (&mut b, b"of b")] {
        let icon = device.engine.add_custom_icon(png).expect("add icon");
        device.edit(&vault, pick(icon.parse().expect("an icon's id")));
        // Two icons picked in one second make one version, icons apart.
        std::thread::sleep(std::time::Duration::from_millis(1_100));
    }
    pull_both_ways(&mut a, &mut b);
    assert_eq!(
        [held(&a), held(&b)],
        [1, 1],
        "each holds the other's version"
    );
    a.edit(&vault, pick(ICON));
    for _ in 0..2 {
        pull_both_ways(&mut a, &mut b);
    }
    for device in [&mut a, &mut b] {
        assert_eq!(held(device), 0, "nothing is asked again");
        assert_eq!(entry(&device.saved()).custom_icon_uuid, Some(ICON));
    }
}

/// Longer than the seconds a few edits made at once are spread over: each is
/// dated a second past the one before.
const PAST_EARLIER_EDITS: std::time::Duration = std::time::Duration::from_secs(5);

/// A title changed and put back before `b` gave it another was no answer to
/// `b`'s, and `b`'s is the later. Putting the username back leaves it be.
#[test]
fn a_value_put_back_before_a_later_choice_does_not_undo_it() {
    let (vault, _) = plain_and_set();
    let titled = |title: &str| EntryUpdate {
        title: Some(title.into()),
        ..Default::default()
    };
    let [mut a, mut b] = [Device::opening(&vault), Device::opening(&vault)];
    for update in [titled("passing"), titled(""), username("from a")] {
        a.edit(&vault, update);
    }
    std::thread::sleep(PAST_EARLIER_EDITS);
    b.edit(&vault, titled("of b"));
    b.edit(&vault, username("from b"));
    pull_both_ways(&mut a, &mut b);
    assert_eq!(
        [held(&a), held(&b)],
        [1, 1],
        "each holds the other's version"
    );
    std::thread::sleep(PAST_EARLIER_EDITS);
    a.edit(&vault, username(""));
    for _ in 0..2 {
        pull_both_ways(&mut a, &mut b);
    }
    for device in [&mut a, &mut b] {
        assert_eq!(held(device), 0);
        let saved = device.saved();
        let got = entry(&saved);
        assert_eq!((got.title.as_str(), got.username.as_str()), ("of b", ""));
    }
}

/// A list of resolutions this client can't read, a newer one's say, stops no
/// merge: the value put back stands on both devices by the entry's history,
/// and the list is left as it is.
#[test]
fn a_value_put_back_stands_though_the_resolutions_cant_be_read() {
    const LIST: &str = "keys.conflict_resolutions.v1";
    const FROM_A_NEWER_CLIENT: &str = r#"[{"kind":"not known here"}]"#;
    let (mut vault, _) = plain_and_set();
    vault.meta.custom_data.push(CustomDataItem::new(
        LIST.into(),
        FROM_A_NEWER_CLIENT.into(),
        at(CREATED),
    ));
    let [mut a, mut b] = devices_holding(&vault, username("from a"), username("from b"));
    a.edit(&vault, username(""));
    for _ in 0..2 {
        pull_both_ways(&mut a, &mut b);
    }
    for device in [&mut a, &mut b] {
        assert_eq!(held(device), 0, "nothing is asked again");
        let saved = device.saved();
        assert_eq!(entry(&saved).username, "");
        let list = saved.meta.custom_data.iter().find(|item| item.key == LIST);
        assert_eq!(list.expect("the list").value, FROM_A_NEWER_CLIENT);
    }
}

/// With two fields clashing, one put back waits for the other. What `b` edits
/// elsewhere in the entry meanwhile is no later choice of that field.
#[test]
fn a_value_put_back_outlasts_a_later_edit_of_another_field() {
    let (vault, _) = plain_and_set();
    let both = |value: &str| EntryUpdate {
        password: Some(value.to_owned().into()),
        ..username(value)
    };
    let [mut a, mut b] = devices_holding(&vault, both("from a"), both("from b"));
    std::thread::sleep(PAST_EARLIER_EDITS);
    a.edit(&vault, username(""));
    std::thread::sleep(PAST_EARLIER_EDITS);
    let notes = EntryUpdate {
        notes: Some("of b".into()),
        ..Default::default()
    };
    b.edit(&vault, notes);
    pull_both_ways(&mut a, &mut b);
    assert_eq!(held(&a), 1, "the password still clashes");
    std::thread::sleep(PAST_EARLIER_EDITS);
    let password = EntryUpdate {
        password: Some(String::new().into()),
        ..Default::default()
    };
    a.edit(&vault, password);
    for _ in 0..2 {
        pull_both_ways(&mut a, &mut b);
    }
    for device in [&mut a, &mut b] {
        assert_eq!(held(device), 0);
        let saved = device.saved();
        let got = entry(&saved);
        assert_eq!((got.username.as_str(), got.notes.as_str()), ("", "of b"));
    }
}

/// An expiry and a built-in icon clash with nothing. Set in the version held,
/// and never touched here, they come over at once: both devices have them
/// once the clash is over, whether `a` puts its value back or types `b`'s.
#[test]
fn settings_only_the_held_version_changed_reach_both_devices() {
    let (vault, _) = plain_and_set();
    let mut wrong = Vec::new();
    for title in [None, Some("titled by b")] {
        for typed in ["", "from b"] {
            let of_b = EntryUpdate {
                title: title.map(str::to_owned),
                expires_at: Some(Some(EXPIRES * 1_000)),
                icon: Some(IconRef::Builtin(42)),
                ..username("from b")
            };
            let [mut a, mut b] = devices_holding(&vault, username("from a"), of_b);
            a.edit(&vault, username(typed));
            for _ in 0..2 {
                pull_both_ways(&mut a, &mut b);
            }
            for (name, device) in [("a", &mut a), ("b", &mut b)] {
                let saved = device.saved();
                let got = entry(&saved);
                let settings = (got.times.expires, got.times.expiry_time, got.icon_id);
                if held(device) != 0
                    || got.username != typed
                    || got.title != title.unwrap_or_default()
                    || settings != (true, at(EXPIRES), 42)
                {
                    wrong.push(format!("{title:?}, {typed:?} typed, {name}: {got:?}"));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// Where both set one, the later change stands on both, though the clash on the
/// username is settled the other way.
#[test]
fn the_later_of_two_expiries_stands_through_a_clash() {
    const OURS: i64 = EXPIRES + 1_000;
    let (vault, _) = plain_and_set();
    let ours = |name| EntryUpdate {
        expires_at: Some(Some(OURS * 1_000)),
        ..username(name)
    };
    let of_b = || EntryUpdate {
        expires_at: Some(Some(EXPIRES * 1_000)),
        ..username("from b")
    };
    for (first, then, want) in [
        (username("from a"), ours(""), OURS),
        (ours("from a"), username(""), EXPIRES),
    ] {
        let [mut a, mut b] = devices_holding(&vault, first, of_b());
        a.edit(&vault, then);
        for _ in 0..2 {
            pull_both_ways(&mut a, &mut b);
        }
        for device in [&mut a, &mut b] {
            assert_eq!(entry(&device.saved()).times.expiry_time, at(want));
        }
        assert_eq!(held(&a) + held(&b), 0);
    }
}

/// An expiry set before the clash, on either device, is on both once it is
/// over, and so is an icon one of them changed in it.
#[test]
fn an_expiry_set_before_a_clash_outlasts_it() {
    let (vault, _) = plain_and_set();
    let expiry = || EntryUpdate {
        expires_at: Some(Some(EXPIRES * 1_000)),
        ..Default::default()
    };
    let mut wrong = Vec::new();
    for set_on_a in [true, false] {
        for typed in ["", "from b"] {
            let [mut a, mut b] = [Device::opening(&vault), Device::opening(&vault)];
            let setter = if set_on_a { &mut a } else { &mut b };
            setter.edit(&vault, expiry());
            pull_both_ways(&mut a, &mut b);
            a.edit(&vault, username("from a"));
            let of_b = EntryUpdate {
                icon: Some(IconRef::Builtin(42)),
                ..username("from b")
            };
            b.edit(&vault, of_b);
            pull_both_ways(&mut a, &mut b);
            assert_eq!(
                [held(&a), held(&b)],
                [1, 1],
                "each holds the other's version"
            );
            a.edit(&vault, username(typed));
            for _ in 0..2 {
                pull_both_ways(&mut a, &mut b);
            }
            let settings = |device: &mut Device| {
                let saved = device.saved();
                (entry(&saved).times.expiry_time, entry(&saved).icon_id)
            };
            let got = [settings(&mut a), settings(&mut b)];
            let want = (at(EXPIRES), 42);
            if got != [want; 2] {
                wrong.push(format!("set on a: {set_on_a}, {typed:?}: {got:?}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// Copies whose groups differ only in the expiry haven't converged: a file
/// without the mirror's is written again.
#[test]
fn a_file_missing_only_a_groups_later_expiry_is_written_again() {
    let (plain, _) = plain_and_set();
    for (theirs, ours) in GROUP_EXPIRY_EDITS {
        let mut device = Device::opening(&group_edited_elsewhere(&plain, EDITED, ours));
        write(
            &device.file,
            &group_edited_elsewhere(&plain, CREATED, theirs),
        );
        let result = device
            .engine
            .reconcile_with_disk_park_conflicts(&device.file, &composite(), Utc::now())
            .expect("reconcile");
        assert!(
            matches!(
                result,
                ParkConflictsResult::Applied {
                    needs_write_back: true,
                    ..
                }
            ),
            "{theirs:?}, ours {ours:?}: {result:?}"
        );
    }
}

/// Taking the file's values leaves nothing to take the next time.
#[test]
fn a_file_read_twice_changes_nothing_the_second_time() {
    let (plain, set) = plain_and_set();
    let mut device = Device::opening(&plain);
    write(&device.file, &set);
    device.reconcile();
    device.saved();
    let owed = device.engine.persistence_state().expect("state");
    device.reconcile();
    assert_eq!(device.engine.persistence_state().expect("state"), owed);
}

fn entry_mut(vault: &mut Vault) -> &mut Entry {
    &mut vault.root.groups[0].entries[0]
}
