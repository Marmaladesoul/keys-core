//! Integration tests for [`Engine::delete_history_version`].

use std::sync::{Arc, Mutex};

use keepass_core::CompositeKey;
use keepass_core::kdbx::{Kdbx, Unlocked};
use keepass_core::model::{Attachment, Binary, CustomDataItem, HistoryPolicy, NewEntry};
use keepass_core::protector::{FieldProtector, ProtectorError, SessionKey};
use keepass_merge::TOMBSTONE_CUSTOM_DATA_KEY;
use keys_engine::{
    ChangeEvent, DataChangeObserver, DbKey, Engine, EngineError, HistoricEntry, HistoryVersionId,
    IconRef, KeyProvider, KeyProviderError,
};
use uuid::Uuid;

// ── test wiring (same shape as tests/history.rs) ──────────────────────

#[derive(Debug)]
struct FixedKey([u8; 32]);

impl KeyProvider for FixedKey {
    fn acquire_db_key(&self) -> Result<DbKey, KeyProviderError> {
        Ok(DbKey::from_bytes(self.0))
    }
}

#[derive(Debug, Clone)]
struct FixedProtector([u8; 32]);

impl FieldProtector for FixedProtector {
    fn acquire_session_key(&self) -> Result<SessionKey, ProtectorError> {
        Ok(SessionKey::from_bytes(self.0))
    }
}

const SESSION_KEY_BYTES: [u8; 32] = [0x6c; 32];
const DB_KEY_BYTES: [u8; 32] = [0x42; 32];

fn protector() -> Arc<dyn FieldProtector> {
    Arc::new(FixedProtector(SESSION_KEY_BYTES))
}

fn fresh_kdbx() -> Kdbx<Unlocked> {
    let composite = CompositeKey::from_password(b"pw");
    Kdbx::create_empty_v4_with_protector(&composite, "test", Some(protector())).expect("create")
}

fn open_engine(path: &std::path::Path) -> Engine {
    Engine::open(path, &FixedKey(DB_KEY_BYTES), protector(), None).expect("open engine")
}

#[derive(Default, Debug)]
struct CaptureObserver {
    events: Mutex<Vec<ChangeEvent>>,
}

impl CaptureObserver {
    fn snapshot(&self) -> Vec<ChangeEvent> {
        self.events.lock().unwrap().clone()
    }
}

impl DataChangeObserver for CaptureObserver {
    fn on_event(&self, event: ChangeEvent) {
        self.events.lock().unwrap().push(event);
    }
}

/// Build an engine pre-populated with one entry carrying three history
/// snapshots (`v0`, `v1`, `v2`; live row is `v3`). Returns
/// `(engine, entry_uuid, tempdir)`.
fn engine_with_history() -> (Engine, Uuid, tempfile::TempDir) {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("keys.db");
    let mut kdbx = fresh_kdbx();
    let root = kdbx.vault().root.id;
    let id = kdbx.add_entry(root, NewEntry::new("v0")).expect("add");
    for label in ["v1", "v2", "v3"] {
        let owned = label.to_owned();
        kdbx.edit_entry(id, HistoryPolicy::Snapshot, |e| {
            e.set_title(&owned);
        })
        .expect("edit");
    }
    let mut engine = open_engine(&path);
    engine.ingest_from_kdbx(&kdbx).expect("ingest");
    (engine, id.0, dir)
}

// ── tests ──────────────────────────────────────────────────────────────

/// The identity of the version at `index` in the entry's history now.
fn version(engine: &Engine, entry: Uuid, index: usize) -> HistoryVersionId {
    engine.history(entry).expect("history")[index].id.clone()
}

/// An identity no version has.
fn no_version() -> HistoryVersionId {
    HistoryVersionId::from(String::from("no such version"))
}

#[test]
fn delete_history_version_removes_only_named_snapshot() {
    let (mut engine, id, _dir) = engine_with_history();

    // Sanity: three snapshots, live entry is `v3`.
    let before = engine.history(id).expect("history");
    assert_eq!(before.len(), 3);
    assert_eq!(before[0].title, "v0");
    assert_eq!(before[1].title, "v1");
    assert_eq!(before[2].title, "v2");
    let live_before = engine.entry(id).expect("entry").expect("present");
    assert_eq!(live_before.title, "v3");
    let modified_before = live_before.modified_at;

    engine
        .delete_history_version(id, &version(&engine, id, 1))
        .expect("delete");

    let after = engine.history(id).expect("history");
    assert_eq!(after.len(), 2);
    // Surviving snapshots renumber to a dense 0..N: `v0` stays at 0,
    // `v2` shifts down from 2 to 1.
    assert_eq!(after[0].history_index, 0);
    assert_eq!(after[0].title, "v0");
    assert_eq!(after[1].history_index, 1);
    assert_eq!(after[1].title, "v2");

    // Live entry is untouched — title and modified_at both unchanged.
    let live_after = engine.entry(id).expect("entry").expect("present");
    assert_eq!(live_after.title, "v3");
    assert_eq!(
        live_after.modified_at, modified_before,
        "deleting a history snapshot must not bump entry.modified_at",
    );
}

#[test]
fn delete_history_version_emits_entries_updated() {
    let (mut engine, id, _dir) = engine_with_history();
    let observer = Arc::new(CaptureObserver::default());
    engine.set_observer(observer.clone());

    engine
        .delete_history_version(id, &version(&engine, id, 0))
        .expect("delete");

    let events = observer.snapshot();
    assert_eq!(
        events.len(),
        1,
        "expected exactly one event, got {events:?}"
    );
    match &events[0] {
        ChangeEvent::EntriesUpdated(v) => assert_eq!(v, &vec![id]),
        other => panic!("expected EntriesUpdated([{id}]), got {other:?}"),
    }
}

#[test]
fn delete_history_version_unknown_entry_returns_not_found_entry() {
    let (mut engine, _id, _dir) = engine_with_history();
    let err = engine
        .delete_history_version(Uuid::new_v4(), &no_version())
        .expect_err("missing entry should error");
    match err {
        EngineError::NotFound { entity } => assert_eq!(entity, "entry"),
        other => panic!("expected NotFound {{ entity: \"entry\" }}, got {other:?}"),
    }
}

#[test]
fn a_listed_version_is_the_same_one_after_the_list_moves() {
    // The list can move between a caller reading it and acting on it. The
    // id still names the version the caller saw, or nothing at all: never
    // whichever version now sits where that one did.
    let (mut engine, id, _dir) = engine_with_history();
    let listed = engine.history(id).expect("history");
    let [v0, v1, v2] = &listed[..] else {
        panic!("three versions, got {listed:?}");
    };

    engine
        .delete_history_version(id, &v0.id)
        .expect("delete v0");
    engine
        .delete_history_version(id, &v1.id)
        .expect("delete v1");
    let left = engine.history(id).expect("history");
    assert_eq!(left.len(), 1);
    assert_eq!((left[0].title.as_str(), &left[0].id), ("v2", &v2.id));

    let observer = Arc::new(CaptureObserver::default());
    engine.set_observer(observer.clone());
    for gone in [&v0.id, &v1.id, &no_version()] {
        let err = engine
            .delete_history_version(id, gone)
            .expect_err("no such version");
        assert!(
            matches!(err, EngineError::HistoryVersionGone),
            "got {err:?}"
        );
    }
    assert_eq!(
        engine.history(id).expect("history"),
        left,
        "nothing changed"
    );
    assert!(observer.snapshot().is_empty(), "nothing is announced");
}

#[test]
fn largest_attachments_names_identical_versions_once() {
    let mut kdbx = fresh_kdbx();
    let root = kdbx.vault().root.id;
    let id = kdbx.add_entry(root, NewEntry::new("v0")).expect("add");
    kdbx.edit_entry(id, HistoryPolicy::Snapshot, |e| {
        e.set_title("v1");
    })
    .expect("edit");
    let mut vault = kdbx.vault().clone();
    vault.binaries.push(Binary::new(b"scan".to_vec(), false));
    let history = &mut vault.root.entries[0].history;
    history[0].attachments.push(Attachment::new("scan.png", 0));
    let twin = history[0].clone();
    history.push(twin);
    kdbx.replace_vault(vault);

    let dir = tempfile::tempdir().expect("tempdir");
    let mut engine = open_engine(&dir.path().join("keys.db"));
    engine.ingest_from_kdbx(&kdbx).expect("ingest");
    assert_eq!(engine.history(id.0).expect("history").len(), 2);

    let largest = engine.largest_attachments(1).expect("list");
    let [version] = &largest[0].holders[0].versions[..] else {
        panic!("one identity, got {largest:?}");
    };
    engine
        .delete_history_version(id.0, version)
        .expect("delete");
    assert_eq!(engine.largest_attachments(1).expect("list").len(), 0);
}

#[test]
fn identical_versions_share_an_id_and_go_together() {
    // Same content, same second: one tombstone covers both on every other
    // copy, so deleting one here deletes both here too. What isn't content
    // (the icon) may differ, and a restore takes the newer's.
    const OLDER_ICON: u32 = 11;
    const NEWER_ICON: u32 = 22;
    let mut kdbx = fresh_kdbx();
    let root = kdbx.vault().root.id;
    let id = kdbx.add_entry(root, NewEntry::new("v0")).expect("add");
    for title in ["v1", "v2"] {
        kdbx.edit_entry(id, HistoryPolicy::Snapshot, |e| {
            e.set_title(title);
        })
        .expect("edit");
    }
    let mut vault = kdbx.vault().clone();
    let history = &mut vault.root.entries[0].history;
    history[0].icon_id = OLDER_ICON;
    let mut twin = history[0].clone();
    twin.icon_id = NEWER_ICON;
    history.insert(1, twin);
    kdbx.replace_vault(vault);

    let open = |dir: &tempfile::TempDir| {
        let mut engine = open_engine(&dir.path().join("keys.db"));
        engine.ingest_from_kdbx(&kdbx).expect("ingest");
        engine
    };
    let (dir_a, dir_b) = (
        tempfile::tempdir().expect("tempdir"),
        tempfile::tempdir().expect("tempdir"),
    );

    let mut engine = open(&dir_a);
    let listed = engine.history(id.0).expect("history");
    let titles = |h: &[HistoricEntry]| h.iter().map(|v| v.title.clone()).collect::<Vec<_>>();
    assert_eq!(titles(&listed), ["v0", "v0", "v1"]);
    assert_eq!(listed[0].id, listed[1].id);
    assert_ne!(listed[0].id, listed[2].id);
    engine
        .delete_history_version(id.0, &listed[0].id)
        .expect("delete");
    let left = engine.history(id.0).expect("history");
    assert_eq!(titles(&left), ["v1"]);
    assert_eq!(left[0].history_index, 0);

    let mut engine = open(&dir_b);
    engine
        .restore_history_version(id.0, &listed[0].id)
        .expect("restore");
    let entry = engine.entry(id.0).expect("entry").expect("present");
    assert_eq!(entry.title, "v0");
    assert_eq!(entry.icon, IconRef::Builtin(NEWER_ICON));
}

#[test]
fn a_version_keeps_its_id_through_the_vault_file() {
    // The file keeps whole seconds and normalises line endings; the mirror
    // holds milliseconds and the text as typed. Both must give one id, or
    // saving and reading back would strand every id a caller holds.
    const EDITED_AT_MS: i64 = 1_700_000_000_123;
    let dir = tempfile::tempdir().expect("tempdir");
    let mut kdbx = fresh_kdbx();
    let root = kdbx.vault().root.id;
    let id = kdbx.add_entry(root, NewEntry::new("v0")).expect("add");
    let mut vault = kdbx.vault().clone();
    let entry = &mut vault.root.entries[0];
    entry.notes = "one\r\ntwo".to_owned();
    entry.times.last_modification_time = chrono::DateTime::from_timestamp_millis(EDITED_AT_MS);
    kdbx.replace_vault(vault);
    kdbx.edit_entry(id, HistoryPolicy::Snapshot, |e| {
        e.set_title("v1");
    })
    .expect("edit");

    let mut engine = open_engine(&dir.path().join("a.db"));
    engine.ingest_from_kdbx(&kdbx).expect("ingest");
    let before = engine.history(id.0).expect("history");
    assert_eq!(before[0].modified_at, EDITED_AT_MS, "the mirror keeps ms");

    let file = dir.path().join("vault.kdbx");
    engine.save_to_kdbx(&file, &mut kdbx, None).expect("save");
    let reopened = Kdbx::open(&file)
        .expect("open")
        .read_header()
        .expect("header")
        .unlock_with_protector(&CompositeKey::from_password(b"pw"), Some(protector()))
        .expect("unlock");
    let mut fresh = open_engine(&dir.path().join("b.db"));
    fresh.ingest_from_kdbx(&reopened).expect("ingest");
    let after = fresh.history(id.0).expect("history");
    assert_ne!(after[0].modified_at, EDITED_AT_MS, "the file doesn't");
    assert_eq!(after[0].id, before[0].id);
}

#[test]
fn delete_history_version_refuses_an_unreadable_tombstone_list() {
    // Without a tombstone the deletion would come back from any other copy,
    // and rewriting a list that can't be read would drop what it records. So
    // the delete is refused, and nothing changes.
    const UNREADABLE: &str = "not a tombstone list";
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("keys.db");
    let mut kdbx = fresh_kdbx();
    let root = kdbx.vault().root.id;
    let id = kdbx.add_entry(root, NewEntry::new("v0")).expect("add");
    kdbx.edit_entry(id, HistoryPolicy::Snapshot, |e| {
        e.set_title("v1");
    })
    .expect("edit");
    let mut vault = kdbx.vault().clone();
    vault.root.entries[0].custom_data.push(CustomDataItem::new(
        TOMBSTONE_CUSTOM_DATA_KEY.to_owned(),
        UNREADABLE.to_owned(),
        None,
    ));
    kdbx.replace_vault(vault);
    let mut engine = open_engine(&path);
    engine.ingest_from_kdbx(&kdbx).expect("ingest");
    let observer = Arc::new(CaptureObserver::default());
    engine.set_observer(observer.clone());

    let err = engine
        .delete_history_version(id.0, &version(&engine, id.0, 0))
        .expect_err("an unreadable tombstone list must refuse the delete");
    assert!(
        matches!(err, EngineError::HistoryTombstonesUnreadable),
        "got {err:?}"
    );

    assert_eq!(
        engine.history(id.0).expect("history").len(),
        1,
        "the version stays"
    );
    let entry = engine.entry(id.0).expect("entry").expect("present");
    let stored: Vec<&str> = entry
        .custom_data
        .iter()
        .filter(|c| c.key == TOMBSTONE_CUSTOM_DATA_KEY)
        .map(|c| c.value.as_str())
        .collect();
    assert_eq!(stored, [UNREADABLE], "the list is left as it was");
    assert!(observer.snapshot().is_empty(), "nothing is announced");
}

#[test]
fn delete_history_version_last_snapshot_leaves_empty_history() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("keys.db");
    let mut kdbx = fresh_kdbx();
    let root = kdbx.vault().root.id;
    let id = kdbx.add_entry(root, NewEntry::new("v0")).expect("add");
    kdbx.edit_entry(id, HistoryPolicy::Snapshot, |e| {
        e.set_title("v1");
    })
    .expect("edit");
    let mut engine = open_engine(&path);
    engine.ingest_from_kdbx(&kdbx).expect("ingest");

    assert_eq!(engine.history(id.0).expect("history").len(), 1);
    engine
        .delete_history_version(id.0, &version(&engine, id.0, 0))
        .expect("delete");
    let got = engine.history(id.0).expect("history");
    assert!(got.is_empty(), "got {got:?}");
}
