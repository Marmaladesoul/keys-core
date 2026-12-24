//! Integration tests for the Phase 4.1 mutation API.

use std::sync::Arc;

use keepass_core::CompositeKey;
use keepass_core::kdbx::{Kdbx, Unlocked};
use keepass_core::protector::{FieldProtector, ProtectorError, SessionKey};
use keys_engine::{
    DbKey, Engine, EngineError, EntryRevision, EntrySave, EntryUpdate, GroupDiscardFate,
    GroupDiscardPlan, GroupRestore, GroupRestorePlacement, GroupUpdate, IconRef, KeyProvider,
    KeyProviderError, NewCustomField, NewEntryFields, NewGroupFields, Pagination, PermanentDelete,
    RecycleBinFilter, SearchScope,
};
use rusqlite::{Connection, params};
use secrecy::{ExposeSecret as _, SecretString};
use uuid::Uuid;

/// Saves `save` from the entry's current revision: a caller that has just
/// read the entry, which is what these tests mean by a save.
trait SaveFromCurrent {
    fn save_from_current(&mut self, uuid: Uuid, save: EntrySave) -> Result<(), EngineError>;
}

impl SaveFromCurrent for Engine {
    fn save_from_current(&mut self, uuid: Uuid, save: EntrySave) -> Result<(), EngineError> {
        let base_revision = self.entry_revision(uuid)?;
        self.save_entry(
            uuid,
            EntrySave {
                base_revision,
                ..save
            },
        )
    }
}

/// A revision no entry has: replaced by [`SaveFromCurrent`].
const UNREAD: EntryRevision = EntryRevision([0; 32]);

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

const SESSION_KEY_BYTES: [u8; 32] = [0x9c; 32];
const DB_KEY_BYTES: [u8; 32] = [0x42; 32];

fn protector() -> Arc<dyn FieldProtector> {
    Arc::new(FixedProtector(SESSION_KEY_BYTES))
}

fn fresh_kdbx(protector: Arc<dyn FieldProtector>) -> Kdbx<Unlocked> {
    let composite = CompositeKey::from_password(b"pw");
    Kdbx::create_empty_v4_with_protector(&composite, "test", Some(protector)).expect("create")
}

/// Build an engine with a fresh empty vault ingested. Returns
/// `(engine, root_group_uuid, tempdir)`. `TempDir` is kept alive so
/// the database file isn't deleted out from under the engine.
fn engine_with_empty_vault() -> (Engine, Uuid, tempfile::TempDir) {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("keys.db");
    let kdbx = fresh_kdbx(protector());
    let root_uuid = kdbx.vault().root.id.0;
    let mut engine = Engine::open(&path, &FixedKey(DB_KEY_BYTES), protector(), None).expect("open");
    engine.ingest_from_kdbx(&kdbx).expect("ingest");
    (engine, root_uuid, dir)
}

/// An engine with `kdbx` ingested as it is.
fn engine_with(kdbx: &Kdbx<Unlocked>) -> (Engine, tempfile::TempDir) {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut engine = Engine::open(
        &dir.path().join("keys.db"),
        &FixedKey(DB_KEY_BYTES),
        protector(),
        None,
    )
    .expect("open");
    engine.ingest_from_kdbx(kdbx).expect("ingest");
    (engine, dir)
}

/// Trivial [`NewEntryFields`] for tests that don't care about most fields.
fn new_entry(title: &str, password: &str) -> NewEntryFields {
    NewEntryFields {
        title: title.into(),
        username: String::new(),
        url: String::new(),
        notes: String::new(),
        password: SecretString::from(password),
        icon: IconRef::Builtin(0),
        custom_fields: Vec::new(),
        tags: Vec::new(),
    }
}

fn raw_open(path: &std::path::Path) -> Connection {
    let conn = Connection::open(path).expect("raw open");
    let mut hex = String::with_capacity(64);
    for b in &DB_KEY_BYTES {
        use std::fmt::Write as _;
        write!(&mut hex, "{b:02x}").expect("hex");
    }
    conn.execute_batch(&format!("PRAGMA key = \"x'{hex}'\""))
        .expect("apply key");
    conn
}

// ── create_entry ───────────────────────────────────────────────────────

#[test]
fn create_entry_inserts_row_with_derived_columns() {
    let (mut engine, root, _dir) = engine_with_empty_vault();
    let mut fields = new_entry("acme", "Tr0ub4dor&3");
    fields.url = "https://Login.Example.COM/path".into();
    fields.username = "alice".into();
    let uuid = engine.create_entry(root, fields).expect("create");
    let entry = engine.entry(uuid).expect("entry").expect("found");
    assert_eq!(entry.title, "acme");
    assert_eq!(entry.username, "alice");
    assert_eq!(entry.url_host, "login.example.com");
    assert!(entry.password_strength_bucket.is_some());
    assert!(entry.password_entropy.is_some_and(|e| e > 0.0));
    assert!(!entry.is_recycled);
}

#[test]
fn create_entry_unknown_group_returns_not_found() {
    let (mut engine, _root, _dir) = engine_with_empty_vault();
    let err = engine
        .create_entry(Uuid::new_v4(), new_entry("x", "p"))
        .unwrap_err();
    assert!(matches!(
        err,
        keys_engine::EngineError::NotFound { entity: "group" }
    ));
}

#[test]
fn create_entry_persists_protected_password_blob() {
    let (mut engine, root, dir) = engine_with_empty_vault();
    let uuid = engine
        .create_entry(root, new_entry("acme", "secret123"))
        .expect("create");
    let path = dir.path().join("keys.db");
    engine.close().expect("close");
    let raw = raw_open(&path);
    let n: i64 = raw
        .query_row(
            "SELECT COUNT(*) FROM entry_protected WHERE entry_uuid = ?1 AND field_name = 'Password'",
            params![uuid.to_string()],
            |r| r.get(0),
        )
        .expect("count");
    assert_eq!(n, 1);
}

#[test]
fn create_entry_with_custom_fields_and_tags() {
    let (mut engine, root, _dir) = engine_with_empty_vault();
    let mut fields = new_entry("acme", "pw");
    fields.custom_fields = vec![
        NewCustomField {
            name: "Token".into(),
            value: SecretString::from("abc"),
            protected: true,
        },
        NewCustomField {
            name: "Website".into(),
            value: SecretString::from("example.com"),
            protected: false,
        },
    ];
    fields.tags = vec!["work".into(), "work".into(), "  ".into(), "team".into()];
    let uuid = engine.create_entry(root, fields).expect("create");
    let entry = engine.entry(uuid).expect("entry").expect("found");
    let names: Vec<&str> = entry
        .custom_fields
        .iter()
        .map(|c| c.name.as_str())
        .collect();
    assert_eq!(names, vec!["Token", "Website"]);
    let mut tags = entry.tags.clone();
    tags.sort();
    assert_eq!(tags, vec!["team".to_owned(), "work".to_owned()]);
}

#[test]
fn create_then_list_returns_new_entry() {
    let (mut engine, root, _dir) = engine_with_empty_vault();
    let uuid = engine
        .create_entry(root, new_entry("acme", "pw"))
        .expect("create");
    let summaries = engine
        .list_entries(Some(root), Pagination::all())
        .expect("list");
    assert!(summaries.iter().any(|s| s.uuid == uuid));
}

// ── update_entry ───────────────────────────────────────────────────────

#[test]
fn update_entry_changes_fields_and_refreshes_modified() {
    let (mut engine, root, _dir) = engine_with_empty_vault();
    let uuid = engine
        .create_entry(root, new_entry("old", "pw"))
        .expect("create");
    let before = engine.entry(uuid).unwrap().unwrap().modified_at;
    // Sleep 2 ms to make modified_at change visibly.
    std::thread::sleep(std::time::Duration::from_millis(2));
    engine
        .update_entry(
            uuid,
            EntryUpdate {
                title: Some("new".into()),
                url: Some("https://NEW.Example.com/".into()),
                ..Default::default()
            },
        )
        .expect("update");
    let entry = engine.entry(uuid).unwrap().unwrap();
    assert_eq!(entry.title, "new");
    assert_eq!(entry.url_host, "new.example.com");
    assert!(entry.modified_at >= before);
}

#[test]
fn update_entry_password_refreshes_derived_columns() {
    let (mut engine, root, _dir) = engine_with_empty_vault();
    let uuid = engine
        .create_entry(root, new_entry("x", "a"))
        .expect("create");
    let weak = engine.entry(uuid).unwrap().unwrap();
    let weak_entropy = weak.password_entropy.unwrap_or(0.0);
    engine
        .update_entry(
            uuid,
            EntryUpdate {
                password: Some(SecretString::from("8&hG2!q%LpZx#7eMb")),
                ..Default::default()
            },
        )
        .expect("update");
    let strong = engine.entry(uuid).unwrap().unwrap();
    let strong_entropy = strong.password_entropy.unwrap_or(0.0);
    assert!(strong_entropy > weak_entropy);
    // Reveal the new password.
    let revealed = engine.reveal_password(uuid).expect("reveal");
    assert_eq!(revealed.expose_secret(), "8&hG2!q%LpZx#7eMb");
}

#[test]
fn update_entry_unknown_returns_not_found() {
    let (mut engine, _root, _dir) = engine_with_empty_vault();
    let err = engine
        .update_entry(Uuid::new_v4(), EntryUpdate::default())
        .unwrap_err();
    assert!(matches!(
        err,
        keys_engine::EngineError::NotFound { entity: "entry" }
    ));
}

// ── recycle / restore ──────────────────────────────────────────────────

#[test]
fn recycle_then_restore_round_trip() {
    let (mut engine, root, _dir) = engine_with_empty_vault();
    // The soft-delete path needs a bin group to move into. Without a bin a
    // "recycle" is a permanent delete (see
    // `recycle_entry_without_bin_hard_deletes_and_tombstones`).
    let bin = engine
        .create_group(
            root,
            NewGroupFields {
                name: "Recycle Bin".into(),
                notes: String::new(),
                icon: IconRef::Builtin(43),
            },
        )
        .expect("create bin");
    engine.set_recycle_bin(true, Some(bin)).expect("set bin");
    let uuid = engine
        .create_entry(root, new_entry("x", "p"))
        .expect("create");
    engine
        .recycle_entry(uuid, PermanentDelete::Allow)
        .expect("recycle");
    assert!(engine.entry(uuid).unwrap().unwrap().is_recycled);
    engine.restore_entry(uuid).expect("restore");
    assert!(!engine.entry(uuid).unwrap().unwrap().is_recycled);
}

/// Mutation and relocation are orthogonal: the editor's save funnel
/// (`save_entry`) and attachment add (`attach_file`) on a recycled entry
/// apply in place, leaving it in the bin with its recorded origin intact
/// — in the mirror AND across a KDBX write + reopen into a fresh engine.
/// Only `restore_entry` relocates.
#[test]
fn edits_to_a_recycled_entry_apply_in_place_in_the_bin() {
    let dir = tempfile::tempdir().expect("tempdir");
    let kdbx_path = dir.path().join("vault.kdbx");
    let mut kdbx = fresh_kdbx(protector());
    let root = kdbx.vault().root.id.0;
    let mut engine = Engine::open(
        &dir.path().join("keys.db"),
        &FixedKey(DB_KEY_BYTES),
        protector(),
        None,
    )
    .expect("open");
    engine.ingest_from_kdbx(&kdbx).expect("ingest");
    let group = |name: &str| NewGroupFields {
        name: name.into(),
        notes: String::new(),
        icon: IconRef::Builtin(0),
    };
    let bin = engine
        .create_group(root, group("Recycle Bin"))
        .expect("bin");
    engine.set_recycle_bin(true, Some(bin)).expect("set bin");
    let home = engine.create_group(root, group("Home")).expect("home");
    let uuid = engine
        .create_entry(home, new_entry("binned", "p"))
        .expect("create");
    engine
        .recycle_entry(uuid, PermanentDelete::Allow)
        .expect("recycle");

    engine
        .save_from_current(
            uuid,
            EntrySave {
                title: "binned".into(),
                username: String::new(),
                url: String::new(),
                notes: "edited in the bin".into(),
                password: SecretString::from("p"),
                icon: IconRef::Builtin(0),
                expires_at: None,
                custom_fields: Vec::new(),
                tags: Vec::new(),
                base_revision: UNREAD,
            },
        )
        .expect("save_entry");
    engine
        .attach_file(uuid, "probe.txt", b"in-bin".to_vec())
        .expect("attach_file");

    let row = engine.entry(uuid).unwrap().unwrap();
    assert_eq!(row.group_uuid, bin, "an edit relocated the recycled entry");
    assert!(row.is_recycled, "an edit cleared the recycled flag");

    // Cold round-trip: write the KDBX, drop every warm handle, re-read the
    // file, and re-ingest it into a brand-new engine.
    engine
        .save_to_kdbx(&kdbx_path, &mut kdbx, None)
        .expect("save_to_kdbx");
    drop(engine);
    drop(kdbx);
    let reopened = Kdbx::open(&kdbx_path)
        .expect("reopen")
        .read_header()
        .expect("read header")
        .unlock_with_protector(&CompositeKey::from_password(b"pw"), Some(protector()))
        .expect("unlock");
    let on_disk = reopened
        .vault()
        .root
        .groups
        .iter()
        .find(|g| g.id.0 == bin)
        .and_then(|g| g.entries.iter().find(|e| e.id.0 == uuid))
        .expect("edited entry must be written under the bin group");
    assert_eq!(
        on_disk.previous_parent_group.map(|g| g.0),
        Some(home),
        "an in-bin edit must not disturb the recorded origin"
    );
    assert_eq!(on_disk.notes, "edited in the bin");
    assert!(
        on_disk.attachments.iter().any(|a| a.name == "probe.txt"),
        "the in-bin attachment add must reach the KDBX"
    );

    let mut fresh = Engine::open(
        &dir.path().join("fresh.db"),
        &FixedKey(DB_KEY_BYTES),
        protector(),
        None,
    )
    .expect("open fresh");
    fresh.ingest_from_kdbx(&reopened).expect("re-ingest");
    let row = fresh.entry(uuid).unwrap().unwrap();
    assert_eq!(row.group_uuid, bin, "re-ingest relocated the entry");
    assert!(row.is_recycled, "re-ingest cleared the recycled flag");

    fresh.restore_entry(uuid).expect("restore");
    let row = fresh.entry(uuid).unwrap().unwrap();
    assert_eq!(row.group_uuid, home, "restore must return to the origin");
    assert!(!row.is_recycled, "restore must clear the recycled flag");
}

#[test]
fn recycle_entry_enabled_without_bin_lazy_creates_and_recycles() {
    // Recycle bin *enabled* but no bin group yet (a fresh vault, or one made
    // by keepassxc-cli). The first recycle must lazily create the bin and
    // soft-recycle the entry — NOT permanently delete it. Mirrors
    // keepass-core's `find_or_create_recycle_bin`.
    let (mut engine, root, _dir) = engine_with_empty_vault();
    engine
        .set_recycle_bin(true, None)
        .expect("enable bin without choosing a group");
    let uuid = engine
        .create_entry(root, new_entry("x", "p"))
        .expect("create");

    engine
        .recycle_entry(uuid, PermanentDelete::Allow)
        .expect("recycle");

    let entry = engine
        .entry(uuid)
        .unwrap()
        .expect("entry still exists — soft-recycled, not permanently deleted");
    assert!(entry.is_recycled, "entry moved into the lazily-created bin");
    assert!(
        engine.recycle_bin_uuid().unwrap().is_some(),
        "a recycle bin group was created on first recycle"
    );
}

fn group_fields(name: &str) -> NewGroupFields {
    NewGroupFields {
        name: name.into(),
        notes: String::new(),
        icon: IconRef::Builtin(0),
    }
}

fn parent_of(engine: &Engine, group: Uuid) -> Option<Uuid> {
    engine.group_parent_uuid(group).expect("parent")
}

/// Every entry whose `list_entries` row reads as recycled, sorted.
fn listed_as_recycled(engine: &Engine) -> Vec<Uuid> {
    let mut uuids: Vec<Uuid> = engine
        .list_entries(None, Pagination::all())
        .unwrap()
        .into_iter()
        .filter(|e| e.is_recycled)
        .map(|e| e.uuid)
        .collect();
    uuids.sort();
    uuids
}

fn live_search(engine: &Engine, query: &str, bin: RecycleBinFilter) -> Vec<Uuid> {
    engine
        .search(query, SearchScope::AnyField, bin, Pagination::all())
        .expect("search")
        .into_iter()
        .map(|s| s.uuid)
        .collect()
}

#[test]
fn discard_group_enabled_without_bin_mints_the_bin_and_moves_the_group_in() {
    // Bin enabled but no bin group: the group delete mints the bin, and the
    // group moves into it whole, its entry still inside it.
    let (mut engine, root, _dir) = engine_with_empty_vault();
    engine
        .set_recycle_bin(true, None)
        .expect("enable bin without choosing a group");
    let group = engine.create_group(root, group_fields("G")).expect("group");
    let entry = engine
        .create_entry(group, new_entry("x", "p"))
        .expect("create");
    let expected = GroupDiscardPlan {
        entry_count: 1,
        subgroup_count: 0,
        fate: GroupDiscardFate::MovedToRecycleBin,
    };
    assert_eq!(engine.discard_group_plan(group).expect("plan"), expected);
    assert!(
        engine.recycle_bin_uuid().unwrap().is_none(),
        "the plan minted no bin"
    );

    assert_eq!(
        engine
            .discard_group(group, PermanentDelete::Allow)
            .expect("discard"),
        expected
    );
    let bin: Uuid = engine
        .recycle_bin_uuid()
        .unwrap()
        .expect("a bin was minted")
        .parse()
        .unwrap();
    assert_eq!(
        parent_of(&engine, group),
        Some(bin),
        "the group is in the bin"
    );
    let full = engine
        .entry(entry)
        .unwrap()
        .expect("entry kept, in its group");
    assert_eq!(full.group_uuid, group, "the entry stays in its group");
    assert!(
        full.is_recycled,
        "an entry under a binned group is recycled"
    );
}

#[test]
fn discard_group_keeps_the_folder_structure_and_its_entries_read_as_recycled() {
    // KeePass semantics: the whole subtree moves under the bin intact, and
    // every read path treats what is under it as recycled, though only the
    // group moved.
    let (mut engine, root, _dir) = engine_with_empty_vault();
    engine.set_recycle_bin(true, None).expect("enable");
    let finance = engine
        .create_group(root, group_fields("Finance"))
        .expect("g");
    let banking = engine
        .create_group(finance, group_fields("Banking"))
        .expect("g");
    let cards = engine
        .create_group(banking, group_fields("Cards"))
        .expect("g");
    let mut fields = new_entry("zebrabank", "p");
    fields.url = "https://zebrabank.example/login".into();
    let in_banking = engine.create_entry(banking, fields).expect("e");
    let in_cards = engine
        .create_entry(cards, new_entry("zebracard", "p"))
        .expect("e");
    let live = engine
        .create_entry(finance, new_entry("zebralive", "p"))
        .expect("e");
    assert_eq!(engine.entry_count_excluding_recycle_bin().unwrap(), 3);

    let plan = engine
        .discard_group(banking, PermanentDelete::Allow)
        .expect("discard");
    assert_eq!(
        plan,
        GroupDiscardPlan {
            entry_count: 2,
            subgroup_count: 1,
            fate: GroupDiscardFate::MovedToRecycleBin,
        }
    );
    let bin: Uuid = engine.recycle_bin_uuid().unwrap().unwrap().parse().unwrap();
    assert_eq!(parent_of(&engine, banking), Some(bin));
    assert_eq!(parent_of(&engine, cards), Some(banking), "subgroup kept");
    assert_eq!(
        engine.entry(in_banking).unwrap().unwrap().group_uuid,
        banking
    );
    assert_eq!(engine.entry(in_cards).unwrap().unwrap().group_uuid, cards);

    for uuid in [in_banking, in_cards] {
        assert!(engine.entry(uuid).unwrap().unwrap().is_recycled);
    }
    assert!(!engine.entry(live).unwrap().unwrap().is_recycled);
    let mut binned = vec![in_banking, in_cards];
    binned.sort();
    assert_eq!(listed_as_recycled(&engine), binned, "the list rows agree");
    assert_eq!(
        live_search(&engine, "zebra", RecycleBinFilter::ExcludeRecycled),
        vec![live]
    );
    let mut binned = live_search(&engine, "zebra", RecycleBinFilter::RecycledOnly);
    binned.sort();
    let mut want = vec![in_banking, in_cards];
    want.sort();
    assert_eq!(binned, want);
    // Every summary read carries the flag, including a search whose
    // statement declares the bin CTE itself, and a list by group.
    for filter in [
        RecycleBinFilter::ExcludeRecycled,
        RecycleBinFilter::RecycledOnly,
        RecycleBinFilter::IncludeRecycled,
    ] {
        for row in engine
            .search("zebra", SearchScope::AnyField, filter, Pagination::all())
            .unwrap()
        {
            assert_eq!(row.is_recycled, want.contains(&row.uuid), "{filter:?}");
        }
    }
    let in_group = engine.list_entries(Some(cards), Pagination::all()).unwrap();
    assert!(!in_group.is_empty() && in_group.iter().all(|e| e.is_recycled));
    assert!(
        engine
            .search_by_service("https://zebrabank.example/", 10)
            .unwrap()
            .is_empty(),
        "AutoFill never offers an entry in the bin"
    );
    assert_eq!(engine.entry_count_excluding_recycle_bin().unwrap(), 1);
}

#[test]
fn discard_group_with_no_entries_still_moves_to_the_bin() {
    // An empty folder is still the user's folder: it goes to the bin too.
    let (mut engine, root, _dir) = engine_with_empty_vault();
    engine.set_recycle_bin(true, None).expect("enable");
    let group = engine
        .create_group(root, group_fields("Empty"))
        .expect("group");
    engine
        .discard_group(group, PermanentDelete::Allow)
        .expect("discard");
    let bin: Uuid = engine
        .recycle_bin_uuid()
        .unwrap()
        .expect("minted")
        .parse()
        .unwrap();
    assert_eq!(parent_of(&engine, group), Some(bin));
}

#[test]
fn discard_group_without_a_bin_deletes_permanently() {
    let (mut engine, root, _dir) = engine_with_empty_vault();
    engine.set_recycle_bin(false, None).expect("disable");
    let group = engine.create_group(root, group_fields("G")).expect("group");
    let child = engine
        .create_group(group, group_fields("C"))
        .expect("group");
    let entry = engine.create_entry(child, new_entry("x", "p")).expect("e");
    let expected = GroupDiscardPlan {
        entry_count: 1,
        subgroup_count: 1,
        fate: GroupDiscardFate::DeletedPermanently,
    };
    assert_eq!(engine.discard_group_plan(group).unwrap(), expected);
    assert_eq!(
        engine.discard_group(group, PermanentDelete::Allow).unwrap(),
        expected
    );
    assert!(
        engine.recycle_bin_uuid().unwrap().is_none(),
        "no bin minted"
    );
    assert!(engine.entry(entry).unwrap().is_none());
    assert!(engine.group_parent_uuid(child).is_err(), "subgroup gone");
}

#[test]
fn discard_group_already_in_the_bin_deletes_permanently() {
    let (mut engine, root, _dir) = engine_with_empty_vault();
    engine.set_recycle_bin(true, None).expect("enable");
    let group = engine.create_group(root, group_fields("G")).expect("group");
    let entry = engine.create_entry(group, new_entry("x", "p")).expect("e");
    engine
        .discard_group(group, PermanentDelete::Allow)
        .expect("to the bin");
    assert_eq!(
        engine
            .discard_group(group, PermanentDelete::Allow)
            .unwrap()
            .fate,
        GroupDiscardFate::DeletedPermanently
    );
    assert!(engine.entry(entry).unwrap().is_none());
    assert!(engine.group_parent_uuid(group).is_err());
}

#[test]
fn discard_group_refuses_a_move_that_nests_too_deep_under_the_bin() {
    // A chain that just fits at the root's level is one level too deep under
    // the bin. The plan says so, and the discard writes nothing.
    let (mut engine, root, _dir) = engine_with_empty_vault();
    engine.set_recycle_bin(true, None).expect("enable");
    let top = engine.create_group(root, group_fields("top")).expect("g");
    let mut deepest = top;
    // The root is level 1 and `top` level 2.
    for level in 3..=keepass_core::xml::MAX_GROUP_DEPTH {
        deepest = engine
            .create_group(deepest, group_fields(&format!("l{level}")))
            .expect("g");
    }
    let too_deep = |e: EngineError| matches!(e, EngineError::GroupTooDeep { .. });
    assert!(too_deep(engine.discard_group_plan(top).unwrap_err()));
    assert!(too_deep(
        engine
            .discard_group(top, PermanentDelete::Allow)
            .unwrap_err()
    ));
    assert_eq!(parent_of(&engine, top), Some(root), "nothing moved");
    assert!(
        engine.recycle_bin_uuid().unwrap().is_none(),
        "no bin minted"
    );
    assert!(engine.group_parent_uuid(deepest).is_ok());
}

#[test]
fn a_designated_bin_counts_while_disabled() {
    // A vault file may designate a bin with the bin disabled, as another
    // KeePass client writes it. Deletes still move into that bin
    // (`recycle_entry`'s rule), so every read must treat what is in it as
    // recycled, enabled or not, as KeePassXC does.
    let mut kdbx = fresh_kdbx(protector());
    let root = kdbx.vault().root.id;
    let bin = kdbx
        .add_group(root, keepass_core::model::NewGroup::new("Recycle Bin"))
        .expect("bin");
    let folder = kdbx
        .add_group(root, keepass_core::model::NewGroup::new("Folder"))
        .expect("folder");
    let entry = kdbx
        .add_entry(
            folder,
            keepass_core::model::NewEntry::new("quokka").url("https://quokka.example/"),
        )
        .expect("entry");
    kdbx.set_recycle_bin(false, Some(bin));
    let (mut engine, _dir) = engine_with(&kdbx);
    assert!(!engine.recycle_bin_enabled().unwrap());

    assert_eq!(
        engine
            .discard_group(folder.0, PermanentDelete::Refuse)
            .unwrap()
            .fate,
        GroupDiscardFate::MovedToRecycleBin
    );
    assert_eq!(parent_of(&engine, folder.0), Some(bin.0));
    assert!(engine.entry(entry.0).unwrap().unwrap().is_recycled);
    assert_eq!(
        listed_as_recycled(&engine),
        vec![entry.0],
        "the list row agrees"
    );
    assert!(
        engine.recycling_keeps_entries().unwrap(),
        "a designated bin keeps what is recycled, with the setting off"
    );
    assert_eq!(
        live_search(&engine, "quokka", RecycleBinFilter::ExcludeRecycled),
        Vec::<Uuid>::new()
    );
    assert_eq!(
        live_search(&engine, "quokka", RecycleBinFilter::RecycledOnly),
        vec![entry.0]
    );
    assert_eq!(engine.entry_count_excluding_recycle_bin().unwrap(), 0);
    assert_eq!(
        engine
            .search_by_service("https://quokka.example/", 10)
            .unwrap()
            .len(),
        0,
        "AutoFill never offers an entry in a disabled but designated bin"
    );
}

#[test]
fn a_group_another_client_recycled_reads_as_recycled_after_ingest() {
    // KeePass's own group delete: the group moves into the bin. Its entries
    // come in recycled, as the reads decide it, whatever the file's flags.
    let mut kdbx = fresh_kdbx(protector());
    let root = kdbx.vault().root.id;
    let folder = kdbx
        .add_group(root, keepass_core::model::NewGroup::new("Folder"))
        .expect("folder");
    let entry = kdbx
        .add_entry(folder, keepass_core::model::NewEntry::new("wombat"))
        .expect("entry");
    kdbx.set_recycle_bin(true, None);
    kdbx.recycle_group(folder)
        .expect("recycle")
        .expect("into a bin");
    let (engine, _dir) = engine_with(&kdbx);
    assert!(engine.entry(entry.0).unwrap().unwrap().is_recycled);
    assert_eq!(
        listed_as_recycled(&engine),
        vec![entry.0],
        "the list row agrees"
    );
    assert_eq!(
        live_search(&engine, "wombat", RecycleBinFilter::ExcludeRecycled),
        Vec::<Uuid>::new()
    );
}

// ── entry_count_excluding_recycle_bin (the "live" tile / All-Items count) ──

#[test]
fn live_count_excludes_a_directly_recycled_entry() {
    let (mut engine, root, _dir) = engine_with_empty_vault();
    engine.set_recycle_bin(true, None).expect("enable bin");
    let _keep = engine
        .create_entry(root, new_entry("keep", "p"))
        .expect("create");
    let bin_me = engine
        .create_entry(root, new_entry("bin", "p"))
        .expect("create");

    assert_eq!(engine.entry_count_excluding_recycle_bin().unwrap(), 2);
    engine
        .recycle_entry(bin_me, PermanentDelete::Allow)
        .expect("recycle");
    assert_eq!(
        engine.entry_count_excluding_recycle_bin().unwrap(),
        1,
        "the recycled entry drops out of the live count"
    );
    assert_eq!(
        engine.entry_count(None).unwrap(),
        2,
        "but it still exists — it's binned, not gone"
    );
}

#[test]
fn live_count_excludes_an_entry_buried_in_a_recycled_group() {
    // The membership-vs-flag case. Recycling a *group* (re-parenting it
    // under the bin) does NOT set `is_recycled` on its descendant entries
    // in the live mirror — only a later ingest re-derives that from
    // ancestry. So a `WHERE is_recycled = 0` count would wrongly keep the
    // buried entry; the live count must exclude it by bin-subtree
    // membership, matching the entry list the tile summarises.
    let (mut engine, root, _dir) = engine_with_empty_vault();
    let bin = engine
        .create_group(
            root,
            NewGroupFields {
                name: "Recycle Bin".into(),
                notes: String::new(),
                icon: IconRef::Builtin(43),
            },
        )
        .expect("create bin");
    engine.set_recycle_bin(true, Some(bin)).expect("set bin");

    let _alpha = engine
        .create_entry(root, new_entry("alpha", "p"))
        .expect("create");
    let doomed = engine
        .create_group(
            root,
            NewGroupFields {
                name: "Doomed".into(),
                notes: String::new(),
                icon: IconRef::Builtin(48),
            },
        )
        .expect("create group");
    let buried = engine
        .create_entry(doomed, new_entry("buried", "p"))
        .expect("create");

    assert_eq!(
        engine.entry_count_excluding_recycle_bin().unwrap(),
        2,
        "alpha + buried both live while Doomed is at root"
    );

    engine.move_group(doomed, bin).expect("recycle the group");

    assert!(
        engine.entry(buried).unwrap().unwrap().is_recycled,
        "an entry under a group moved into the bin reads as recycled"
    );
    assert_eq!(
        engine.entry_count_excluding_recycle_bin().unwrap(),
        1,
        "only alpha is live — buried is excluded by membership"
    );
}

#[test]
fn live_count_equals_total_when_bin_disabled() {
    // Bin disabled → recycling permanently deletes, so there is no
    // live/binned distinction and every surviving entry is live.
    let (mut engine, root, _dir) = engine_with_empty_vault();
    engine.set_recycle_bin(true, None).expect("enable bin");
    let _a = engine
        .create_entry(root, new_entry("a", "p"))
        .expect("create");
    let b = engine
        .create_entry(root, new_entry("b", "p"))
        .expect("create");
    engine
        .recycle_entry(b, PermanentDelete::Allow)
        .expect("recycle");
    assert_eq!(engine.entry_count_excluding_recycle_bin().unwrap(), 1);

    engine.set_recycle_bin(false, None).expect("disable bin");
    assert_eq!(
        engine.entry_count_excluding_recycle_bin().unwrap(),
        engine.entry_count(None).unwrap(),
        "disabled: the live count is just the plain total"
    );
}

#[test]
fn ensure_recycle_bin_creates_when_enabled_and_is_idempotent() {
    // Enabled but no bin group (the freshly-added-vault state). `ensure`
    // creates the bin up front; a second call is a no-op returning the same
    // uuid (so two adds / re-opens never mint a second bin).
    let (mut engine, _root, _dir) = engine_with_empty_vault();
    engine
        .set_recycle_bin(true, None)
        .expect("enable bin without a group");
    assert!(engine.recycle_bin_uuid().unwrap().is_none());

    let bin = engine
        .ensure_recycle_bin()
        .expect("ensure")
        .expect("bin created");
    assert_eq!(
        engine.recycle_bin_uuid().unwrap().as_deref(),
        Some(bin.as_str())
    );

    let again = engine.ensure_recycle_bin().expect("ensure again");
    assert_eq!(again.as_deref(), Some(bin.as_str()), "idempotent");
}

/// An engine with `kdbx` ingested — call it twice on one `Kdbx` for two
/// replicas of the same vault (same root group). Returns `(engine, tempdir)`.
fn engine_for(kdbx: &Kdbx<Unlocked>) -> (Engine, tempfile::TempDir) {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut engine = Engine::open(
        &dir.path().join("keys.db"),
        &FixedKey(DB_KEY_BYTES),
        protector(),
        None,
    )
    .expect("open");
    engine.ingest_from_kdbx(kdbx).expect("ingest");
    engine
        .set_recycle_bin(true, None)
        .expect("enable bin without a group");
    (engine, dir)
}

#[test]
fn replicas_of_a_vault_mint_the_same_recycle_bin() {
    // Copies of one enabled-but-binless vault each mint a bin before they
    // ever sync — by `ensure` on add, or lazily on a first recycle. They must
    // mint the SAME group, or the merge keeps two "Recycle Bin" groups.
    let kdbx = fresh_kdbx(protector());
    let root = kdbx.vault().root.id.0;
    let (mut a, _da) = engine_for(&kdbx);
    let (mut b, _db) = engine_for(&kdbx);
    let (mut c, _dc) = engine_for(&kdbx);

    let bin_a = a.ensure_recycle_bin().expect("ensure").expect("bin");
    let bin_b = b.ensure_recycle_bin().expect("ensure").expect("bin");
    let entry = c.create_entry(root, new_entry("x", "p")).expect("create");
    c.recycle_entry(entry, PermanentDelete::Allow)
        .expect("recycle");
    let bin_c = c.recycle_bin_uuid().unwrap().expect("lazy bin");

    assert_eq!(bin_a, bin_b, "two ensure mints agree");
    assert_eq!(bin_a, bin_c, "an ensure mint and a lazy mint agree");
    assert_ne!(bin_a, root.to_string());

    // A different vault gets a different bin.
    let (mut other, _do) = engine_for(&fresh_kdbx(protector()));
    let bin_other = other.ensure_recycle_bin().expect("ensure").expect("bin");
    assert_ne!(bin_a, bin_other, "the bin is per vault");
}

#[test]
fn re_enabling_the_bin_mints_a_new_one_beside_the_kept_group() {
    // Disabling keeps the bin as an ordinary group, which may hold live entries
    // by the time the bin is re-enabled — it must never silently become the bin
    // again. Re-enabling mints a new bin, and replicas agree on it.
    let kdbx = fresh_kdbx(protector());
    let (mut a, dir) = engine_for(&kdbx);
    let (mut b, _db) = engine_for(&kdbx);
    let re_enable = |engine: &mut Engine| {
        let kept = engine.ensure_recycle_bin().expect("ensure").expect("bin");
        engine.set_recycle_bin(false, None).expect("disable");
        engine.set_recycle_bin(true, None).expect("enable");
        let new = engine
            .ensure_recycle_bin()
            .expect("ensure again")
            .expect("bin");
        (kept, new)
    };
    let (kept, new_a) = re_enable(&mut a);
    let (_, new_b) = re_enable(&mut b);

    assert_ne!(new_a, kept, "the kept group is not made the bin again");
    assert_eq!(new_a, new_b, "replicas mint the same new bin");
    let kept_is_bin: Option<i64> = raw_open(&dir.path().join("keys.db"))
        .query_row(
            "SELECT is_recycle_bin FROM \"group\" WHERE uuid = ?1",
            params![kept],
            |r| r.get(0),
        )
        .ok();
    assert_eq!(
        kept_is_bin,
        Some(0),
        "the kept group survives as an ordinary group"
    );
}

#[test]
fn a_deleted_bins_uuid_is_not_reused() {
    // Deleting the bin tombstones its uuid. Minting that uuid again would put a
    // live group under its own tombstone, which deletes an empty group on
    // every replica holding the tombstone — so the next mint moves on.
    let kdbx = fresh_kdbx(protector());
    let (mut a, _da) = engine_for(&kdbx);
    let (mut b, _db) = engine_for(&kdbx);
    let delete_and_remint = |engine: &mut Engine| {
        let bin = engine.ensure_recycle_bin().expect("ensure").expect("bin");
        engine
            .delete_group(Uuid::parse_str(&bin).unwrap())
            .expect("delete bin");
        let again = engine.ensure_recycle_bin().expect("ensure").expect("bin");
        (bin, again)
    };
    let (deleted, again_a) = delete_and_remint(&mut a);
    let (_, again_b) = delete_and_remint(&mut b);

    assert_ne!(again_a, deleted, "the deleted bin's uuid is skipped");
    assert_eq!(
        again_a, again_b,
        "replicas in the same state mint the same bin"
    );
}

#[test]
fn ensure_recycle_bin_noop_when_disabled() {
    // Disabled vault → ensure creates nothing (a permanent-delete vault by
    // the user's choice).
    let (mut engine, _root, _dir) = engine_with_empty_vault();
    assert!(engine.ensure_recycle_bin().expect("ensure").is_none());
    assert!(engine.recycle_bin_uuid().unwrap().is_none());
}

#[test]
fn recycle_entry_disabled_without_bin_hard_deletes_and_tombstones() {
    // Recycle bin *disabled* and none exists → a "recycle" is a permanent
    // delete: the entry is removed and a tombstone recorded so the removal
    // persists to the file and propagates cross-peer (Phase 5b) — rather than
    // stranding behind an unsyncable `is_recycled` flag with no KDBX home.
    let (mut engine, root, dir) = engine_with_empty_vault();
    let uuid = engine
        .create_entry(root, new_entry("x", "p"))
        .expect("create");
    let path = dir.path().join("keys.db");

    engine
        .recycle_entry(uuid, PermanentDelete::Allow)
        .expect("recycle (no bin → hard delete)");
    assert!(
        engine.entry(uuid).unwrap().is_none(),
        "entry hard-deleted when there is no bin"
    );
    engine.close().expect("close");

    let raw = raw_open(&path);
    let tomb_ct: i64 = raw
        .query_row(
            "SELECT COUNT(*) FROM meta_deleted_object WHERE uuid = ?1",
            params![uuid.to_string()],
            |r| r.get(0),
        )
        .expect("count tombstones");
    assert_eq!(tomb_ct, 1, "no-bin recycle recorded a tombstone");
}

/// How many permanent deletions the vault records.
fn tombstone_count(path: &std::path::Path) -> i64 {
    raw_open(path)
        .query_row("SELECT COUNT(*) FROM meta_deleted_object", [], |r| r.get(0))
        .expect("count tombstones")
}

#[test]
fn a_recycle_that_may_not_be_permanent_is_refused_without_a_bin() {
    let (mut engine, root, dir) = engine_with_empty_vault();
    engine.set_recycle_bin(false, None).expect("disable");
    let uuid = engine
        .create_entry(root, new_entry("x", "p"))
        .expect("create");
    let before = engine.entry(uuid).unwrap();

    let err = engine
        .recycle_entry(uuid, PermanentDelete::Refuse)
        .unwrap_err();
    assert!(
        matches!(err, EngineError::WouldDeletePermanently),
        "{err:?}"
    );
    assert_eq!(engine.entry(uuid).unwrap(), before, "entry untouched");
    assert!(
        engine.recycle_bin_uuid().unwrap().is_none(),
        "no bin minted"
    );
    engine.close().expect("close");
    assert_eq!(tombstone_count(&dir.path().join("keys.db")), 0);
}

#[test]
fn a_recycle_that_may_not_be_permanent_still_mints_an_enabled_bin() {
    let (mut engine, root, _dir) = engine_with_empty_vault();
    engine.set_recycle_bin(true, None).expect("enable");
    let uuid = engine
        .create_entry(root, new_entry("x", "p"))
        .expect("create");
    // The second recycle finds it in the bin already.
    for _ in 0..2 {
        engine
            .recycle_entry(uuid, PermanentDelete::Refuse)
            .expect("to the bin");
        assert_eq!(listed_as_recycled(&engine), vec![uuid]);
    }
}

#[test]
fn a_group_delete_that_may_not_be_permanent_is_refused_without_a_bin_or_inside_it() {
    let (mut engine, root, dir) = engine_with_empty_vault();
    engine.set_recycle_bin(false, None).expect("disable");
    let group = engine.create_group(root, group_fields("G")).expect("group");
    let entry = engine.create_entry(group, new_entry("x", "p")).expect("e");
    let refused = |engine: &mut Engine| {
        let err = engine
            .discard_group(group, PermanentDelete::Refuse)
            .unwrap_err();
        assert!(
            matches!(err, EngineError::WouldDeletePermanently),
            "{err:?}"
        );
        assert!(engine.entry(entry).unwrap().is_some());
    };

    refused(&mut engine);
    assert_eq!(engine.group_parent_uuid(group).unwrap(), Some(root));

    engine.set_recycle_bin(true, None).expect("enable");
    engine
        .discard_group(group, PermanentDelete::Refuse)
        .expect("to the bin");
    let bin = engine.group_parent_uuid(group).unwrap();
    assert_ne!(bin, Some(root));

    refused(&mut engine);
    assert_eq!(engine.group_parent_uuid(group).unwrap(), bin);
    engine.close().expect("close");
    assert_eq!(tombstone_count(&dir.path().join("keys.db")), 0);
}

#[test]
fn recycle_entry_unknown_returns_not_found() {
    let (mut engine, _root, _dir) = engine_with_empty_vault();
    let err = engine
        .recycle_entry(Uuid::new_v4(), PermanentDelete::Allow)
        .unwrap_err();
    assert!(matches!(
        err,
        keys_engine::EngineError::NotFound { entity: "entry" }
    ));
}

// ── empty_recycle_bin ──────────────────────────────────────────────────

#[test]
fn empty_recycle_bin_purges_contents_keeps_bin_and_tombstones() {
    // empty-bin permanently purges everything inside the bin — loose recycled
    // entries AND a subgroup parked in the bin with its own entry — recording
    // a `<DeletedObjects>` tombstone for each so the purge propagates
    // cross-peer (the permanent-delete contract), while keeping the bin group
    // itself and any live entry outside the bin.
    let (mut engine, root, dir) = engine_with_empty_vault();
    let path = dir.path().join("keys.db");

    let bin = engine
        .create_group(
            root,
            NewGroupFields {
                name: "Recycle Bin".into(),
                notes: String::new(),
                icon: IconRef::Builtin(43),
            },
        )
        .expect("create bin");
    engine.set_recycle_bin(true, Some(bin)).expect("set bin");

    let keeper = engine
        .create_entry(root, new_entry("keeper", "p"))
        .expect("keeper");
    let v1 = engine
        .create_entry(root, new_entry("victim-one", "p"))
        .expect("v1");
    let v2 = engine
        .create_entry(root, new_entry("victim-two", "p"))
        .expect("v2");
    engine
        .recycle_entry(v1, PermanentDelete::Allow)
        .expect("recycle v1");
    engine
        .recycle_entry(v2, PermanentDelete::Allow)
        .expect("recycle v2");

    // A subgroup parked in the bin, holding its own entry → empty-bin must
    // cascade (the nested entry AND the subgroup), not just the loose ones.
    let oldproj = engine
        .create_group(
            root,
            NewGroupFields {
                name: "Old Project".into(),
                notes: String::new(),
                icon: IconRef::Builtin(48),
            },
        )
        .expect("create subgroup");
    let nested = engine
        .create_entry(oldproj, new_entry("nested-secret", "p"))
        .expect("nested");
    engine
        .move_group(oldproj, bin)
        .expect("park subgroup in bin");

    engine.empty_recycle_bin().expect("empty bin");

    // Everything inside the bin is gone; the keeper and the bin survive.
    assert!(
        engine.entry(v1).unwrap().is_none(),
        "loose recycled entry purged"
    );
    assert!(
        engine.entry(v2).unwrap().is_none(),
        "loose recycled entry purged"
    );
    assert!(
        engine.entry(nested).unwrap().is_none(),
        "nested entry purged via the subgroup cascade"
    );
    assert!(
        engine.entry(keeper).unwrap().is_some(),
        "live entry outside the bin untouched"
    );
    assert!(
        !engine
            .group_tree()
            .unwrap()
            .iter()
            .any(|g| g.uuid == oldproj),
        "bin subgroup purged"
    );
    let bin_str = bin.to_string();
    assert_eq!(
        engine.recycle_bin_uuid().unwrap().as_deref(),
        Some(bin_str.as_str()),
        "the bin group itself survives an empty"
    );
    assert!(
        engine.recycle_bin_enabled().unwrap(),
        "empty does not disable the bin"
    );

    engine.close().expect("close");

    // Each purged entry AND the subgroup left a tombstone.
    let raw = raw_open(&path);
    for (id, what) in [
        (v1, "v1"),
        (v2, "v2"),
        (nested, "nested"),
        (oldproj, "oldproj"),
    ] {
        let ct: i64 = raw
            .query_row(
                "SELECT COUNT(*) FROM meta_deleted_object WHERE uuid = ?1",
                params![id.to_string()],
                |r| r.get(0),
            )
            .expect("count tombstones");
        assert_eq!(ct, 1, "{what} tombstoned by empty-bin");
    }
}

#[test]
fn empty_recycle_bin_without_bin_is_a_noop() {
    // A vault with no recycle bin group (bin disabled) → empty-bin removes
    // nothing and errors not. The lone live entry survives.
    let (mut engine, root, _dir) = engine_with_empty_vault();
    assert!(engine.recycle_bin_uuid().unwrap().is_none());
    let e = engine
        .create_entry(root, new_entry("solo", "p"))
        .expect("create");

    engine
        .empty_recycle_bin()
        .expect("empty (no bin) is a clean no-op");

    assert!(
        engine.entry(e).unwrap().is_some(),
        "no-bin empty-bin touched a live entry"
    );
}

// ── delete_entry ───────────────────────────────────────────────────────

#[test]
fn delete_cascades_protected_and_attachments() {
    let (mut engine, root, dir) = engine_with_empty_vault();
    let uuid = engine
        .create_entry(root, new_entry("x", "p"))
        .expect("create");
    engine
        .attach_file(uuid, "file.txt", b"hello".to_vec())
        .expect("attach");
    let path = dir.path().join("keys.db");

    engine.delete_entry(uuid).expect("delete");
    engine.close().expect("close");

    let raw = raw_open(&path);
    let entry_ct: i64 = raw
        .query_row(
            "SELECT COUNT(*) FROM entry WHERE uuid = ?1",
            params![uuid.to_string()],
            |r| r.get(0),
        )
        .expect("count");
    assert_eq!(entry_ct, 0);
    let protected_ct: i64 = raw
        .query_row(
            "SELECT COUNT(*) FROM entry_protected WHERE entry_uuid = ?1",
            params![uuid.to_string()],
            |r| r.get(0),
        )
        .expect("count");
    assert_eq!(protected_ct, 0);
    let att_ct: i64 = raw
        .query_row(
            "SELECT COUNT(*) FROM entry_attachment WHERE entry_uuid = ?1",
            params![uuid.to_string()],
            |r| r.get(0),
        )
        .expect("count");
    assert_eq!(att_ct, 0);
}

#[test]
fn delete_entry_records_tombstone() {
    // Phase 5b producer side: a hard delete must leave a `<DeletedObjects>`
    // tombstone so the deletion can propagate cross-peer (otherwise a peer that
    // still holds the entry would resurrect it on the next owner-rows ingest).
    let (mut engine, root, dir) = engine_with_empty_vault();
    let uuid = engine
        .create_entry(root, new_entry("x", "p"))
        .expect("create");
    let path = dir.path().join("keys.db");

    engine.delete_entry(uuid).expect("delete");
    engine.close().expect("close");

    let raw = raw_open(&path);
    let tomb_ct: i64 = raw
        .query_row(
            "SELECT COUNT(*) FROM meta_deleted_object WHERE uuid = ?1",
            params![uuid.to_string()],
            |r| r.get(0),
        )
        .expect("count tombstones");
    assert_eq!(tomb_ct, 1, "delete recorded a tombstone");
    let deleted_at: Option<i64> = raw
        .query_row(
            "SELECT deleted_at FROM meta_deleted_object WHERE uuid = ?1",
            params![uuid.to_string()],
            |r| r.get(0),
        )
        .expect("deleted_at");
    assert!(deleted_at.is_some(), "tombstone carries a deletion time");
}

#[test]
fn delete_entry_unknown_returns_not_found() {
    let (mut engine, _root, _dir) = engine_with_empty_vault();
    let err = engine.delete_entry(Uuid::new_v4()).unwrap_err();
    assert!(matches!(
        err,
        keys_engine::EngineError::NotFound { entity: "entry" }
    ));
}

// ── move_entry ─────────────────────────────────────────────────────────

#[test]
fn move_entry_changes_group_membership() {
    let (mut engine, root, _dir) = engine_with_empty_vault();
    let other = engine
        .create_group(
            root,
            NewGroupFields {
                name: "Other".into(),
                notes: String::new(),
                icon: IconRef::Builtin(0),
            },
        )
        .expect("create_group");
    let uuid = engine
        .create_entry(root, new_entry("x", "p"))
        .expect("create");
    engine.move_entry(uuid, other).expect("move");
    let entry = engine.entry(uuid).unwrap().unwrap();
    assert_eq!(entry.group_uuid, other);
}

/// Organising inside the bin: a move between two bin groups keeps the
/// entry recycled AND keeps its recorded origin, so a later restore still
/// returns it to the live folder it was recycled from (not the root).
#[test]
fn move_entry_within_bin_keeps_recycled_and_origin() {
    let (mut engine, root, _dir) = engine_with_empty_vault();
    let group = |engine: &mut Engine, parent: Uuid, name: &str| {
        engine
            .create_group(
                parent,
                NewGroupFields {
                    name: name.into(),
                    notes: String::new(),
                    icon: IconRef::Builtin(0),
                },
            )
            .expect("create_group")
    };
    let bin = group(&mut engine, root, "Recycle Bin");
    engine.set_recycle_bin(true, Some(bin)).expect("set bin");
    let nest = group(&mut engine, root, "Nest");
    let sorted = group(&mut engine, bin, "Sorted");

    let uuid = engine
        .create_entry(nest, new_entry("x", "p"))
        .expect("create");
    engine
        .recycle_entry(uuid, PermanentDelete::Allow)
        .expect("recycle");

    engine.move_entry(uuid, sorted).expect("bin → bin move");
    let moved = engine.entry(uuid).unwrap().unwrap();
    assert_eq!(moved.group_uuid, sorted, "re-parented inside the bin");
    assert!(moved.is_recycled, "still recycled after a bin → bin move");

    engine.restore_entry(uuid).expect("restore");
    let restored = engine.entry(uuid).unwrap().unwrap();
    assert_eq!(
        restored.group_uuid, nest,
        "restore returns to the original folder, not the root"
    );
    assert!(!restored.is_recycled);
}

#[test]
fn move_entry_unknown_group_returns_not_found() {
    let (mut engine, root, _dir) = engine_with_empty_vault();
    let uuid = engine
        .create_entry(root, new_entry("x", "p"))
        .expect("create");
    let err = engine.move_entry(uuid, Uuid::new_v4()).unwrap_err();
    assert!(matches!(
        err,
        keys_engine::EngineError::NotFound { entity: "group" }
    ));
}

// ── set_protected_field / set_non_protected_custom_field ───────────────

#[test]
fn set_protected_field_password_updates_derived_columns() {
    let (mut engine, root, _dir) = engine_with_empty_vault();
    let uuid = engine
        .create_entry(root, new_entry("x", "a"))
        .expect("create");
    engine
        .set_protected_field(uuid, "Password", SecretString::from("BetterStuff!42"))
        .expect("set pw");
    assert_eq!(
        engine
            .reveal_password(uuid)
            .expect("reveal")
            .expose_secret(),
        "BetterStuff!42"
    );
}

#[test]
fn set_protected_field_custom_inserts() {
    let (mut engine, root, _dir) = engine_with_empty_vault();
    let uuid = engine
        .create_entry(root, new_entry("x", "p"))
        .expect("create");
    engine
        .set_protected_field(uuid, "Token", SecretString::from("xyz"))
        .expect("set");
    let revealed = engine.reveal_custom_field(uuid, "Token").expect("reveal");
    assert_eq!(revealed.expose_secret(), "xyz");
}

#[test]
fn set_protected_field_unknown_entry_returns_not_found() {
    let (mut engine, _root, _dir) = engine_with_empty_vault();
    let err = engine
        .set_protected_field(Uuid::new_v4(), "Password", SecretString::from("p"))
        .unwrap_err();
    assert!(matches!(
        err,
        keys_engine::EngineError::NotFound { entity: "entry" }
    ));
}

#[test]
fn set_non_protected_custom_field_upserts() {
    let (mut engine, root, _dir) = engine_with_empty_vault();
    let uuid = engine
        .create_entry(root, new_entry("x", "p"))
        .expect("create");
    engine
        .set_non_protected_custom_field(uuid, "Website", "example.com")
        .expect("set");
    engine
        .set_non_protected_custom_field(uuid, "Website", "new.example.com")
        .expect("upsert");
    let entry = engine.entry(uuid).unwrap().unwrap();
    assert!(
        entry
            .custom_fields
            .iter()
            .any(|c| c.name == "Website" && !c.is_protected)
    );
    // Round-trip the value through the dedicated reader.
    assert_eq!(
        engine
            .non_protected_custom_field(uuid, "Website")
            .expect("read"),
        Some("new.example.com".to_owned())
    );
}

#[test]
fn non_protected_custom_field_returns_none_for_absent_or_protected() {
    let (mut engine, root, _dir) = engine_with_empty_vault();
    let uuid = engine
        .create_entry(root, new_entry("x", "p"))
        .expect("create");
    // Missing row → None.
    assert_eq!(
        engine
            .non_protected_custom_field(uuid, "Nope")
            .expect("read"),
        None
    );
    // Protected field lives in entry_protected; the non-protected
    // reader must not see it.
    engine
        .set_protected_field(uuid, "Secret", SecretString::from("shh"))
        .expect("set protected");
    assert_eq!(
        engine
            .non_protected_custom_field(uuid, "Secret")
            .expect("read"),
        None
    );
}

#[test]
fn remove_custom_field_idempotent_and_blocks_password() {
    let (mut engine, root, _dir) = engine_with_empty_vault();
    let uuid = engine
        .create_entry(root, new_entry("x", "p"))
        .expect("create");
    engine
        .set_non_protected_custom_field(uuid, "Website", "example.com")
        .expect("set");
    engine
        .remove_custom_field(uuid, "Website")
        .expect("remove once");
    // Idempotent.
    engine
        .remove_custom_field(uuid, "Website")
        .expect("remove twice");
    // Password slot refuses.
    let err = engine.remove_custom_field(uuid, "Password").unwrap_err();
    assert!(matches!(
        err,
        keys_engine::EngineError::NotFound {
            entity: "custom_field"
        }
    ));
}

// ── set_tags ───────────────────────────────────────────────────────────

#[test]
fn set_tags_replaces_existing() {
    let (mut engine, root, _dir) = engine_with_empty_vault();
    let mut fields = new_entry("x", "p");
    fields.tags = vec!["a".into(), "b".into()];
    let uuid = engine.create_entry(root, fields).expect("create");
    engine
        .set_tags(uuid, vec!["c".into(), "d".into(), "c".into()])
        .expect("set");
    let entry = engine.entry(uuid).unwrap().unwrap();
    let mut tags = entry.tags.clone();
    tags.sort();
    assert_eq!(tags, vec!["c".to_owned(), "d".to_owned()]);
}

// ── attach / remove attachment ─────────────────────────────────────────

#[test]
fn attach_then_remove_attachment_round_trips() {
    let (mut engine, root, dir) = engine_with_empty_vault();
    let uuid = engine
        .create_entry(root, new_entry("x", "p"))
        .expect("create");
    engine
        .attach_file(uuid, "logo.png", b"PNGDATA".to_vec())
        .expect("attach");
    let entry = engine.entry(uuid).unwrap().unwrap();
    assert_eq!(entry.attachments.len(), 1);
    assert_eq!(entry.attachments[0].name, "logo.png");
    assert_eq!(entry.attachments[0].size, 7);

    engine.remove_attachment(uuid, "logo.png").expect("remove");
    let entry2 = engine.entry(uuid).unwrap().unwrap();
    assert!(
        entry2.attachments.is_empty(),
        "got {:?}",
        entry2.attachments
    );

    let path = dir.path().join("keys.db");
    engine.close().expect("close");
    // Blob row is not GC'd.
    let raw = raw_open(&path);
    let blob_ct: i64 = raw
        .query_row("SELECT COUNT(*) FROM attachment_blob", [], |r| r.get(0))
        .expect("count");
    assert_eq!(blob_ct, 1);
}

// ── group mutations ────────────────────────────────────────────────────

#[test]
fn create_group_and_update_group() {
    let (mut engine, root, _dir) = engine_with_empty_vault();
    let g = engine
        .create_group(
            root,
            NewGroupFields {
                name: "Work".into(),
                notes: String::new(),
                icon: IconRef::Builtin(1),
            },
        )
        .expect("create_group");
    engine
        .update_group(
            g,
            GroupUpdate {
                name: Some("Work2".into()),
                ..Default::default()
            },
        )
        .expect("update");
    let tree = engine.group_tree().expect("tree");
    let node = tree.iter().find(|n| n.uuid == g).expect("found");
    assert_eq!(node.name, "Work2");
}

#[test]
fn update_group_unknown_returns_not_found() {
    let (mut engine, _root, _dir) = engine_with_empty_vault();
    let err = engine
        .update_group(Uuid::new_v4(), GroupUpdate::default())
        .unwrap_err();
    assert!(matches!(
        err,
        keys_engine::EngineError::NotFound { entity: "group" }
    ));
}

#[test]
fn delete_group_removes_descendants_recursively() {
    let (mut engine, root, dir) = engine_with_empty_vault();
    let parent = engine
        .create_group(
            root,
            NewGroupFields {
                name: "P".into(),
                notes: String::new(),
                icon: IconRef::Builtin(0),
            },
        )
        .expect("create p");
    let child = engine
        .create_group(
            parent,
            NewGroupFields {
                name: "C".into(),
                notes: String::new(),
                icon: IconRef::Builtin(0),
            },
        )
        .expect("create c");
    let _e1 = engine
        .create_entry(parent, new_entry("e1", "p"))
        .expect("e1");
    let _e2 = engine
        .create_entry(child, new_entry("e2", "p"))
        .expect("e2");

    engine.delete_group(parent).expect("delete");
    let path = dir.path().join("keys.db");
    engine.close().expect("close");
    let raw = raw_open(&path);
    let grp_ct: i64 = raw
        .query_row(
            "SELECT COUNT(*) FROM \"group\" WHERE uuid IN (?1, ?2)",
            params![parent.to_string(), child.to_string()],
            |r| r.get(0),
        )
        .expect("count groups");
    assert_eq!(grp_ct, 0);
    let entry_ct: i64 = raw
        .query_row(
            "SELECT COUNT(*) FROM entry WHERE group_uuid IN (?1, ?2)",
            params![parent.to_string(), child.to_string()],
            |r| r.get(0),
        )
        .expect("count entries");
    assert_eq!(entry_ct, 0);
}

#[test]
fn delete_group_records_tombstones() {
    // Phase 5b: a group-cascade delete must tombstone every removed entry AND
    // group, or a peer that still holds them resurrects them on the next sync
    // (the entries re-parented to root). Mirrors `delete_entry_records_tombstone`
    // for the cascade path.
    let (mut engine, root, dir) = engine_with_empty_vault();
    let parent = engine
        .create_group(
            root,
            NewGroupFields {
                name: "P".into(),
                notes: String::new(),
                icon: IconRef::Builtin(0),
            },
        )
        .expect("create p");
    let child = engine
        .create_group(
            parent,
            NewGroupFields {
                name: "C".into(),
                notes: String::new(),
                icon: IconRef::Builtin(0),
            },
        )
        .expect("create c");
    let e1 = engine
        .create_entry(parent, new_entry("e1", "p"))
        .expect("e1");
    let e2 = engine
        .create_entry(child, new_entry("e2", "p"))
        .expect("e2");

    engine.delete_group(parent).expect("delete");
    let path = dir.path().join("keys.db");
    engine.close().expect("close");
    let raw = raw_open(&path);
    // All four uuids — both groups and both entries — must be tombstoned.
    let tomb_ct: i64 = raw
        .query_row(
            "SELECT COUNT(*) FROM meta_deleted_object WHERE uuid IN (?1, ?2, ?3, ?4)",
            params![
                parent.to_string(),
                child.to_string(),
                e1.to_string(),
                e2.to_string()
            ],
            |r| r.get(0),
        )
        .expect("count tombstones");
    assert_eq!(
        tomb_ct, 4,
        "every cascade-deleted entry and group is tombstoned"
    );
}

#[test]
fn move_group_changes_parent() {
    let (mut engine, root, _dir) = engine_with_empty_vault();
    let a = engine
        .create_group(
            root,
            NewGroupFields {
                name: "A".into(),
                notes: String::new(),
                icon: IconRef::Builtin(0),
            },
        )
        .expect("a");
    let b = engine
        .create_group(
            root,
            NewGroupFields {
                name: "B".into(),
                notes: String::new(),
                icon: IconRef::Builtin(0),
            },
        )
        .expect("b");
    engine.move_group(a, b).expect("move");
    let tree = engine.group_tree().expect("tree");
    let a_node = tree.iter().find(|n| n.uuid == a).expect("a");
    assert_eq!(a_node.parent_uuid, Some(b));
}

#[test]
fn move_group_rejects_cycle() {
    let (mut engine, root, _dir) = engine_with_empty_vault();
    let a = engine
        .create_group(
            root,
            NewGroupFields {
                name: "A".into(),
                notes: String::new(),
                icon: IconRef::Builtin(0),
            },
        )
        .expect("a");
    let b = engine
        .create_group(
            a,
            NewGroupFields {
                name: "B".into(),
                notes: String::new(),
                icon: IconRef::Builtin(0),
            },
        )
        .expect("b");
    // Try to move A under its own descendant B.
    let err = engine.move_group(a, b).unwrap_err();
    assert!(matches!(err, keys_engine::EngineError::CycleDetected));
    // And under itself.
    let err = engine.move_group(a, a).unwrap_err();
    assert!(matches!(err, keys_engine::EngineError::CycleDetected));
}

#[test]
fn recycle_group_without_bin_returns_not_found() {
    let (mut engine, root, _dir) = engine_with_empty_vault();
    let g = engine
        .create_group(
            root,
            NewGroupFields {
                name: "X".into(),
                notes: String::new(),
                icon: IconRef::Builtin(0),
            },
        )
        .expect("g");
    let err = engine.recycle_group(g).unwrap_err();
    assert!(matches!(
        err,
        keys_engine::EngineError::NotFound {
            entity: "recycle_bin"
        }
    ));
}

#[test]
fn recycle_group_moves_under_bin() {
    let (mut engine, root, dir) = engine_with_empty_vault();
    // Manually mark a group as the recycle bin via raw SQL.
    let bin = engine
        .create_group(
            root,
            NewGroupFields {
                name: "Bin".into(),
                notes: String::new(),
                icon: IconRef::Builtin(0),
            },
        )
        .expect("bin");
    let g = engine
        .create_group(
            root,
            NewGroupFields {
                name: "X".into(),
                notes: String::new(),
                icon: IconRef::Builtin(0),
            },
        )
        .expect("g");

    let path = dir.path().join("keys.db");
    engine.close().expect("close");
    let raw = raw_open(&path);
    raw.execute(
        "UPDATE \"group\" SET is_recycle_bin = 1 WHERE uuid = ?1",
        params![bin.to_string()],
    )
    .expect("mark bin");
    drop(raw);

    let mut engine =
        Engine::open(&path, &FixedKey(DB_KEY_BYTES), protector(), None).expect("reopen");
    engine.recycle_group(g).expect("recycle");
    let tree = engine.group_tree().expect("tree");
    let g_node = tree.iter().find(|n| n.uuid == g).expect("g");
    assert_eq!(g_node.parent_uuid, Some(bin));
}

#[test]
fn restore_group_moves_to_new_parent() {
    let (mut engine, root, _dir) = engine_with_empty_vault();
    let a = engine
        .create_group(
            root,
            NewGroupFields {
                name: "A".into(),
                notes: String::new(),
                icon: IconRef::Builtin(0),
            },
        )
        .expect("a");
    let b = engine
        .create_group(
            root,
            NewGroupFields {
                name: "B".into(),
                notes: String::new(),
                icon: IconRef::Builtin(0),
            },
        )
        .expect("b");
    let restore = engine.restore_group(a, Some(b)).expect("restore");
    assert_eq!(
        restore,
        GroupRestore {
            parent: b,
            placement: GroupRestorePlacement::ChosenParent,
        }
    );
    let tree = engine.group_tree().expect("tree");
    let a_node = tree.iter().find(|n| n.uuid == a).expect("a");
    assert_eq!(a_node.parent_uuid, Some(b));
}

#[test]
fn restore_group_goes_back_where_it_came_from() {
    let (mut engine, root, _dir) = engine_with_empty_vault();
    engine.set_recycle_bin(true, None).expect("enable");
    let finance = engine
        .create_group(root, group_fields("Finance"))
        .expect("g");
    let banking = engine
        .create_group(finance, group_fields("Banking"))
        .expect("g");
    let cards = engine
        .create_group(banking, group_fields("Cards"))
        .expect("g");
    let entry = engine.create_entry(cards, new_entry("x", "p")).expect("e");
    engine
        .discard_group(banking, PermanentDelete::Allow)
        .expect("to the bin");

    let restore = engine.restore_group(banking, None).expect("restore");
    assert_eq!(
        restore,
        GroupRestore {
            parent: finance,
            placement: GroupRestorePlacement::OriginalParent,
        }
    );
    assert_eq!(parent_of(&engine, banking), Some(finance));
    assert_eq!(parent_of(&engine, cards), Some(banking));
    assert!(!engine.entry(entry).unwrap().unwrap().is_recycled);
}

#[test]
fn restore_group_says_when_its_original_parent_is_unavailable() {
    // The parent it came from is gone, or in the bin itself: the group goes
    // to the top level, and the result says why.
    let (mut engine, root, _dir) = engine_with_empty_vault();
    engine.set_recycle_bin(true, None).expect("enable");
    let top_level = GroupRestore {
        parent: root,
        placement: GroupRestorePlacement::TopLevelOriginalUnavailable,
    };

    let finance = engine
        .create_group(root, group_fields("Finance"))
        .expect("g");
    let banking = engine
        .create_group(finance, group_fields("Banking"))
        .expect("g");
    engine
        .discard_group(banking, PermanentDelete::Allow)
        .expect("to the bin");
    engine
        .discard_group(finance, PermanentDelete::Allow)
        .expect("Finance to the bin too");
    assert_eq!(engine.restore_group(banking, None).unwrap(), top_level);
    assert_eq!(parent_of(&engine, banking), Some(root));

    let travel = engine
        .create_group(root, group_fields("Travel"))
        .expect("g");
    let flights = engine
        .create_group(travel, group_fields("Flights"))
        .expect("g");
    engine
        .discard_group(flights, PermanentDelete::Allow)
        .expect("to the bin");
    engine.delete_group(travel).expect("Travel gone");
    assert_eq!(engine.restore_group(flights, None).unwrap(), top_level);
    assert_eq!(parent_of(&engine, flights), Some(root));
}

#[test]
fn restoring_a_group_from_inside_a_deleted_group_goes_to_the_top_level() {
    // A group carried into the bin by its deleted parent came from that
    // parent, still in the bin. Its own recorded previous parent is from an
    // earlier, unrelated move: never restore there.
    let (mut engine, root, _dir) = engine_with_empty_vault();
    engine.set_recycle_bin(true, None).expect("enable");
    let elsewhere = engine
        .create_group(root, group_fields("Elsewhere"))
        .expect("g");
    let g = engine.create_group(root, group_fields("G")).expect("g");
    let s = engine
        .create_group(elsewhere, group_fields("S"))
        .expect("g");
    engine
        .move_group(s, g)
        .expect("S moved from Elsewhere into G");
    engine
        .discard_group(g, PermanentDelete::Allow)
        .expect("G to the bin");

    assert_eq!(
        engine.restore_group(s, None).unwrap(),
        GroupRestore {
            parent: root,
            placement: GroupRestorePlacement::TopLevelOriginalUnavailable,
        }
    );
    assert_eq!(parent_of(&engine, s), Some(root), "S is at the top level");
    assert_eq!(
        parent_of(&engine, g).map(|p| p.to_string()),
        engine.recycle_bin_uuid().unwrap(),
        "G stays in the bin"
    );
}

#[test]
fn restore_group_leaves_a_group_outside_the_bin_where_it_is() {
    let (mut engine, root, _dir) = engine_with_empty_vault();
    engine.set_recycle_bin(true, None).expect("enable");
    let bin: Uuid = engine
        .ensure_recycle_bin()
        .unwrap()
        .unwrap()
        .parse()
        .unwrap();
    let finance = engine
        .create_group(root, group_fields("Finance"))
        .expect("g");
    let not_in_bin = |parent| GroupRestore {
        parent,
        placement: GroupRestorePlacement::NotInBin,
    };
    assert_eq!(
        engine.restore_group(finance, None).unwrap(),
        not_in_bin(root)
    );
    assert_eq!(engine.restore_group(bin, None).unwrap(), not_in_bin(root));
    assert_eq!(parent_of(&engine, bin), Some(root), "the bin stays put");
    assert!(matches!(
        engine.restore_group(root, None).unwrap_err(),
        EngineError::CycleDetected
    ));
}

// ── perf ───────────────────────────────────────────────────────────────

#[test]
#[ignore = "perf benchmark; run via `--ignored` in release mode"]
fn mutation_perf_877_creates() {
    let (mut engine, root, _dir) = engine_with_empty_vault();
    let start = std::time::Instant::now();
    for i in 0..877 {
        let _ = engine
            .create_entry(root, new_entry(&format!("e{i}"), "pw"))
            .expect("create");
    }
    let elapsed = start.elapsed();
    let per = elapsed / 877;
    eprintln!("877 creates: {elapsed:?}, per: {per:?}");
    assert!(
        per < std::time::Duration::from_millis(10),
        "per-create > 10ms (got {per:?})"
    );
}

// ── tree integrity ─────────────────────────────────────────────────────

fn plain_group(name: &str) -> NewGroupFields {
    NewGroupFields {
        name: name.into(),
        notes: String::new(),
        icon: IconRef::Builtin(0),
    }
}

/// A group row the root can't reach (a detached two-group loop, the shape an
/// unchecked group move used to leave) makes projection refuse, so a save
/// can't write a vault that silently lacks that subtree; and a move into the
/// loop is refused rather than walking its ancestors for ever, while moving
/// one of its members to the root repairs it.
#[test]
fn a_detached_group_loop_is_refused_not_dropped_or_walked() {
    let (mut engine, root, dir) = engine_with_empty_vault();
    let outside = engine
        .create_group(root, plain_group("Outside"))
        .expect("outside");
    let a = engine.create_group(root, plain_group("A")).expect("a");
    let b = engine.create_group(a, plain_group("B")).expect("b");
    engine
        .create_entry(b, new_entry("Inside", "pw"))
        .expect("entry");
    engine.project_to_vault().expect("a sound tree projects");

    let path = dir.path().join("keys.db");
    engine.close().expect("close");
    let raw = raw_open(&path);
    raw.execute(
        "UPDATE \"group\" SET parent_uuid = ?1 WHERE uuid = ?2",
        params![b.to_string(), a.to_string()],
    )
    .expect("detach A and B into a loop");
    drop(raw);

    let mut engine =
        Engine::open(&path, &FixedKey(DB_KEY_BYTES), protector(), None).expect("reopen");
    let is_schema_invariant = |err: &keys_engine::EngineError| {
        matches!(
            err,
            keys_engine::EngineError::Projection(keys_engine::ProjectionError::SchemaInvariant(_))
        )
    };
    let err = engine.project_to_vault().unwrap_err();
    assert!(is_schema_invariant(&err), "{err:?}");
    let err = engine.move_group(outside, a).unwrap_err();
    assert!(is_schema_invariant(&err), "{err:?}");

    // Moving a member of the loop to the root breaks the loop; the depth
    // check measures the subtree the move takes, not the loop round again.
    engine
        .move_group(a, root)
        .expect("moving a loop member to the root repairs the tree");
    engine
        .project_to_vault()
        .expect("the repaired tree projects");
}

/// A peer copy that gives a nested group the root's UUID is refused whole,
/// before it can re-parent the root.
#[test]
fn ingest_peer_refuses_a_repeated_group_uuid() {
    let (mut engine, root, _dir) = engine_with_empty_vault();
    let a = engine.create_group(root, plain_group("A")).expect("a");
    let local = engine.project_to_vault().expect("project");
    let mut peer = local.clone();
    let nested = peer
        .root
        .groups
        .iter_mut()
        .find(|g| g.id.0 == a)
        .expect("A in the peer");
    nested.id = peer.root.id;

    let err = engine.ingest_peer("peer", &peer).unwrap_err();
    assert!(
        matches!(
            err,
            keys_engine::EngineError::Ingest(keys_engine::IngestError::DuplicateGroupId(u))
                if u == root
        ),
        "{err:?}"
    );
    let tree = engine.group_tree().expect("tree");
    let a_node = tree.iter().find(|n| n.uuid == a).expect("A");
    assert_eq!(a_node.parent_uuid, Some(root), "the tree is untouched");
}

/// A file whose root has no UUID takes one stamped from its master seed after
/// decoding, which the decoder's own repeat check can't see: a nested group
/// carrying that stamped UUID reaches the engine as a repeat. The ingest is
/// refused whole, and nothing reaches the mirror.
#[test]
fn ingest_refuses_a_nested_group_carrying_the_stamped_root_uuid() {
    use keepass_core::model::GroupId;

    let mut kdbx = fresh_kdbx(protector());
    let stamped = keys_engine::identity::stamped_root_uuid(&kdbx.outer_header().master_seed.0);
    let mut vault = kdbx.vault().clone();
    vault.root.id = GroupId(Uuid::nil());
    let mut nested = vault.root.clone();
    nested.groups.clear();
    nested.entries.clear();
    nested.id = GroupId(stamped);
    nested.name = "Nested".into();
    vault.root.groups.push(nested);
    kdbx.replace_vault(vault);

    let dir = tempfile::tempdir().expect("tempdir");
    let mut engine = Engine::open(
        &dir.path().join("keys.db"),
        &FixedKey(DB_KEY_BYTES),
        protector(),
        None,
    )
    .expect("open");
    let err = engine.ingest_from_kdbx(&kdbx).unwrap_err();
    assert!(
        matches!(
            err,
            keys_engine::EngineError::Ingest(keys_engine::IngestError::DuplicateGroupId(u))
                if u == stamped
        ),
        "{err:?}"
    );
    assert!(
        engine.group_tree().expect("tree").is_empty(),
        "nothing was written"
    );
}

/// Each copy's tree fits a vault file, but a merge can nest deeper. A peer
/// copy built in memory (so no decoder bounds it) chains 130 groups under
/// the root: every group that would land one level past the save limit moves,
/// with its subtree, to the top level, so the vault still saves.
#[test]
fn ingest_peer_reroots_groups_past_the_save_limit() {
    use keepass_core::model::GroupId;
    use keepass_core::xml::MAX_GROUP_DEPTH;

    const CHAIN: usize = 130;
    let (mut engine, root, _dir) = engine_with_empty_vault();
    let template = engine
        .create_group(root, plain_group("Template"))
        .expect("template");
    let local = engine.project_to_vault().expect("project");
    let mut peer = local.clone();
    let template = peer
        .root
        .groups
        .iter()
        .find(|g| g.id.0 == template)
        .expect("template in the peer")
        .clone();
    let ids: Vec<Uuid> = (0..CHAIN).map(|_| Uuid::new_v4()).collect();
    let mut chain = None;
    for (i, id) in ids.iter().enumerate().rev() {
        let mut group = template.clone();
        group.id = GroupId(*id);
        group.name = format!("C{i}");
        group.groups = chain.into_iter().collect();
        chain = Some(group);
    }
    peer.root.groups.push(chain.expect("a chain"));

    engine.ingest_peer("peer", &peer).expect("ingest peer");

    // C0 is at level 2, so C62 sits at the limit and C63 would be one past
    // it; re-rooted to level 2, its chain reaches the limit again at C125,
    // and C126 re-roots.
    let max = usize::try_from(MAX_GROUP_DEPTH).expect("fits");
    let rerooted = [max - 1, 2 * max - 2];
    let tree = engine.group_tree().expect("tree");
    let parent_of = |id: Uuid| {
        tree.iter()
            .find(|n| n.uuid == id)
            .expect("in the tree")
            .parent_uuid
    };
    for (i, id) in ids.iter().enumerate() {
        let expected = if i == 0 || rerooted.contains(&i) {
            root
        } else {
            ids[i - 1]
        };
        assert_eq!(parent_of(*id), Some(expected), "C{i}'s parent");
    }

    let mut out = fresh_kdbx(protector());
    out.replace_vault(engine.project_to_vault().expect("project"));
    out.save_to_bytes().expect("the merged tree saves");
}

// ── largest_attachments ────────────────────────────────────────────────

#[test]
fn largest_attachments_names_everything_that_holds_each() {
    let (mut engine, root, _dir) = engine_with_empty_vault();
    engine.set_recycle_bin(true, None).expect("enable");
    let first = engine
        .create_entry(root, new_entry("First", "p"))
        .expect("create");
    let second = engine
        .create_entry(root, new_entry("Second", "p"))
        .expect("create");
    engine
        .attach_file(first, "small.txt", b"small".to_vec())
        .expect("attach");
    engine
        .attach_file(first, "scan.png", b"a large scan".to_vec())
        .expect("attach");
    engine
        .attach_file(second, "copy.png", b"a large scan".to_vec())
        .expect("attach");
    engine.remove_attachment(first, "scan.png").expect("remove");
    engine
        .recycle_entry(second, PermanentDelete::Allow)
        .expect("recycle");

    let largest = engine.largest_attachments(10).expect("list");
    let sizes: Vec<u64> = largest.iter().map(|a| a.size).collect();
    assert_eq!(sizes, [12, 5], "largest first, a shared one once");
    let holder = |attachment: usize, entry: Uuid| {
        largest[attachment]
            .holders
            .iter()
            .find(|h| h.entry_uuid == entry)
            .expect("a holder")
            .clone()
    };
    assert_eq!(largest[0].holders.len(), 2);

    let old = holder(0, first);
    assert_eq!(
        (old.name.as_str(), old.entry_title.as_str()),
        ("scan.png", "First")
    );
    assert!(!old.on_entry && !old.is_recycled);
    assert_eq!(old.versions.len(), 1, "the version before the removal");

    let binned = holder(0, second);
    assert_eq!(binned.name, "copy.png");
    assert!(binned.on_entry && binned.is_recycled);

    assert!(holder(1, first).on_entry);
    assert_eq!(engine.largest_attachments(1).expect("list").len(), 1);

    // What it names is what frees the room.
    engine
        .delete_history_version(first, &old.versions[0])
        .expect("delete the version");
    engine.delete_entry(second).expect("delete");
    let left = engine.largest_attachments(10).expect("list");
    assert_eq!(left.len(), 1);
    assert_eq!(left[0].size, 5);
}
