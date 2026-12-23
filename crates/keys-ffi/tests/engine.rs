//! Integration tests for the [`keys_ffi::Engine`] FFI surface.

#![allow(clippy::doc_markdown)]
//!
//! Exercises the FFI shape directly via the Rust-side `Arc<dyn …>`
//! trait objects — uniffi's foreign-binding generation is out of scope
//! here (5.5 lands the Swift regen). These tests verify:
//!
//! - construction / close round-trips
//! - read methods return the expected Records
//! - mutation methods accept Records and return UUIDs
//! - reveal_password returns plaintext as a String
//! - observer bridge delivers events
//! - file-watcher bridge round-trips a synthetic event
//! - error mapping (WrongKey, NotFound, ResolutionMismatch)
//! - the four async slow ops (ingest, save, reconcile) complete
//! - Predicate FFI mirror round-trips through the engine
//! - conflict resolution end-to-end via the FFI surface

use std::sync::{Arc, Mutex};

use keys_ffi::{
    ChangeEvent, Engine, EngineError, EntrySave, FileWatcherEvent, IconRef, NewEntryFields,
    NewGroupFields, Page, Predicate, SidecarRebuildReason, VaultDataChangeObserver,
    VaultDbKeyProvider, VaultDbKeyProviderError, VaultFieldProtector, VaultFileWatcher,
    VaultFileWatcherObserver, VaultProtectorError,
};

const DB_KEY: [u8; 32] = [0x42; 32];
const SESSION_KEY: [u8; 32] = [0x9c; 32];
const KDBX_PASSWORD: &str = "test-password";

struct FixedDbKey;
impl VaultDbKeyProvider for FixedDbKey {
    fn acquire_db_key(&self) -> Result<Vec<u8>, VaultDbKeyProviderError> {
        Ok(DB_KEY.to_vec())
    }
    fn delete_db_key(&self) -> Result<(), VaultDbKeyProviderError> {
        Ok(())
    }
}

struct WrongDbKey;
impl VaultDbKeyProvider for WrongDbKey {
    fn acquire_db_key(&self) -> Result<Vec<u8>, VaultDbKeyProviderError> {
        Ok([0u8; 32].to_vec())
    }
    fn delete_db_key(&self) -> Result<(), VaultDbKeyProviderError> {
        Ok(())
    }
}

struct FailingDbKey;
impl VaultDbKeyProvider for FailingDbKey {
    fn acquire_db_key(&self) -> Result<Vec<u8>, VaultDbKeyProviderError> {
        Err(VaultDbKeyProviderError::KeyUnavailable(
            "synthetic keychain-locked failure".into(),
        ))
    }
    fn delete_db_key(&self) -> Result<(), VaultDbKeyProviderError> {
        Ok(())
    }
}

/// A db-key provider that records whether `delete_db_key` was invoked —
/// the assertion surface for `purge_vault_local_data` driving the
/// key-deletion half of teardown.
struct RecordingDbKey {
    deleted: std::sync::Arc<std::sync::atomic::AtomicBool>,
}
impl VaultDbKeyProvider for RecordingDbKey {
    fn acquire_db_key(&self) -> Result<Vec<u8>, VaultDbKeyProviderError> {
        Ok(DB_KEY.to_vec())
    }
    fn delete_db_key(&self) -> Result<(), VaultDbKeyProviderError> {
        self.deleted
            .store(true, std::sync::atomic::Ordering::SeqCst);
        Ok(())
    }
}

struct FixedProtector;
impl VaultFieldProtector for FixedProtector {
    fn acquire_session_key(&self) -> Result<Vec<u8>, VaultProtectorError> {
        Ok(SESSION_KEY.to_vec())
    }
}

/// A protector that hands back a *different*, perfectly valid session
/// key — the headless stand-in for a keystore that re-provisioned the
/// key wrapping a populated sidecar. Distinct from [`FailingProtector`],
/// which cannot produce a key at all: telling those two apart is the
/// whole point of the open-time probe.
struct RotatedProtector;
impl VaultFieldProtector for RotatedProtector {
    fn acquire_session_key(&self) -> Result<Vec<u8>, VaultProtectorError> {
        Ok([0x11u8; 32].to_vec())
    }
}

struct FailingProtector;
impl VaultFieldProtector for FailingProtector {
    fn acquire_session_key(&self) -> Result<Vec<u8>, VaultProtectorError> {
        Err(VaultProtectorError::KeyUnavailable(
            "synthetic field-protector failure".into(),
        ))
    }
}

fn open_fresh_engine(db_path: &std::path::Path) -> Arc<Engine> {
    Engine::open(
        db_path.to_string_lossy().into_owned(),
        Arc::new(FixedDbKey),
        Arc::new(FixedProtector),
        None,
    )
    .expect("open engine")
}

/// Build a fresh KDBX file on disk via keys-engine's own keepass-core
/// helpers. Returns the path.
fn seed_kdbx(path: &std::path::Path) {
    use keepass_core::CompositeKey;
    use keepass_core::kdbx::Kdbx;
    use keepass_core::model::{NewEntry, NewGroup};
    use secrecy::SecretString;
    let composite = CompositeKey::from_password(KDBX_PASSWORD.as_bytes());
    let mut kdbx = Kdbx::create_empty_v4(&composite, "test").expect("create");
    let root = kdbx.vault().root.id;
    let logins = kdbx
        .add_group(root, NewGroup::new("Logins"))
        .expect("add group");
    kdbx.add_entry(
        logins,
        NewEntry::new("acme")
            .username("alice")
            .url("https://example.com/")
            .password(SecretString::from("Tr0ub4dor&3")),
    )
    .expect("add entry");
    let bytes = kdbx.save_to_bytes().expect("save bytes");
    std::fs::write(path, bytes).expect("write");
}

#[test]
fn engine_open_close_round_trip() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("keys.db");
    let engine = open_fresh_engine(&db_path);
    engine.close().expect("close ok");
    // Idempotent — close again
    engine.close().expect("close idempotent");
    // Reads after close should fail with NotFound { entity = "engine" }
    let err = engine.group_tree().expect_err("read after close fails");
    matches!(err, EngineError::NotFound { ref entity } if entity == "engine")
        .then_some(())
        .expect("NotFound engine");
}

#[test]
fn purge_vault_local_data_destroys_sidecar_and_deletes_key() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use keys_ffi::purge_vault_local_data;

    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("keys.db");

    // Open then close so the SQLCipher file is real on disk (schema +
    // migrations write pages) with no live handle — the state a vault
    // is in at teardown time.
    open_fresh_engine(&db_path).close().expect("close");
    assert!(db_path.exists(), "mirror sidecar must exist before purge");

    // Purge: deletes the sidecar file(s) AND invokes the key provider's
    // delete_db_key (the engine owns the sequence; the provider the
    // mechanism).
    let deleted = Arc::new(AtomicBool::new(false));
    let provider = Arc::new(RecordingDbKey {
        deleted: deleted.clone(),
    });
    let removed =
        purge_vault_local_data(db_path.to_string_lossy().into_owned(), provider).expect("purge ok");

    // 0. a populated mirror reports at least the base DB file unlinked —
    //    the non-zero "something was actually here" signal.
    assert!(
        removed >= 1,
        "purge of a populated mirror must report >= 1 sidecar removed, got {removed}",
    );

    // 1. the encrypted sidecar is gone from disk (incl. WAL siblings).
    assert!(!db_path.exists(), "mirror sidecar must be gone after purge");
    let wal = db_path.with_file_name("keys.db-wal");
    let shm = db_path.with_file_name("keys.db-shm");
    assert!(!wal.exists(), "WAL sidecar must be gone after purge");
    assert!(!shm.exists(), "SHM sidecar must be gone after purge");

    // 2. the db key deletion was driven through the provider.
    assert!(
        deleted.load(Ordering::SeqCst),
        "purge must invoke the key provider's delete_db_key",
    );
}

/// Regression: when a foreign-implemented `VaultDbKeyProvider` throws
/// `KeyUnavailable`, uniffi must be able to **lift** the error across
/// the FFI boundary. Prior to removing `#[uniffi(flat_error)]` from
/// `VaultDbKeyProviderError`, this path panicked at runtime with
/// "Can't lift flat errors" — flat-error enums can only be lowered
/// (Rust-throws-to-foreign), not lifted (foreign-throws-to-Rust).
///
/// The bug was latent because in-process Rust callers like this test
/// also exercise the lift path via the `BridgeDbKeyProvider` adapter,
/// so a regression here catches it without needing the full Swift
/// round-trip. The original panic surfaced from the macOS app's
/// xcodebuild sandbox where the Keychain write was denied and the
/// Swift `SqliteKeyProvider` threw `KeyUnavailable`.
#[test]
fn engine_open_surfaces_db_key_provider_failure() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("keys.db");
    let err = Engine::open(
        db_path.to_string_lossy().into_owned(),
        Arc::new(FailingDbKey),
        Arc::new(FixedProtector),
        None,
    )
    .expect_err("open must surface the provider failure, not panic");
    match err {
        EngineError::KeyProvider(msg) => {
            assert!(
                msg.contains("synthetic keychain-locked failure"),
                "key-provider error must carry the implementation-supplied detail; got: {msg}",
            );
        }
        other => panic!("expected EngineError::KeyProvider, got {other:?}"),
    }
}

/// Regression: when a foreign-implemented `VaultFieldProtector` throws
/// `KeyUnavailable`, uniffi must be able to **lift** the error across
/// the FFI boundary. Prior to removing `#[uniffi(flat_error)]` from
/// `VaultProtectorError`, this path panicked at runtime with
/// "Can't lift flat errors" — flat-error enums can only be lowered
/// (Rust-throws-to-foreign), not lifted (foreign-throws-to-Rust).
///
/// Sibling fix to PR #89 (which addressed `VaultDbKeyProviderError`);
/// the protector trait has the same `with_foreign` + flat_error shape
/// and the same latent panic. Driven via `ingest_from_kdbx` because
/// that's the first surface that wraps protected fields under the
/// session key.
#[tokio::test(flavor = "multi_thread")]
async fn engine_ingest_surfaces_field_protector_failure() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("keys.db");
    let kdbx_path = dir.path().join("vault.kdbx");
    seed_kdbx(&kdbx_path);
    let engine = Engine::open(
        db_path.to_string_lossy().into_owned(),
        Arc::new(FixedDbKey),
        Arc::new(FailingProtector),
        None,
    )
    .expect("open engine");
    let err = engine
        .ingest_from_kdbx(
            kdbx_path.to_string_lossy().into_owned(),
            KDBX_PASSWORD.to_owned(),
        )
        .await
        .expect_err("ingest must surface the protector failure, not panic");
    match err {
        EngineError::FieldProtector(msg) | EngineError::Internal(msg) => {
            assert!(
                msg.contains("synthetic field-protector failure"),
                "protector error must carry the implementation-supplied detail; got: {msg}",
            );
        }
        other => panic!("expected EngineError::FieldProtector or Internal, got {other:?}"),
    }
}

#[test]
fn engine_error_mapping_wrong_key() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("keys.db");
    // First open with FixedDbKey to create + bind a key
    let engine = open_fresh_engine(&db_path);
    engine.close().expect("close");
    // Try to reopen with the wrong key
    let err = Engine::open(
        db_path.to_string_lossy().into_owned(),
        Arc::new(WrongDbKey),
        Arc::new(FixedProtector),
        None,
    )
    .expect_err("must fail");
    assert!(matches!(err, EngineError::WrongKey), "got {err:?}");
}

#[test]
fn engine_error_mapping_not_found() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("keys.db");
    let engine = open_fresh_engine(&db_path);
    // Well-formed UUID but no row → engine returns Ok(None) for entry()
    let nil = uuid::Uuid::nil().to_string();
    let result = engine.entry(nil).expect("query ok");
    assert!(result.is_none());
    // Malformed UUID surfaces as NotFound { entity = "entry" }
    let err = engine
        .entry("not-a-uuid".to_owned())
        .expect_err("must fail");
    matches!(err, EngineError::NotFound { ref entity } if entity == "entry")
        .then_some(())
        .expect("NotFound entry");
}

#[tokio::test(flavor = "multi_thread")]
async fn engine_async_ingest_completes() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("keys.db");
    let kdbx_path = dir.path().join("vault.kdbx");
    seed_kdbx(&kdbx_path);
    let engine = open_fresh_engine(&db_path);
    engine
        .ingest_from_kdbx(
            kdbx_path.to_string_lossy().into_owned(),
            KDBX_PASSWORD.to_owned(),
        )
        .await
        .expect("ingest");
    // Now there should be at least one entry visible
    let entries = engine
        .list_entries(
            None,
            Page {
                offset: 0,
                limit: 100,
            },
        )
        .expect("list");
    assert!(!entries.is_empty(), "ingest produced no entries");
}

/// Engine-side setup for the unsigned-owed-mirror test: ingest the seeded
/// file WITHOUT recording its signature, then make an unsaved mutation —
/// a state the FFI's own ingest (which always records) can't produce.
fn build_unsigned_mirror_owing_a_write(
    db_path: &std::path::Path,
    kdbx_path: &std::path::Path,
    unsaved_title: &str,
) {
    use keepass_core::CompositeKey;
    use keepass_core::kdbx::Kdbx;
    use keepass_core::protector::{FieldProtector, ProtectorError, SessionKey};
    use keys_engine::{DbKey, KeyProvider, KeyProviderError};
    use secrecy::SecretString;

    #[derive(Debug)]
    struct EngineDbKey;
    impl KeyProvider for EngineDbKey {
        fn acquire_db_key(&self) -> Result<DbKey, KeyProviderError> {
            Ok(DbKey::from_bytes(DB_KEY))
        }
    }
    #[derive(Debug)]
    struct EngineProtector;
    impl FieldProtector for EngineProtector {
        fn acquire_session_key(&self) -> Result<SessionKey, ProtectorError> {
            Ok(SessionKey::from_bytes(SESSION_KEY))
        }
    }

    {
        let protector: Arc<dyn FieldProtector> = Arc::new(EngineProtector);
        let kdbx = Kdbx::open(kdbx_path)
            .expect("open")
            .read_header()
            .expect("header")
            .unlock_with_protector(
                &CompositeKey::from_password(KDBX_PASSWORD.as_bytes()),
                Some(protector.clone()),
            )
            .expect("unlock");
        let mut engine =
            keys_engine::Engine::open(db_path, &EngineDbKey, protector, None).expect("open");
        engine.ingest_from_kdbx(&kdbx).expect("ingest");
        engine
            .create_entry(
                kdbx.vault().root.id.0,
                keys_engine::NewEntryFields {
                    title: unsaved_title.to_owned(),
                    username: String::new(),
                    url: String::new(),
                    notes: String::new(),
                    password: SecretString::from("pw"),
                    icon: keys_engine::IconRef::Builtin(0),
                    custom_fields: Vec::new(),
                    tags: Vec::new(),
                },
            )
            .expect("unsaved mutation");
        assert!(engine.kdbx_state_signature().expect("sig").is_none());
        assert!(engine.persistence_state().expect("state").is_dirty());
    }
}

/// An unsigned mirror that owes the file a write is not "fresh":
/// `sync_with_disk` must bring it current with the non-destructive
/// reconcile, never by ingesting over it. The FFI ingest always records
/// a signature, so this state is built engine-side and then opened.
#[tokio::test(flavor = "multi_thread")]
async fn sync_with_disk_reconciles_an_unsigned_mirror_that_owes_a_write() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("keys.db");
    let kdbx_path = dir.path().join("vault.kdbx");
    seed_kdbx(&kdbx_path);

    let unsaved_title = "only-in-the-mirror";
    build_unsigned_mirror_owing_a_write(&db_path, &kdbx_path, unsaved_title);

    let engine = open_fresh_engine(&db_path);
    let outcome = engine
        .sync_with_disk(
            kdbx_path.to_string_lossy().into_owned(),
            KDBX_PASSWORD.to_owned(),
            None,
            None,
            None,
        )
        .await
        .expect("sync_with_disk must bring the mirror current, not refuse");
    assert!(
        !matches!(outcome, keys_ffi::SyncWithDiskFfi::FreshIngest),
        "an unsigned dirty mirror was treated as fresh: {outcome:?}"
    );
    let entries = engine
        .list_entries(
            None,
            Page {
                offset: 0,
                limit: 100,
            },
        )
        .expect("list");
    assert!(
        entries.iter().any(|e| e.title == unsaved_title),
        "the unsaved mutation did not survive sync_with_disk"
    );

    // Contract: the owed write stays visible for the save orchestrator...
    assert!(
        engine.persistence_state().expect("state").is_dirty,
        "the owed write must stay visible after sync_with_disk"
    );
    // ...and its flush persists the entry to the FILE and signs the mirror.
    engine
        .save_to_kdbx(
            kdbx_path.to_string_lossy().into_owned(),
            KDBX_PASSWORD.to_owned(),
            None,
        )
        .await
        .expect("flush the owed write");
    assert!(!engine.persistence_state().expect("state").is_dirty);
    assert!(engine.kdbx_state_signature().expect("sig").is_some());

    let reader = open_fresh_engine(&dir.path().join("reader.db"));
    reader
        .ingest_from_kdbx(
            kdbx_path.to_string_lossy().into_owned(),
            KDBX_PASSWORD.to_owned(),
        )
        .await
        .expect("fresh reader ingest");
    let on_disk = reader
        .list_entries(
            None,
            Page {
                offset: 0,
                limit: 100,
            },
        )
        .expect("list");
    assert!(
        on_disk.iter().any(|e| e.title == unsaved_title),
        "the owed write never reached the vault file"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn engine_list_entries_via_ffi() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("keys.db");
    let kdbx_path = dir.path().join("vault.kdbx");
    seed_kdbx(&kdbx_path);
    let engine = open_fresh_engine(&db_path);
    engine
        .ingest_from_kdbx(
            kdbx_path.to_string_lossy().into_owned(),
            KDBX_PASSWORD.to_owned(),
        )
        .await
        .expect("ingest");
    let entries = engine
        .list_entries(
            None,
            Page {
                offset: 0,
                limit: 100,
            },
        )
        .expect("list");
    let acme = entries
        .iter()
        .find(|e| e.title == "acme")
        .expect("acme entry");
    assert_eq!(acme.username, "alice");
    assert_eq!(acme.url, "https://example.com/");
    // UUID round-trips as a canonical string
    let _ = uuid::Uuid::parse_str(&acme.uuid).expect("uuid parses");
    // Summary widening: notes + created_at + accessed_at cross the FFI
    // boundary so Keys-Mac's list view can drive sort/section/search
    // narrowing without a per-row `engine.entry()` round-trip.
    // `seed_kdbx` doesn't set notes — the field still exists, just empty.
    assert_eq!(acme.notes, "");
    assert!(
        acme.created_at > 0,
        "created_at populated by ingest (got {})",
        acme.created_at
    );
    assert!(
        acme.accessed_at > 0,
        "accessed_at populated by ingest (got {})",
        acme.accessed_at
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn engine_reveal_password_returns_plaintext() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("keys.db");
    let kdbx_path = dir.path().join("vault.kdbx");
    seed_kdbx(&kdbx_path);
    let engine = open_fresh_engine(&db_path);
    engine
        .ingest_from_kdbx(
            kdbx_path.to_string_lossy().into_owned(),
            KDBX_PASSWORD.to_owned(),
        )
        .await
        .expect("ingest");
    let entries = engine
        .list_entries(
            None,
            Page {
                offset: 0,
                limit: 100,
            },
        )
        .expect("list");
    let acme = entries.iter().find(|e| e.title == "acme").unwrap();
    let plaintext = engine.reveal_password(acme.uuid.clone()).expect("reveal");
    assert_eq!(plaintext, "Tr0ub4dor&3");
}

fn make_group_and_entry(engine: &Engine) -> (String, String) {
    let tree = engine.group_tree().expect("tree");
    let root = tree.iter().find(|g| g.parent_uuid.is_none()).expect("root");
    let group_uuid = engine
        .create_group(
            root.uuid.clone(),
            NewGroupFields {
                name: "Test".into(),
                notes: String::new(),
                icon: IconRef::Builtin { index: 0 },
            },
        )
        .expect("create group");
    let entry_uuid = engine
        .create_entry(
            group_uuid.clone(),
            NewEntryFields {
                title: "Title".into(),
                username: "user".into(),
                url: String::new(),
                notes: String::new(),
                password: "p".into(),
                icon: IconRef::Builtin { index: 0 },
                custom_fields: vec![],
                tags: vec![],
            },
        )
        .expect("create entry");
    (group_uuid, entry_uuid)
}

#[test]
fn engine_create_entry_returns_uuid_string() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("keys.db");
    let kdbx_path = dir.path().join("vault.kdbx");
    seed_kdbx(&kdbx_path);
    let engine = open_fresh_engine(&db_path);
    // We need the group_tree to exist — ingest is async, so do it via
    // a small blocking helper. Use the keys-engine path directly via
    // a separate tokio runtime.
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        engine
            .ingest_from_kdbx(
                kdbx_path.to_string_lossy().into_owned(),
                KDBX_PASSWORD.to_owned(),
            )
            .await
            .expect("ingest");
    });
    let (_, entry_uuid) = make_group_and_entry(&engine);
    let parsed = uuid::Uuid::parse_str(&entry_uuid).expect("returned uuid parses");
    assert!(!parsed.is_nil());
}

/// The engine side of `save_entry`'s revision check is tested in
/// keys-engine; this is the seam's own part: a `base_revision` that isn't
/// one is refused by name, and a stale one surfaces as
/// `EntryChangedSinceRead`, with nothing written either way.
#[test]
fn engine_save_entry_names_a_malformed_or_stale_revision() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("keys.db");
    let kdbx_path = dir.path().join("vault.kdbx");
    seed_kdbx(&kdbx_path);
    let engine = open_fresh_engine(&db_path);
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        engine
            .ingest_from_kdbx(
                kdbx_path.to_string_lossy().into_owned(),
                KDBX_PASSWORD.to_owned(),
            )
            .await
            .expect("ingest");
    });
    let (_, entry_uuid) = make_group_and_entry(&engine);
    let save = |base_revision: Vec<u8>| EntrySave {
        title: "Title".into(),
        username: "mine".into(),
        url: String::new(),
        notes: String::new(),
        password: "p".into(),
        icon: IconRef::Builtin { index: 0 },
        expires_at: None,
        custom_fields: vec![],
        tags: vec![],
        base_revision,
    };
    let read = engine.entry_revision(entry_uuid.clone()).expect("revision");
    assert_eq!(read.len(), 32);

    assert!(matches!(
        engine.save_entry(entry_uuid.clone(), save(read[..31].to_vec())),
        Err(EngineError::InvalidEntryRevision)
    ));
    let mut stale = read.clone();
    stale[0] ^= 1;
    assert!(matches!(
        engine.save_entry(entry_uuid.clone(), save(stale)),
        Err(EngineError::EntryChangedSinceRead)
    ));
    assert_eq!(
        engine.entry_revision(entry_uuid.clone()).expect("revision"),
        read,
        "refused saves wrote nothing"
    );
    engine
        .save_entry(entry_uuid.clone(), save(read.clone()))
        .expect("a save from the current revision");
    assert_ne!(engine.entry_revision(entry_uuid).expect("revision"), read);
}

#[derive(Default)]
struct RecordingObserver {
    events: Mutex<Vec<ChangeEvent>>,
}
impl VaultDataChangeObserver for RecordingObserver {
    fn on_event(&self, event: ChangeEvent) {
        self.events.lock().unwrap().push(event);
    }
}

#[test]
fn engine_observer_bridge_receives_events() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("keys.db");
    let kdbx_path = dir.path().join("vault.kdbx");
    seed_kdbx(&kdbx_path);
    let engine = open_fresh_engine(&db_path);
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        engine
            .ingest_from_kdbx(
                kdbx_path.to_string_lossy().into_owned(),
                KDBX_PASSWORD.to_owned(),
            )
            .await
            .expect("ingest");
    });
    let observer = Arc::new(RecordingObserver::default());
    engine
        .set_observer(observer.clone() as Arc<dyn VaultDataChangeObserver>)
        .expect("set observer");
    let _ = make_group_and_entry(&engine);
    let events = observer.events.lock().unwrap();
    // We should have at least one GroupsAdded and one EntriesAdded
    assert!(
        events
            .iter()
            .any(|e| matches!(e, ChangeEvent::GroupsAdded { .. })),
        "expected GroupsAdded in {events:?}",
    );
    assert!(
        events
            .iter()
            .any(|e| matches!(e, ChangeEvent::EntriesAdded { .. })),
        "expected EntriesAdded in {events:?}",
    );
}

/// Test FileWatcher bridge — install a foreign watcher, drive a
/// synthetic event through it, and assert it reaches the engine's
/// internal observer (we observe via VaultState transitions).
#[derive(Default)]
struct TestFileWatcher {
    observer: Mutex<Option<Arc<dyn VaultFileWatcherObserver>>>,
}
impl VaultFileWatcher for TestFileWatcher {
    fn set_observer(&self, observer: Option<Arc<dyn VaultFileWatcherObserver>>) {
        *self.observer.lock().unwrap() = observer;
    }
}

#[test]
fn engine_file_watcher_bridge_round_trips() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("keys.db");
    let watcher = Arc::new(TestFileWatcher::default());
    let engine = Engine::open(
        db_path.to_string_lossy().into_owned(),
        Arc::new(FixedDbKey),
        Arc::new(FixedProtector),
        Some(watcher.clone() as Arc<dyn VaultFileWatcher>),
    )
    .expect("open");
    // The engine installs its internal observer on open via the
    // bridge — verify by firing an `Unavailable` event and watching
    // VaultState transition.
    let obs = watcher.observer.lock().unwrap().clone();
    let obs = obs.expect("engine installed observer through bridge");
    obs.on_event(FileWatcherEvent::Unavailable {
        reason: "test-disconnect".into(),
    });
    let state = engine.state().expect("state");
    assert!(
        matches!(
            state,
            keys_ffi::VaultState::DisconnectedFileUnreadable { .. }
        ),
        "got {state:?}",
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn engine_async_save_completes() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("keys.db");
    let kdbx_path = dir.path().join("vault.kdbx");
    seed_kdbx(&kdbx_path);
    let engine = open_fresh_engine(&db_path);
    engine
        .ingest_from_kdbx(
            kdbx_path.to_string_lossy().into_owned(),
            KDBX_PASSWORD.to_owned(),
        )
        .await
        .expect("ingest");
    engine
        .save_to_kdbx(
            kdbx_path.to_string_lossy().into_owned(),
            KDBX_PASSWORD.to_owned(),
            None,
        )
        .await
        .expect("save");
}

#[tokio::test(flavor = "multi_thread")]
async fn engine_async_reconcile_completes() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("keys.db");
    let kdbx_path = dir.path().join("vault.kdbx");
    seed_kdbx(&kdbx_path);
    let engine = open_fresh_engine(&db_path);
    engine
        .ingest_from_kdbx(
            kdbx_path.to_string_lossy().into_owned(),
            KDBX_PASSWORD.to_owned(),
        )
        .await
        .expect("ingest");
    // First save so common-ancestor is set
    engine
        .save_to_kdbx(
            kdbx_path.to_string_lossy().into_owned(),
            KDBX_PASSWORD.to_owned(),
            None,
        )
        .await
        .expect("save");
    // Reconcile with unchanged disk → NoChange or Applied
    let result = engine
        .reconcile_with_disk_park_conflicts(
            kdbx_path.to_string_lossy().into_owned(),
            KDBX_PASSWORD.to_owned(),
        )
        .await
        .expect("reconcile");
    // NoChange or Applied (a save_to_kdbx writes the projection, which
    // is structurally identical to local).
    assert!(
        matches!(
            result,
            keys_ffi::ParkConflictsResultFfi::NoChange
                | keys_ffi::ParkConflictsResultFfi::Applied { .. }
        ),
        "got {result:?}",
    );
}

#[test]
fn engine_predicate_serialisation_round_trip() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("keys.db");
    let engine = open_fresh_engine(&db_path);
    // Build a non-trivial predicate via the FFI mirror.
    let pred = Predicate::And {
        predicates: vec![
            Predicate::TagEquals {
                tag: "banking".into(),
            },
            Predicate::Not {
                predicates: vec![Predicate::Expired],
            },
            Predicate::ModifiedWithin {
                duration_secs: 86_400 * 7,
            },
        ],
    };
    let id = engine
        .create_smart_folder("Test Folder".into(), pred.clone())
        .expect("create folder");
    let fetched = engine.smart_folder(id).expect("fetch").expect("some");
    assert_eq!(fetched.name, "Test Folder");
    assert!(fetched.evaluable);
    // Round-trip check: shape of the decoded mirror should match what
    // we pushed (And with 3 children).
    match fetched.predicate {
        Predicate::And { predicates } => assert_eq!(predicates.len(), 3),
        other => panic!("expected And, got {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn engine_conflict_resolution_apply_not_found() {
    // No real conflict in this lightweight test — exercise the FFI
    // path to apply_conflict_resolution with an unknown id and confirm
    // it surfaces NotFound (rather than panicking through the
    // ResolutionFfi → KmResolution conversion).
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("keys.db");
    let engine = open_fresh_engine(&db_path);
    let err = engine
        .apply_conflict_resolution(
            9999,
            keys_ffi::ResolutionFfi::new(vec![], vec![], vec![], vec![]),
        )
        .await
        .expect_err("must fail");
    assert!(
        matches!(err, EngineError::NotFound { ref entity } if entity == "conflict_payload"),
        "got {err:?}",
    );
}

#[tokio::test(flavor = "multi_thread")]
#[allow(clippy::too_many_lines)]
async fn engine_pending_conflict_peek_then_apply() {
    use keepass_core::CompositeKey;
    use keepass_core::kdbx::Kdbx;
    use keepass_core::model::{EntryId, HistoryPolicy};
    use keys_ffi::{
        ConflictSideFfi, DeleteEditChoiceEntryFfi, EngineEntryUpdate, EntryAttachmentChoiceFfi,
        EntryFieldChoiceFfi, EntryIconChoiceFfi, FieldChoiceFfi, ResolutionFfi,
    };

    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("keys.db");
    let kdbx_path = dir.path().join("vault.kdbx");
    seed_kdbx(&kdbx_path);
    let engine = open_fresh_engine(&db_path);

    // Ingest + first save to set the common ancestor.
    engine
        .ingest_from_kdbx(
            kdbx_path.to_string_lossy().into_owned(),
            KDBX_PASSWORD.to_owned(),
        )
        .await
        .expect("ingest");
    engine
        .save_to_kdbx(
            kdbx_path.to_string_lossy().into_owned(),
            KDBX_PASSWORD.to_owned(),
            None,
        )
        .await
        .expect("save");

    // Grab the seed entry's uuid via the projection.
    let summaries = engine
        .list_entries(
            None,
            Page {
                offset: 0,
                limit: 100,
            },
        )
        .expect("entries");
    let target = summaries
        .iter()
        .find(|e| e.title == "acme")
        .expect("seed entry present")
        .clone();

    // Local edit: change the title.
    engine
        .update_entry(
            target.uuid.clone(),
            EngineEntryUpdate {
                title: Some("local-title".into()),
                ..Default::default()
            },
        )
        .expect("local update");
    // An unprotected login-code secret, which the payload must withhold.
    let login_code = "KEYSTESTLOGINCODE";
    engine
        .set_non_protected_custom_field(
            target.uuid.clone(),
            "otp".to_owned(),
            login_code.to_owned(),
        )
        .expect("local otp");

    // Disk edit: open the kdbx independently and change the same entry's title.
    let composite = CompositeKey::from_password(KDBX_PASSWORD.as_bytes());
    let mut disk_kdbx = Kdbx::open(&kdbx_path)
        .expect("open kdbx")
        .read_header()
        .expect("header")
        .unlock(&composite)
        .expect("unlock");
    let uuid = uuid::Uuid::parse_str(&target.uuid).expect("parse uuid");
    disk_kdbx
        .edit_entry(EntryId(uuid), HistoryPolicy::Snapshot, |e| {
            e.set_title("disk-title");
        })
        .expect("disk edit");
    let bytes = disk_kdbx.save_to_bytes().expect("save bytes");
    std::fs::write(&kdbx_path, &bytes).expect("write");

    // Reconcile — the concurrent edit is held as owner rows; the
    // resolver-open path rebuilds + stashes the rich payload.
    engine
        .reconcile_with_disk_park_conflicts(
            kdbx_path.to_string_lossy().into_owned(),
            KDBX_PASSWORD.to_owned(),
        )
        .await
        .expect("park reconcile");
    let conflict_id = engine
        .held_conflict_payload(
            kdbx_path.to_string_lossy().into_owned(),
            KDBX_PASSWORD.to_owned(),
            None,
        )
        .await
        .expect("held payload")
        .expect("a conflict is held")
        .id;

    // FFI peek — twice, same shape.
    let first = engine
        .pending_conflict(conflict_id)
        .expect("peek ok")
        .expect("payload present");
    assert_eq!(first.id, conflict_id);
    assert_eq!(first.entry_conflicts.len(), 1, "single entry in conflict");
    let entry_conflict = &first.entry_conflicts[0];
    assert_eq!(entry_conflict.entry_uuid, target.uuid);
    assert_eq!(entry_conflict.local.title, "local-title");
    assert_eq!(entry_conflict.remote.title, "disk-title");
    assert!(
        entry_conflict.field_deltas.iter().any(|d| d.key == "Title"),
        "Title delta present in {:?}",
        entry_conflict.field_deltas,
    );
    let otp = entry_conflict
        .local
        .custom_fields
        .iter()
        .find(|f| f.name == "otp")
        .expect("the field is still listed");
    assert_eq!(otp.value, "", "a login-code secret is withheld");
    assert!(
        otp.is_protected,
        "a withheld field is marked, so its blank isn't taken for its value"
    );
    assert!(
        !format!("{first:?}").contains("local-title"),
        "printing a payload shows no values",
    );
    assert_eq!(
        engine
            .reveal_conflict_local_field(conflict_id, target.uuid.clone(), "otp".to_owned())
            .expect("reveal"),
        login_code,
        "and is still read on demand",
    );

    let second = engine
        .pending_conflict(conflict_id)
        .expect("peek again ok")
        .expect("payload still present");
    assert_eq!(
        second.entry_conflicts.len(),
        first.entry_conflicts.len(),
        "peek is idempotent",
    );

    // Build a resolution: take remote on Title.
    let resolution = ResolutionFfi::new(
        vec![EntryFieldChoiceFfi::new(
            target.uuid.clone(),
            vec![FieldChoiceFfi::new("Title", ConflictSideFfi::Remote)],
        )],
        Vec::<EntryAttachmentChoiceFfi>::new(),
        Vec::<EntryIconChoiceFfi>::new(),
        Vec::<DeleteEditChoiceEntryFfi>::new(),
    );

    engine
        .apply_conflict_resolution(conflict_id, resolution)
        .await
        .expect("apply");

    // Peek now returns None.
    assert!(
        engine
            .pending_conflict(conflict_id)
            .expect("peek ok")
            .is_none(),
        "peek returns None once apply has consumed the stash",
    );

    // And the entry's title flipped to the remote side.
    let after = engine.entry(target.uuid).expect("entry").expect("present");
    assert_eq!(after.title, "disk-title");
}

#[test]
fn engine_pending_conflict_unknown_id_is_none() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("keys.db");
    let engine = open_fresh_engine(&db_path);
    let res = engine.pending_conflict(424_242).expect("call ok");
    assert!(res.is_none(), "unknown id returns None");
}

/// Seed a fresh KDBX with one entry that owns an attachment and one
/// snapshotted history revision. Returns the entry's UUID string, the
/// kdbx path, and the attachment bytes the test should expect.
fn seed_kdbx_with_attachment_and_history(kdbx_path: &std::path::Path) -> (String, Vec<u8>) {
    use keepass_core::CompositeKey;
    use keepass_core::kdbx::Kdbx;
    use keepass_core::model::{HistoryPolicy, NewEntry};
    use secrecy::SecretString;
    let composite = CompositeKey::from_password(KDBX_PASSWORD.as_bytes());
    let mut kdbx = Kdbx::create_empty_v4(&composite, "test").expect("create");
    let root = kdbx.vault().root.id;
    let attachment_bytes = b"hello-attachment-payload".to_vec();
    let id = kdbx
        .add_entry(
            root,
            NewEntry::new("v0")
                .username("alice-v0")
                .url("https://v0.example/login")
                .password(SecretString::from("initial-password-A!")),
        )
        .expect("add");
    // Seed metadata + attachment on v0 (no snapshot).
    {
        let bytes = attachment_bytes.clone();
        kdbx.edit_entry(id, HistoryPolicy::NoSnapshot, move |e| {
            e.set_notes("v0 notes");
            e.set_tags(vec!["alpha".into()]);
            e.set_icon_id(11);
            e.attach("doc.txt", bytes, false);
        })
        .expect("seed v0");
    }
    // Snapshot the v0 state into history, then mutate to v1.
    kdbx.edit_entry(id, HistoryPolicy::Snapshot, |e| {
        e.set_title("v1");
        e.set_notes("v1 notes");
        e.set_tags(vec!["beta".into(), "gamma".into()]);
        e.set_icon_id(2);
        e.set_password(SecretString::from("rotated-password-B!"));
    })
    .expect("edit v1");
    let bytes_out = kdbx.save_to_bytes().expect("save bytes");
    std::fs::write(kdbx_path, bytes_out).expect("write");
    (id.0.to_string(), attachment_bytes)
}

#[tokio::test(flavor = "multi_thread")]
async fn engine_attachment_bytes_via_ffi() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("keys.db");
    let kdbx_path = dir.path().join("vault.kdbx");
    let (uuid, expected_bytes) = seed_kdbx_with_attachment_and_history(&kdbx_path);
    let engine = open_fresh_engine(&db_path);
    engine
        .ingest_from_kdbx(
            kdbx_path.to_string_lossy().into_owned(),
            KDBX_PASSWORD.to_owned(),
        )
        .await
        .expect("ingest");

    let read = engine
        .attachment_bytes(uuid.clone(), "doc.txt".to_owned())
        .expect("attachment_bytes via FFI");
    assert_eq!(read, expected_bytes);

    // NotFound for missing attachment name.
    let err = engine
        .attachment_bytes(uuid, "missing.bin".to_owned())
        .expect_err("missing attachment should NotFound");
    matches!(err, EngineError::NotFound { ref entity } if entity == "attachment")
        .then_some(())
        .expect("NotFound attachment");
}

#[tokio::test(flavor = "multi_thread")]
async fn engine_history_attachment_bytes_via_ffi() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("keys.db");
    let kdbx_path = dir.path().join("vault.kdbx");
    let (uuid, expected_bytes) = seed_kdbx_with_attachment_and_history(&kdbx_path);
    let engine = open_fresh_engine(&db_path);
    engine
        .ingest_from_kdbx(
            kdbx_path.to_string_lossy().into_owned(),
            KDBX_PASSWORD.to_owned(),
        )
        .await
        .expect("ingest");

    // Happy path — the v0 snapshot recorded the attachment, so the
    // history-bytes lookup must return the same bytes the live entry
    // surfaced before the rename.
    let version = engine.history(uuid.clone()).expect("history")[0].id.clone();
    let read = engine
        .history_attachment_bytes(uuid.clone(), version.clone(), "doc.txt".to_owned())
        .expect("history_attachment_bytes via FFI");
    assert_eq!(read, expected_bytes);

    // NotFound for a name that's not in this snapshot.
    let err = engine
        .history_attachment_bytes(uuid.clone(), version, "missing.bin".to_owned())
        .expect_err("missing attachment name should NotFound");
    matches!(err, EngineError::NotFound { ref entity } if entity == "attachment")
        .then_some(())
        .expect("NotFound attachment for missing name");

    // A version the entry doesn't have is named as such, by every call that
    // takes one.
    let gone = || "no such version".to_owned();
    for err in [
        engine
            .history_attachment_bytes(uuid.clone(), gone(), "doc.txt".to_owned())
            .err(),
        engine
            .reveal_history_field(uuid.clone(), gone(), "Password".to_owned())
            .err(),
        engine.restore_history_version(uuid.clone(), gone()).err(),
        engine.delete_history_version(uuid, gone()).err(),
    ] {
        assert!(
            matches!(err, Some(EngineError::HistoryVersionGone)),
            "got {err:?}"
        );
    }
}

#[test]
fn printing_a_listed_version_shows_no_value_or_id() {
    let seed = "JBSWY3DPEHPK3PXP";
    let version = keys_ffi::HistoricEntry {
        id: "the-id".to_owned(),
        history_index: 0,
        title: "the-title".to_owned(),
        username: "the-username".to_owned(),
        url: format!("otpauth://totp/x?secret={seed}"),
        url_host: String::new(),
        notes: "the-notes".to_owned(),
        icon: IconRef::Builtin { index: 0 },
        created_at: 0,
        modified_at: 0,
        accessed_at: 0,
        last_used_at: None,
        expires_at: None,
        password_strength_bucket: None,
        password_entropy: None,
        custom_fields: vec![
            keys_ffi::HistoricCustomField::Plain {
                name: "Site".to_owned(),
                value: "the-value".to_owned(),
            },
            keys_ffi::HistoricCustomField::Withheld {
                name: "otp".to_owned(),
                is_protected: false,
            },
        ],
        tags: Vec::new(),
        attachments: Vec::new(),
        custom_data: Vec::new(),
    };
    let printed = format!("{version:?}");
    assert!(printed.contains("\"Site\"") && printed.contains("\"otp\""));
    for hidden in [
        seed,
        "the-id",
        "the-title",
        "the-username",
        "the-notes",
        "the-value",
    ] {
        assert!(!printed.contains(hidden), "Debug shows {hidden}: {printed}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn engine_history_widening_round_trip_via_ffi() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("keys.db");
    let kdbx_path = dir.path().join("vault.kdbx");
    let (uuid, _expected_bytes) = seed_kdbx_with_attachment_and_history(&kdbx_path);
    let engine = open_fresh_engine(&db_path);
    engine
        .ingest_from_kdbx(
            kdbx_path.to_string_lossy().into_owned(),
            KDBX_PASSWORD.to_owned(),
        )
        .await
        .expect("ingest");

    let history = engine.history(uuid).expect("history via FFI");
    assert_eq!(history.len(), 1, "one snapshot expected");
    let snap = &history[0];

    // Confirm the new widened fields populate at the FFI boundary.
    assert_eq!(snap.title, "v0");
    assert_eq!(snap.username, "alice-v0");
    assert_eq!(snap.url, "https://v0.example/login");
    assert_eq!(snap.url_host, "v0.example");
    assert_eq!(snap.notes, "v0 notes");
    assert_eq!(snap.tags, vec!["alpha".to_string()]);
    match snap.icon {
        IconRef::Builtin { index: 11 } => {}
        ref other => panic!("expected Builtin {{ index: 11 }}, got {other:?}"),
    }
    assert!(
        snap.password_strength_bucket.is_some(),
        "snapshot password is non-empty → strength bucket must surface"
    );
    assert!(
        snap.password_entropy.unwrap_or(0.0) > 0.0,
        "expected positive entropy on snapshot password"
    );
    assert!(
        snap.attachments.iter().any(|a| a.name == "doc.txt"),
        "snapshot should record the attachment metadata: {snap:?}"
    );
    assert!(snap.created_at > 0);
    assert!(snap.modified_at > 0);
}

// ─────────────────────── custom-icon FFI surface ───────────────────────

#[test]
fn engine_custom_icon_surface_round_trips_via_ffi() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("keys.db");
    let kdbx_path = dir.path().join("vault.kdbx");
    seed_kdbx(&kdbx_path);
    let engine = open_fresh_engine(&db_path);
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        engine
            .ingest_from_kdbx(
                kdbx_path.to_string_lossy().into_owned(),
                KDBX_PASSWORD.to_owned(),
            )
            .await
            .expect("ingest");
    });

    let icon_bytes = b"\x89PNG\r\n\x1a\nffi-custom-icon-payload".to_vec();

    // add_custom_icon returns a UUID string; dedup returns the same.
    let uuid_a = engine
        .add_custom_icon(icon_bytes.clone())
        .expect("add icon");
    let uuid_dup = engine
        .add_custom_icon(icon_bytes.clone())
        .expect("dedup add");
    assert_eq!(uuid_a, uuid_dup, "dedup-by-hash must return same UUID");

    // custom_icon_bytes round-trips the blob.
    let fetched = engine
        .custom_icon_bytes(uuid_a.clone())
        .expect("fetch bytes")
        .expect("some");
    assert_eq!(fetched, icon_bytes);

    // custom_icon_bytes returns None for an unknown UUID.
    let unknown = uuid::Uuid::new_v4().to_string();
    assert!(
        engine
            .custom_icon_bytes(unknown)
            .expect("fetch unknown")
            .is_none()
    );

    // clear_entry_custom_icon: create an entry pointing at the icon,
    // clear, confirm the row's `icon` reverts to a built-in ref while
    // the pool blob survives.
    let (_g, entry_uuid) = make_group_and_entry(&engine);
    // Wire the icon onto the entry via update_entry's icon patch.
    engine
        .update_entry(
            entry_uuid.clone(),
            keys_ffi::EngineEntryUpdate {
                title: None,
                username: None,
                url: None,
                notes: None,
                password: None,
                icon: Some(IconRef::Custom {
                    uuid: uuid_a.clone(),
                }),
                expires_at: None,
            },
        )
        .expect("attach icon");

    engine
        .clear_entry_custom_icon(entry_uuid.clone())
        .expect("clear");

    let entry = engine
        .entry(entry_uuid.clone())
        .expect("entry")
        .expect("some");
    assert!(
        matches!(entry.icon, IconRef::Builtin { .. }),
        "entry icon should revert to Builtin after clear, got {:?}",
        entry.icon
    );

    // Blob still in the pool — no GC on clear.
    let still_there = engine
        .custom_icon_bytes(uuid_a)
        .expect("refetch")
        .expect("blob retained");
    assert_eq!(still_there, icon_bytes);
}

/// `open_vault_self_healing` rebuilds a sidecar whose cached db key no
/// longer decrypts it, re-ingesting from the KDBX — the open-time arm of
/// the self-heal (a wiped / rotated `SQLCipher` mirror key).
#[tokio::test(flavor = "multi_thread")]
async fn open_vault_self_healing_rebuilds_a_stale_keyed_sidecar() {
    use keys_ffi::open_vault_self_healing;

    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("keys.db");
    let kdbx_path = dir.path().join("vault.kdbx");
    seed_kdbx(&kdbx_path);

    // Populate a sidecar sealed under DB_KEY, then release it.
    let engine = open_fresh_engine(&db_path);
    engine
        .ingest_from_kdbx(
            kdbx_path.to_string_lossy().into_owned(),
            KDBX_PASSWORD.to_owned(),
        )
        .await
        .expect("seed ingest");
    engine.close().expect("close");

    // The keystore now hands back a DIFFERENT key (WrongDbKey): the open
    // must self-heal rather than fail.
    let healed = open_vault_self_healing(
        db_path.to_string_lossy().into_owned(),
        kdbx_path.to_string_lossy().into_owned(),
        KDBX_PASSWORD.to_owned(),
        None,
        Arc::new(WrongDbKey),
        Arc::new(FixedProtector),
        None,
        None,
    )
    .await
    .expect("self-healing open must succeed under a stale key");
    assert_eq!(
        healed.rebuilt,
        Some(SidecarRebuildReason::StaleDbKey),
        "a stale db key must trigger a rebuild, named as such"
    );
    let entries = healed
        .engine
        .list_entries(
            None,
            Page {
                offset: 0,
                limit: 100,
            },
        )
        .expect("list");
    assert!(
        !entries.is_empty(),
        "the rebuilt sidecar must hold the re-ingested entry"
    );
    healed.engine.close().expect("close healed");

    // Idempotent: the sidecar is now sealed under WrongDbKey's key, so a
    // second open under the same key does NOT heal again.
    let second = open_vault_self_healing(
        db_path.to_string_lossy().into_owned(),
        kdbx_path.to_string_lossy().into_owned(),
        KDBX_PASSWORD.to_owned(),
        None,
        Arc::new(WrongDbKey),
        Arc::new(FixedProtector),
        None,
        None,
    )
    .await
    .expect("second open ok");
    assert_eq!(
        second.rebuilt, None,
        "a freshly-rebuilt sidecar must not re-heal"
    );
}

/// A session key rotated out from under a populated sidecar is caught at
/// OPEN, not five operations later on a reveal or a save. The sidecar's
/// `SQLCipher` mirror key is fine, so the open itself succeeds and the
/// recorded kdbx-state signature still matches — which is exactly why a
/// caller's skip-ingest fast path would otherwise engage on a sidecar
/// whose every protected field has become unreadable.
#[tokio::test(flavor = "multi_thread")]
async fn open_vault_self_healing_rebuilds_a_rotated_session_key_sidecar() {
    use keys_ffi::open_vault_self_healing;

    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("keys.db");
    let kdbx_path = dir.path().join("vault.kdbx");
    seed_kdbx(&kdbx_path);

    // Seal the sidecar's protected fields under SESSION_KEY, then release.
    let engine = open_fresh_engine(&db_path);
    engine
        .ingest_from_kdbx(
            kdbx_path.to_string_lossy().into_owned(),
            KDBX_PASSWORD.to_owned(),
        )
        .await
        .expect("seed ingest");
    engine.close().expect("close");

    // Same db key (the mirror opens cleanly), DIFFERENT session key.
    let healed = open_vault_self_healing(
        db_path.to_string_lossy().into_owned(),
        kdbx_path.to_string_lossy().into_owned(),
        KDBX_PASSWORD.to_owned(),
        None,
        Arc::new(FixedDbKey),
        Arc::new(RotatedProtector),
        None,
        None,
    )
    .await
    .expect("self-healing open must succeed under a rotated session key");
    assert_eq!(
        healed.rebuilt,
        Some(SidecarRebuildReason::RotatedSessionKey),
        "a rotated session key must heal, and be named as the reason"
    );

    // The rebuild re-sealed from the KDBX, so protected reads work again
    // under the NEW key — the assertion the old "not observable at open"
    // posture could not make.
    let entries = healed
        .engine
        .list_entries(
            None,
            Page {
                offset: 0,
                limit: 100,
            },
        )
        .expect("list");
    let entry = entries.first().expect("re-ingested entry");
    let revealed = healed
        .engine
        .reveal_password(entry.uuid.clone())
        .expect("protected read must work after the heal");
    assert_eq!(revealed, "Tr0ub4dor&3");
    healed.engine.close().expect("close healed");

    // Idempotent: the sidecar is now sealed under the rotated key, so a
    // second open under that same key does NOT heal again.
    let second = open_vault_self_healing(
        db_path.to_string_lossy().into_owned(),
        kdbx_path.to_string_lossy().into_owned(),
        KDBX_PASSWORD.to_owned(),
        None,
        Arc::new(FixedDbKey),
        Arc::new(RotatedProtector),
        None,
        None,
    )
    .await
    .expect("second open ok");
    assert_eq!(
        second.rebuilt, None,
        "a freshly re-sealed sidecar must not re-heal"
    );
}

/// The fail-open guard, stated as a test: a protector that cannot produce
/// a key AT ALL is a transient condition, not evidence of rotation, and
/// must never cost the caller its sidecar. The open fails closed and the
/// sidecar survives byte-for-byte — proven by reopening it under the
/// original key and finding the seeded row still there.
///
/// This is the one that matters. "The keystore was momentarily
/// unavailable" and "the key changed" are indistinguishable to any
/// consumer handed a bare failure, and answering the first with the
/// remedy for the second destroys data no fault required.
#[tokio::test(flavor = "multi_thread")]
async fn open_vault_self_healing_preserves_the_sidecar_when_the_protector_is_unavailable() {
    use keys_ffi::open_vault_self_healing;

    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("keys.db");
    let kdbx_path = dir.path().join("vault.kdbx");
    seed_kdbx(&kdbx_path);

    let engine = open_fresh_engine(&db_path);
    engine
        .ingest_from_kdbx(
            kdbx_path.to_string_lossy().into_owned(),
            KDBX_PASSWORD.to_owned(),
        )
        .await
        .expect("seed ingest");
    engine.close().expect("close");
    let before = std::fs::metadata(&db_path).expect("sidecar exists").len();

    let err = open_vault_self_healing(
        db_path.to_string_lossy().into_owned(),
        kdbx_path.to_string_lossy().into_owned(),
        KDBX_PASSWORD.to_owned(),
        None,
        Arc::new(FixedDbKey),
        Arc::new(FailingProtector),
        None,
        None,
    )
    .await
    .expect_err("an unavailable protector must fail the open, not heal it");
    let msg = format!("{err:?}");
    assert!(
        msg.contains("session key") || msg.contains("SessionKey"),
        "the error must name the unavailable session key, got: {msg}"
    );

    assert_eq!(
        std::fs::metadata(&db_path)
            .expect("sidecar still exists")
            .len(),
        before,
        "the sidecar must not have been discarded"
    );

    // And it is still fully usable under the original key.
    let reopened = open_vault_self_healing(
        db_path.to_string_lossy().into_owned(),
        kdbx_path.to_string_lossy().into_owned(),
        KDBX_PASSWORD.to_owned(),
        None,
        Arc::new(FixedDbKey),
        Arc::new(FixedProtector),
        None,
        None,
    )
    .await
    .expect("reopen under the original key");
    assert_eq!(
        reopened.rebuilt, None,
        "a sidecar the transient never touched must not need healing"
    );
    let entries = reopened
        .engine
        .list_entries(
            None,
            Page {
                offset: 0,
                limit: 100,
            },
        )
        .expect("list");
    assert!(
        !entries.is_empty(),
        "the surviving sidecar must still hold the seeded entry"
    );
}

/// The self-heal is NOT an auth bypass: a stale db key combined with a
/// WRONG master password fails closed — the rebuild's re-ingest must
/// unlock the KDBX under the password, which a wrong one cannot.
#[tokio::test(flavor = "multi_thread")]
async fn open_vault_self_healing_wrong_password_fails_closed() {
    use keys_ffi::open_vault_self_healing;

    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("keys.db");
    let kdbx_path = dir.path().join("vault.kdbx");
    seed_kdbx(&kdbx_path);

    let engine = open_fresh_engine(&db_path);
    engine
        .ingest_from_kdbx(
            kdbx_path.to_string_lossy().into_owned(),
            KDBX_PASSWORD.to_owned(),
        )
        .await
        .expect("seed ingest");
    engine.close().expect("close");

    let err = open_vault_self_healing(
        db_path.to_string_lossy().into_owned(),
        kdbx_path.to_string_lossy().into_owned(),
        "the-wrong-password".to_owned(),
        None,
        Arc::new(WrongDbKey),
        Arc::new(FixedProtector),
        None,
        None,
    )
    .await
    .expect_err("stale key + wrong password must fail closed, not open");
    // The surfaced error is the KDBX unlock's refusal (the re-ingest),
    // never a silent success.
    assert!(
        matches!(err, EngineError::VaultKeyRefused),
        "wrong-password failure must surface the KDBX key refusal, got: {err:?}",
    );
}

/// `rebuild_vault_local_data` (the post-open / session-key arm) rebuilds
/// the sidecar and, crucially, does NOT delete the keystore db key —
/// deleting it would brick the rebuild's re-open.
#[tokio::test(flavor = "multi_thread")]
async fn rebuild_vault_local_data_rebuilds_without_deleting_the_key() {
    use std::sync::atomic::{AtomicBool, Ordering};

    use keys_ffi::rebuild_vault_local_data;

    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("keys.db");
    let kdbx_path = dir.path().join("vault.kdbx");
    seed_kdbx(&kdbx_path);

    open_fresh_engine(&db_path).close().expect("seed mirror");

    let deleted = Arc::new(AtomicBool::new(false));
    let discarded = rebuild_vault_local_data(
        db_path.to_string_lossy().into_owned(),
        kdbx_path.to_string_lossy().into_owned(),
        KDBX_PASSWORD.to_owned(),
        None,
        Arc::new(RecordingDbKey {
            deleted: deleted.clone(),
        }),
        Arc::new(FixedProtector),
        None,
        None,
    )
    .await
    .expect("rebuild ok");
    assert!(
        discarded >= 1,
        "rebuild discards the existing sidecar (>= 1 file)"
    );
    assert!(
        !deleted.load(Ordering::SeqCst),
        "rebuild must NOT delete the keystore db key — that would brick the re-open",
    );

    // The rebuilt sidecar opens under the same key and holds the entry.
    let entries = open_fresh_engine(&db_path)
        .list_entries(
            None,
            Page {
                offset: 0,
                limit: 100,
            },
        )
        .expect("list");
    assert!(
        !entries.is_empty(),
        "the rebuilt sidecar must hold the re-ingested entry"
    );
}
