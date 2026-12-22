//! Integration tests for the sidecar self-heal primitive,
//! [`Engine::rebuild_local_data`].
//!
//! Two invariants. It replaces the mirror FILES but, unlike
//! `purge_local_data`, leaves the keystore DB key intact: the new mirror is
//! sealed under it, and deleting it would turn a recoverable stale sidecar
//! into a permanent "key unavailable" brick — the exact failure the
//! self-heal exists to prevent. And the old mirror goes only once the new
//! one is complete.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use keepass_core::CompositeKey;
use keepass_core::kdbx::{Kdbx, Unlocked};
use keepass_core::protector::{FieldProtector, ProtectorError, SessionKey};
use keys_engine::{
    DbKey, Engine, EngineError, IconRef, KeyProvider, KeyProviderError, NewGroupFields,
};
use rusqlite::Connection;

const SESSION_KEY_BYTES: [u8; 32] = [0x9c; 32];

/// A db-key provider that hands out a fixed key and records whether its
/// `delete_db_key` was ever invoked.
#[derive(Debug)]
struct RecordingKey {
    key: [u8; 32],
    deleted: Arc<AtomicBool>,
}

impl KeyProvider for RecordingKey {
    fn acquire_db_key(&self) -> Result<DbKey, KeyProviderError> {
        Ok(DbKey::from_bytes(self.key))
    }
    fn delete_db_key(&self) -> Result<(), KeyProviderError> {
        self.deleted.store(true, Ordering::SeqCst);
        Ok(())
    }
}

/// A fixed-key provider (no `delete_db_key` override needed for these tests).
#[derive(Debug)]
struct FixedKey([u8; 32]);

impl KeyProvider for FixedKey {
    fn acquire_db_key(&self) -> Result<DbKey, KeyProviderError> {
        Ok(DbKey::from_bytes(self.0))
    }
}

#[derive(Debug)]
struct TestProtector([u8; 32]);

impl FieldProtector for TestProtector {
    fn acquire_session_key(&self) -> Result<SessionKey, ProtectorError> {
        Ok(SessionKey::from_bytes(self.0))
    }
}

fn protector() -> Arc<dyn FieldProtector> {
    Arc::new(TestProtector(SESSION_KEY_BYTES))
}

/// A fresh in-memory KDBX (no KDF cost) to ingest from.
fn fresh_kdbx() -> Kdbx<Unlocked> {
    let composite = CompositeKey::from_password(b"pw");
    Kdbx::create_empty_v4_with_protector(&composite, "test", Some(protector())).expect("create")
}

/// Raw-open the `SQLCipher` mirror at `path` under `key_bytes` so a test can
/// peek at its contents directly (mirrors the engine's `PRAGMA key`).
fn raw_open(path: &std::path::Path, key_bytes: &[u8; 32]) -> Connection {
    let mut hex = String::with_capacity(64);
    for b in key_bytes {
        use std::fmt::Write as _;
        write!(&mut hex, "{b:02x}").expect("hex");
    }
    let conn = Connection::open(path).expect("raw open");
    conn.execute_batch(&format!("PRAGMA key = \"x'{hex}'\""))
        .expect("apply key");
    conn
}

/// A protector with no key to give, as when the keystore is unavailable.
#[derive(Debug)]
struct NoSessionKey;

impl FieldProtector for NoSessionKey {
    fn acquire_session_key(&self) -> Result<SessionKey, ProtectorError> {
        Err(ProtectorError::KeyUnavailable("locked".into()))
    }
}

fn group_count(conn: &Connection) -> i64 {
    conn.query_row("SELECT COUNT(*) FROM \"group\"", [], |r| r.get(0))
        .expect("count groups")
}

/// The names of the files in `dir`, sorted.
fn files_in(dir: &std::path::Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .expect("read dir")
        .map(|e| e.expect("entry").file_name().into_string().expect("utf-8"))
        .collect();
    names.sort();
    names
}

#[test]
fn a_failed_rebuild_leaves_the_old_mirror_as_it_was() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("keys.db");
    let key = FixedKey([0x42; 32]);
    {
        let mut engine = Engine::open(&path, &key, protector(), None).expect("open");
        engine.ingest_from_kdbx(&fresh_kdbx()).expect("ingest");
        engine.close().expect("close");
    }
    let before = std::fs::read(&path).expect("read mirror");

    // The new mirror opens, then its ingest fails for want of a session key.
    Engine::rebuild_local_data(&path, &key, Arc::new(NoSessionKey), None, &fresh_kdbx())
        .expect_err("no session key must fail the ingest");

    assert_eq!(std::fs::read(&path).expect("read mirror"), before);
    assert_eq!(files_in(dir.path()), ["keys.db"]);
}

/// Counts how often the key is asked for.
#[derive(Debug, Default)]
struct CountingKey(AtomicU32);

impl KeyProvider for CountingKey {
    fn acquire_db_key(&self) -> Result<DbKey, KeyProviderError> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Ok(DbKey::from_bytes([0x42; 32]))
    }
}

/// A provider may ask the user, and one that failed after the old mirror was
/// gone would fail a rebuild that had already replaced it.
#[test]
fn a_rebuild_asks_for_the_db_key_once() {
    let dir = tempfile::tempdir().expect("tempdir");
    let key = CountingKey::default();
    let (engine, _) = Engine::rebuild_local_data(
        &dir.path().join("keys.db"),
        &key,
        protector(),
        None,
        &fresh_kdbx(),
    )
    .expect("rebuild");
    engine.close().expect("close");
    assert_eq!(key.0.load(Ordering::SeqCst), 1);
}

#[test]
fn a_rebuild_keeps_the_db_key_and_drops_the_old_wal() {
    let dir = tempfile::tempdir().expect("tempdir");
    let live = dir.path().join("live.db");
    let copy_dir = tempfile::tempdir().expect("tempdir");
    let path = copy_dir.path().join("keys.db");
    let deleted = Arc::new(AtomicBool::new(false));
    let key = RecordingKey {
        key: [0x42; 32],
        deleted: deleted.clone(),
    };

    // A mirror whose process was killed: a group is in the WAL alone.
    {
        let mut engine = Engine::open(&live, &key, protector(), None).expect("open");
        let kdbx = fresh_kdbx();
        engine.ingest_from_kdbx(&kdbx).expect("ingest");
        engine
            .create_group(
                kdbx.vault().root.id.0,
                NewGroupFields {
                    name: "Only in the old mirror".into(),
                    notes: String::new(),
                    icon: IconRef::Builtin(0),
                },
            )
            .expect("create group");
        for suffix in ["", "-wal"] {
            std::fs::copy(
                dir.path().join(format!("live.db{suffix}")),
                copy_dir.path().join(format!("keys.db{suffix}")),
            )
            .expect("copy mirror");
        }
    }
    let wal = copy_dir.path().join("keys.db-wal");
    assert!(std::fs::metadata(&wal).expect("old WAL").len() > 0);

    let (engine, replaced) =
        Engine::rebuild_local_data(&path, &key, protector(), None, &fresh_kdbx()).expect("rebuild");
    engine.close().expect("close");

    assert_eq!(replaced, 2, "the old database and its WAL");
    assert_eq!(files_in(copy_dir.path()), ["keys.db"]);
    assert_eq!(
        group_count(&raw_open(&path, &key.key)),
        1,
        "only the root group of the vault file"
    );
    assert!(
        !deleted.load(Ordering::SeqCst),
        "the new mirror is sealed under the DB key, so a rebuild must keep it",
    );
}

#[test]
fn rebuild_local_data_recovers_a_stale_keyed_sidecar() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("keys.db");

    // Seed a mirror sealed under key A.
    let key_a = FixedKey([0x42; 32]);
    {
        let mut engine = Engine::open(&path, &key_a, protector(), None).expect("open A");
        engine.ingest_from_kdbx(&fresh_kdbx()).expect("ingest A");
        engine.close().expect("close A");
    }

    // The keystore now hands back a DIFFERENT key (rotated / re-minted).
    // The ordinary open must fail with the recoverable WrongKey signal.
    let key_b_bytes = [0x11; 32];
    let key_b = FixedKey(key_b_bytes);
    let err = Engine::open(&path, &key_b, protector(), None).expect_err("stale key must fail open");
    assert!(
        matches!(err, EngineError::WrongKey),
        "a stale db key opens as WrongKey, got {err:?}",
    );
    assert!(
        err.is_recoverable_sidecar_failure(),
        "WrongKey at open must classify as a recoverable sidecar failure",
    );

    // Rebuild from the KDBX under key B: a fresh sidecar, sealed under B,
    // takes the stale one's place.
    let (engine, discarded) =
        Engine::rebuild_local_data(&path, &key_b, protector(), None, &fresh_kdbx())
            .expect("rebuild");
    assert!(
        discarded >= 1,
        "rebuild replaces the stale sidecar (>= 1 file), got {discarded}",
    );
    engine.close().expect("close rebuilt");

    // The rebuilt sidecar is now sealed under key B and repopulated: a
    // fresh ordinary open under B succeeds (no second heal needed)...
    Engine::open(&path, &key_b, protector(), None).expect("rebuilt sidecar opens under key B");

    // ...and the root group from the ingested KDBX actually landed.
    assert_eq!(
        group_count(&raw_open(&path, &key_b_bytes)),
        1,
        "the rebuilt mirror must hold the ingested root group"
    );
}
