//! The persistence tap: every point where the mirror and its vault file
//! come to correspond reports that file by the hash of the exact bytes
//! written or read, and nothing else does.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use keepass_core::CompositeKey;
use keepass_core::kdbx::{Kdbx, Unlocked};
use keepass_core::model::NewEntry;
use keepass_core::protector::{FieldProtector, ProtectorError, SessionKey};
use keys_engine::{
    DbKey, Engine, KeyProvider, KeyProviderError, ParkConflictsResult, PersistenceTap, VouchedFile,
};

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
const PASSWORD: &[u8] = b"pw";

fn protector() -> Arc<dyn FieldProtector> {
    Arc::new(FixedProtector(SESSION_KEY_BYTES))
}

fn composite() -> CompositeKey {
    CompositeKey::from_password(PASSWORD)
}

fn unlock(path: &Path) -> Kdbx<Unlocked> {
    Kdbx::open(path)
        .expect("open")
        .read_header()
        .expect("header")
        .unlock_with_protector(&composite(), Some(protector()))
        .expect("unlock")
}

struct Fixture {
    engine: Engine,
    kdbx_path: PathBuf,
    heard: Arc<Mutex<Vec<VouchedFile>>>,
    _dir: tempfile::TempDir,
}

/// An engine ingested from a fresh vault file, its ingest recorded, and a
/// tap set afterwards so it hears only what follows.
fn fixture() -> Fixture {
    let dir = tempfile::tempdir().expect("tempdir");
    let kdbx_path = dir.path().join("vault.kdbx");
    let kdbx = Kdbx::create_empty_v4_with_protector(&composite(), "tap-test", Some(protector()))
        .expect("create");
    std::fs::write(&kdbx_path, kdbx.save_to_bytes().expect("bytes")).expect("seed kdbx");
    let mut engine = Engine::open(
        &dir.path().join("keys.db"),
        &FixedKey(DB_KEY_BYTES),
        protector(),
        None,
    )
    .expect("open engine");
    engine
        .ingest_from_kdbx(&unlock(&kdbx_path))
        .expect("ingest");
    engine
        .record_ingested_kdbx_signature(VouchedFile::read(&kdbx_path).expect("read").1)
        .expect("record");
    let heard = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&heard);
    engine.set_persistence_tap(Some(PersistenceTap::new(Arc::new(
        move |file: &VouchedFile| sink.lock().expect("lock").push(*file),
    ))));
    Fixture {
        engine,
        kdbx_path,
        heard,
        _dir: dir,
    }
}

impl Fixture {
    fn heard(&self) -> Vec<VouchedFile> {
        self.heard.lock().expect("lock").clone()
    }

    /// What the file at the path is now.
    fn on_disk(&self) -> VouchedFile {
        VouchedFile::read(&self.kdbx_path).expect("read").1
    }

    fn save(&mut self) {
        let mut template = unlock(&self.kdbx_path);
        self.engine
            .save_to_kdbx(&self.kdbx_path, &mut template, None)
            .expect("save");
    }
}

#[test]
fn a_save_reports_the_bytes_it_wrote() {
    let mut f = fixture();
    f.save();
    let heard = f.heard();
    assert_eq!(heard, vec![f.on_disk()]);
    assert_eq!(
        heard[0].content_hash,
        *blake3::hash(&std::fs::read(&f.kdbx_path).expect("read")).as_bytes()
    );
    assert_eq!(
        Some(heard[0].signature),
        f.engine.kdbx_state_signature().expect("signature")
    );
}

#[test]
fn recording_an_ingest_reports_the_file_ingested() {
    let mut f = fixture();
    let file = f.on_disk();
    f.engine
        .record_ingested_kdbx_signature(file)
        .expect("record");
    assert_eq!(f.heard(), vec![file]);
}

#[test]
fn a_reconcile_that_settles_reports_the_file_it_read() {
    let mut f = fixture();
    // Another writer's save of the same vault: the mirror adopts it, and
    // with nothing of its own to add, settles against that file.
    let mut external = unlock(&f.kdbx_path);
    let root = external.vault().root.id;
    external
        .add_entry(root, NewEntry::new("added elsewhere"))
        .expect("add");
    std::fs::write(&f.kdbx_path, external.save_to_bytes().expect("bytes")).expect("write");
    let result = f
        .engine
        .reconcile_with_disk_park_conflicts(&f.kdbx_path, &composite(), chrono::Utc::now())
        .expect("reconcile");
    assert!(matches!(
        result,
        ParkConflictsResult::Applied {
            needs_write_back: false,
            ..
        }
    ));
    assert_eq!(f.heard(), vec![f.on_disk()]);
}

#[test]
fn a_reconcile_that_changes_nothing_reports_nothing() {
    let mut f = fixture();
    let result = f
        .engine
        .reconcile_with_disk_park_conflicts(&f.kdbx_path, &composite(), chrono::Utc::now())
        .expect("reconcile");
    assert!(matches!(result, ParkConflictsResult::NoChange));
    assert_eq!(f.heard(), Vec::new());
}

#[test]
fn a_removed_tap_hears_nothing() {
    let mut f = fixture();
    f.engine.set_persistence_tap(None);
    f.save();
    assert_eq!(f.heard(), Vec::new());
}

#[test]
fn a_file_still_as_last_vouched_is_reported_again_on_request() {
    let f = fixture();
    assert!(f.engine.vouch_current_file(&f.kdbx_path).expect("vouch"));
    assert_eq!(f.heard(), vec![f.on_disk()]);
}

#[test]
fn a_file_changed_since_it_was_vouched_is_not_reported() {
    let f = fixture();
    let mut external = unlock(&f.kdbx_path);
    let root = external.vault().root.id;
    external
        .add_entry(root, NewEntry::new("added elsewhere"))
        .expect("add");
    std::fs::write(&f.kdbx_path, external.save_to_bytes().expect("bytes")).expect("write");
    assert!(!f.engine.vouch_current_file(&f.kdbx_path).expect("vouch"));
    assert_eq!(f.heard(), Vec::new());
}
