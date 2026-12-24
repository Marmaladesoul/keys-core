//! [`Engine::save_owed`] and [`Engine::save_owed_and_close`] on what a
//! scenario over whole processes can't stage: a file that never stops
//! changing, and an engine closed already. The rest is proven by keyhole's
//! `save-owed-*` and `lock-*` scenarios.

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, SystemTime};

use tempfile::TempDir;

use keys_ffi::{
    Engine, IconRef, NewGroupFields, SaveOwedError, SaveOwedOutcome, VaultDbKeyProvider,
    VaultDbKeyProviderError, VaultFieldProtector, VaultProtectorError, create_vault,
};

const PASSWORD: &str = "test-password";

struct FixedDbKey;
impl VaultDbKeyProvider for FixedDbKey {
    fn acquire_db_key(&self) -> Result<Vec<u8>, VaultDbKeyProviderError> {
        Ok(vec![0x42; 32])
    }
    fn delete_db_key(&self) -> Result<(), VaultDbKeyProviderError> {
        Ok(())
    }
}

/// Hands out the session key, and while `restless` gives the vault file a new
/// date each time: another writer that never pauses, since every merge and
/// every save asks for the key after reading the file.
struct RestlessFile {
    vault: PathBuf,
    restless: AtomicBool,
    asked: AtomicU64,
}

impl VaultFieldProtector for RestlessFile {
    fn acquire_session_key(&self) -> Result<Vec<u8>, VaultProtectorError> {
        if self.restless.load(Ordering::SeqCst) {
            let nth = self.asked.fetch_add(1, Ordering::SeqCst) + 1;
            std::fs::File::options()
                .write(true)
                .open(&self.vault)
                .expect("open the vault file")
                .set_modified(SystemTime::UNIX_EPOCH + Duration::from_secs(nth))
                .expect("set its date");
        }
        Ok(vec![0x9c; 32])
    }
}

/// An engine that has taken in a new vault, with its file's path.
async fn open_vault(dir: &TempDir) -> (Arc<Engine>, Arc<RestlessFile>, String) {
    let vault = dir.path().join("vault.kdbx");
    let path = vault.to_string_lossy().into_owned();
    let file = Arc::new(RestlessFile {
        vault,
        restless: AtomicBool::new(false),
        asked: AtomicU64::new(0),
    });
    create_vault(
        path.clone(),
        PASSWORD.to_owned(),
        None,
        "Vault".to_owned(),
        Some(file.clone()),
        None,
    )
    .await
    .expect("create the vault");
    let engine = Engine::open(
        dir.path().join("keys.db").to_string_lossy().into_owned(),
        Arc::new(FixedDbKey),
        file.clone(),
        None,
    )
    .expect("open the engine");
    engine
        .ingest_from_kdbx_with_keyfile(path.clone(), PASSWORD.to_owned(), None, None)
        .await
        .expect("ingest");
    (engine, file, path)
}

fn add_group(engine: &Engine, name: &str) {
    let root = engine
        .group_tree()
        .expect("group_tree")
        .into_iter()
        .find(|g| g.parent_uuid.is_none())
        .expect("a root group");
    engine
        .create_group(
            root.uuid,
            NewGroupFields {
                name: name.to_owned(),
                notes: String::new(),
                icon: IconRef::Builtin { index: 0 },
            },
        )
        .expect("create a group");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_file_that_never_stops_changing_is_reported_and_nothing_is_closed() {
    let dir = TempDir::new().expect("tempdir");
    let (engine, file, path) = open_vault(&dir).await;
    add_group(&engine, "Owed");

    file.restless.store(true, Ordering::SeqCst);
    let refused = engine
        .save_owed_and_close(path.clone(), PASSWORD.to_owned(), None, None, None)
        .await;
    assert!(
        matches!(refused, Err(SaveOwedError::KeptChanging)),
        "got {refused:?}"
    );
    assert!(
        engine.persistence_state().expect("still open").is_dirty,
        "the edit is still owed"
    );

    file.restless.store(false, Ordering::SeqCst);
    engine
        .save_owed_and_close(path, PASSWORD.to_owned(), None, None, None)
        .await
        .expect("the file is still again, so it saves and closes");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_second_close_says_the_vault_is_already_closed() {
    let dir = TempDir::new().expect("tempdir");
    let (engine, _file, path) = open_vault(&dir).await;
    let first = engine
        .save_owed_and_close(path.clone(), PASSWORD.to_owned(), None, None, None)
        .await
        .expect("nothing is owed, so it closes");
    assert_eq!(first.outcome, SaveOwedOutcome::NothingOwed);

    let second = engine
        .save_owed_and_close(path, PASSWORD.to_owned(), None, None, None)
        .await;
    assert!(
        matches!(second, Err(SaveOwedError::AlreadyClosed)),
        "got {second:?}"
    );
}
