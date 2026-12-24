//! [`Engine::save_owed`] and [`Engine::save_owed_and_close`] on what a
//! scenario over whole processes can't stage: a file that never stops
//! changing, and an engine closed already. The rest is proven by keyhole's
//! `save-owed-*` and `lock-*` scenarios.

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, SystemTime};

use keepass_core::CompositeKey;
use keepass_core::kdbx::{Kdbx, Unlocked};
use keepass_core::model::{CustomDataItem, HistoryPolicy, NewEntry};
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

/// Hands out the session key, and each time has another engine write the same
/// mirror first, as another process would, for as many `writes` as are left.
struct BusyMirror {
    other: Arc<Engine>,
    writes: AtomicU64,
}

impl VaultFieldProtector for BusyMirror {
    fn acquire_session_key(&self) -> Result<Vec<u8>, VaultProtectorError> {
        let left = self.writes.load(Ordering::SeqCst);
        if left > 0 {
            self.writes.store(left - 1, Ordering::SeqCst);
            add_group(&self.other, &format!("Theirs {left}"));
        }
        Ok(vec![0x9c; 32])
    }
}

/// A merge gives up when another process keeps writing the mirror under it.
/// The call then goes round again, and says so only if that never ends.
#[tokio::test(flavor = "multi_thread")]
async fn a_mirror_another_process_keeps_writing_is_merged_once_it_pauses() {
    let dir = TempDir::new().expect("tempdir");
    let (other, _file, path) = open_vault(&dir).await;
    let mirror = Arc::new(BusyMirror {
        other,
        writes: AtomicU64::new(0),
    });
    let engine = Engine::open(
        dir.path().join("keys.db").to_string_lossy().into_owned(),
        Arc::new(FixedDbKey),
        mirror.clone(),
        None,
    )
    .expect("open the engine again");
    let changed = edited(&path, |kdbx| {
        let root = kdbx.vault().root.id;
        kdbx.add_entry(root, NewEntry::new("From another app"))
            .expect("add an entry");
    });
    std::fs::write(&path, changed).expect("another app's file");
    let save_owed = || engine.save_owed(path.clone(), PASSWORD.to_owned(), None, None, None);

    mirror.writes.store(u64::MAX, Ordering::SeqCst);
    let refused = save_owed().await;
    assert!(
        matches!(refused, Err(SaveOwedError::KeptChanging)),
        "got {refused:?}"
    );

    // As many as one merge tries before it gives up.
    mirror.writes.store(3, Ordering::SeqCst);
    let saved = save_owed().await.expect("merges once the writes stop");
    assert_eq!(saved.outcome, SaveOwedOutcome::Merged { wrote: true });
    assert_eq!(mirror.writes.load(Ordering::SeqCst), 0);
    let entries = engine
        .list_entries(
            None,
            keys_ffi::Page {
                offset: 0,
                limit: 10,
            },
        )
        .expect("list");
    assert!(entries.iter().any(|e| e.title == "From another app"));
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

/// Opens the vault file as another app would, edits it, and returns the new
/// contents.
fn edited(path: &str, edit: impl FnOnce(&mut Kdbx<Unlocked>)) -> Vec<u8> {
    let mut kdbx = Kdbx::open(std::path::Path::new(path))
        .expect("open")
        .read_header()
        .expect("header")
        .unlock(&CompositeKey::from_password(PASSWORD.as_bytes()))
        .expect("unlock");
    edit(&mut kdbx);
    kdbx.save_to_bytes().expect("serialise")
}

/// Damage to an entry's record of deleted versions doesn't keep the rest of it
/// from merging, or the file from holding everything afterwards.
#[tokio::test(flavor = "multi_thread")]
async fn an_entry_with_a_damaged_deletion_record_is_merged() {
    let dir = TempDir::new().expect("tempdir");
    let (engine, _file, path) = open_vault(&dir).await;
    let mut id = None;
    let with_entry = edited(&path, |kdbx| {
        let root = kdbx.vault().root.id;
        id = Some(kdbx.add_entry(root, NewEntry::new("E")).expect("add"));
    });
    let id = id.expect("the entry's id");
    std::fs::write(&path, with_entry).expect("write");
    let save_owed = || engine.save_owed(path.clone(), PASSWORD.to_owned(), None, None, None);
    save_owed().await.expect("takes the entry in");

    let theirs = edited(&path, |kdbx| {
        kdbx.edit_entry(id, HistoryPolicy::Snapshot, |e| {
            e.set_title("theirs");
            e.custom_data_mut().push(CustomDataItem::new(
                "keys.history_tombstones.v1".to_owned(),
                "not a list this build can read".to_owned(),
                None,
            ));
        })
        .expect("edit");
    });
    add_group(&engine, "Newer");
    save_owed().await.expect("saves the group");
    std::fs::write(&path, &theirs).expect("their file lands");

    let merged = save_owed().await.expect("merges");
    assert_eq!(merged.outcome, SaveOwedOutcome::Merged { wrote: true });
    let entry = engine.entry(id.0.to_string()).expect("read");
    assert_eq!(entry.expect("the entry").title, "theirs");
    let settled = save_owed().await.expect("nothing is due");
    assert_eq!(settled.outcome, SaveOwedOutcome::NothingOwed);
}
