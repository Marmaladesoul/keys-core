//! Integration tests for the external-change reconcile path.
//!
//! Covers [`Engine::reconcile_with_disk_park_conflicts`] end to end:
//! one-sided auto-merge, genuine-conflict hold (owner rows), the
//! `needs_write_back` loop-safety contract on both ends, and a full
//! file-watcher round-trip.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use keepass_core::CompositeKey;
use keepass_core::kdbx::{Kdbx, Unlocked};
use keepass_core::model::NewEntry;
use keepass_core::protector::{FieldProtector, ProtectorError, SessionKey};
use keys_engine::{
    ChangeEvent, DataChangeObserver, DbKey, Engine, KeyProvider, KeyProviderError,
    NotifyFileWatcher, ParkConflictsResult,
};
use secrecy::{ExposeSecret, SecretString};

// ── Fixtures ──────────────────────────────────────────────────────────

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

fn fresh_kdbx() -> Kdbx<Unlocked> {
    Kdbx::create_empty_v4_with_protector(&composite(), "test", Some(protector())).expect("create")
}

fn reopen_kdbx(path: &std::path::Path) -> Kdbx<Unlocked> {
    Kdbx::open(path)
        .expect("open kdbx")
        .read_header()
        .expect("read header")
        .unlock_with_protector(&composite(), Some(protector()))
        .expect("unlock kdbx")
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

#[derive(Debug)]
struct ChannelTrigger(Mutex<std::sync::mpsc::Sender<()>>);

impl keys_engine::ReconcileTrigger for ChannelTrigger {
    fn trigger(&self) {
        let _ = self.0.lock().unwrap().send(());
    }
}

/// Spin up an engine + KDBX file on disk seeded with one entry under
/// the root group, so reconcile has something to merge against.
struct Fixture {
    _dir: tempfile::TempDir,
    kdbx_path: std::path::PathBuf,
    engine: Engine,
}

fn fixture() -> Fixture {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("keys.db");
    let kdbx_path = dir.path().join("vault.kdbx");
    let mut kdbx = fresh_kdbx();
    let root = kdbx.vault().root.id;
    kdbx.add_entry(root, NewEntry::new("seed"))
        .expect("seed entry");
    let mut engine =
        Engine::open(&db_path, &FixedKey(DB_KEY_BYTES), protector(), None).expect("open engine");
    engine.ingest_from_kdbx(&kdbx).expect("ingest");
    // Save, then re-open the saved file and re-ingest so SQLite
    // timestamps match the on-disk (second-precision) timestamps.
    // Without this, the engine's projection carries sub-second
    // precision that disk-round-tripped entries don't, so the
    // merge sees a phantom timestamp divergence on every entry.
    engine
        .save_to_kdbx(&kdbx_path, &mut kdbx, None)
        .expect("initial save");
    let kdbx_reread = reopen_kdbx(&kdbx_path);
    engine
        .ingest_from_kdbx(&kdbx_reread)
        .expect("re-ingest from disk");
    let _ = (db_path, kdbx);
    Fixture {
        _dir: dir,
        kdbx_path,
        engine,
    }
}

// ── Tests ─────────────────────────────────────────────────────────────

// ── Owner-rows park path (Phase 4) ──────────────────────────────────────
//
// The live sync path is `reconcile_with_disk_park_conflicts`, now backed by
// the owner-rows ingest. Re-prove the two ends of its loop-safety contract on
// the same fixture the classic-path tests use.

/// A one-sided external **password** edit propagates through the owner-rows
/// park path: only the peer moved off the shared ancestor, so `classify`
/// auto-merges and the local side advances ⇒ `Applied`. (Bug #1 class: the
/// old cheap-equivalence comparator ignored password-only edits.)
#[test]
fn park_one_sided_password_edit_auto_merges_and_advances() {
    let mut f = fixture();
    let seed_uuid = f
        .engine
        .list_entries(None, keys_engine::Pagination::all())
        .expect("list")[0]
        .uuid;

    // Disk: edit ONLY the password (local stays on the shared ancestor).
    let mut external = reopen_kdbx(&f.kdbx_path);
    external
        .edit_entry(
            keepass_core::model::EntryId(seed_uuid),
            keepass_core::model::HistoryPolicy::Snapshot,
            |e| e.set_password(SecretString::from("disk-only-pw".to_string())),
        )
        .expect("disk pw edit");
    let bytes = external.save_to_bytes().expect("save");
    std::fs::write(&f.kdbx_path, &bytes).expect("write");

    let result = f
        .engine
        .reconcile_with_disk_park_conflicts(&f.kdbx_path, &composite(), chrono::Utc::now())
        .expect("reconcile");
    match result {
        ParkConflictsResult::Applied {
            applied, parked, ..
        } => {
            assert_eq!(applied.entries_updated, 1, "the peer edit advanced local");
            assert!(
                parked.entries_with_parked_conflict.is_empty(),
                "a one-sided edit is not a conflict",
            );
        }
        other => panic!("expected Applied, got {other:?}"),
    }

    // The password landed locally, and nothing is badged.
    let revealed = f.engine.reveal_password(seed_uuid).expect("reveal");
    assert_eq!(revealed.expose_secret(), "disk-only-pw");
    let parked = f.engine.entries_with_parked_conflict().expect("query");
    assert!(parked.is_empty(), "got {parked:?}");
}

/// A genuine concurrent edit (both sides moved the same entry off the shared
/// ancestor) holds open: nothing advances locally ⇒ `NoChange`, a peer
/// conflict row is stored, and the entry is badged. This is the structural
/// loop-safety guarantee — no local advance ⇒ no save ⇒ no re-push.
#[test]
fn park_genuine_concurrent_edit_holds_and_stores_row() {
    let mut f = fixture();
    let seed_uuid = f
        .engine
        .list_entries(None, keys_engine::Pagination::all())
        .expect("list")[0]
        .uuid;

    // Local edit + concurrent disk edit of the SAME entry's title.
    f.engine
        .update_entry(
            seed_uuid,
            keys_engine::EntryUpdate {
                title: Some("local-rename".into()),
                ..Default::default()
            },
        )
        .expect("local edit");
    let mut external = reopen_kdbx(&f.kdbx_path);
    external
        .edit_entry(
            keepass_core::model::EntryId(seed_uuid),
            keepass_core::model::HistoryPolicy::Snapshot,
            |e| e.set_title("disk-rename"),
        )
        .expect("disk edit");
    let bytes = external.save_to_bytes().expect("save");
    std::fs::write(&f.kdbx_path, &bytes).expect("write");

    let result = f
        .engine
        .reconcile_with_disk_park_conflicts(&f.kdbx_path, &composite(), chrono::Utc::now())
        .expect("reconcile");
    assert!(
        matches!(result, ParkConflictsResult::NoChange),
        "a held conflict advances nothing ⇒ NoChange (loop-safe), got {result:?}",
    );

    // The owner row drives the badge; local kept its own value.
    assert_eq!(
        f.engine.entries_with_parked_conflict().expect("query"),
        vec![seed_uuid],
        "the conflict row is stored and badged",
    );
    let after = f.engine.entry(seed_uuid).expect("entry").expect("present");
    assert_eq!(after.title, "local-rename", "hold-open keeps local's title");
}

/// A pure disk-side edit, once adopted, leaves the merged local state
/// content-digest-equal to the file that delivered it — so `Applied`
/// reports `needs_write_back: false`. This is the write-back
/// convergence guard: a client that saves here anyway churns the file's
/// mtime for nothing (and between two rewrite-on-ingest clients sharing
/// a vault over a file-sync transport, would ping-pong forever).
#[test]
fn park_one_sided_disk_edit_needs_no_write_back() {
    let mut f = fixture();
    let seed_uuid = f
        .engine
        .list_entries(None, keys_engine::Pagination::all())
        .expect("list")[0]
        .uuid;

    // Disk: a title edit local never saw. Local stays on the ancestor.
    let mut external = reopen_kdbx(&f.kdbx_path);
    external
        .edit_entry(
            keepass_core::model::EntryId(seed_uuid),
            keepass_core::model::HistoryPolicy::Snapshot,
            |e| e.set_title("disk-rename"),
        )
        .expect("disk edit");
    let bytes = external.save_to_bytes().expect("save");
    std::fs::write(&f.kdbx_path, &bytes).expect("write");

    let result = f
        .engine
        .reconcile_with_disk_park_conflicts(&f.kdbx_path, &composite(), chrono::Utc::now())
        .expect("reconcile");
    match result {
        ParkConflictsResult::Applied {
            applied,
            needs_write_back,
            ..
        } => {
            assert_eq!(applied.entries_updated, 1, "the disk edit advanced local");
            assert!(
                !needs_write_back,
                "adopting a one-way ingest converges onto the file — nothing to push back",
            );
        }
        other => panic!("expected Applied, got {other:?}"),
    }
}

/// A genuine two-sided merge — local holds an unsaved edit while the
/// disk file brings independent news — leaves the merged state holding
/// content the file lacks, so `Applied` reports
/// `needs_write_back: true`: the file peer's only transport is a
/// client write-back, and exactly one save converges the pair.
#[test]
fn park_two_sided_merge_needs_write_back() {
    let mut f = fixture();
    let seed_uuid = f
        .engine
        .list_entries(None, keys_engine::Pagination::all())
        .expect("list")[0]
        .uuid;

    // Local: an unsaved username edit (mirror only, not on disk).
    f.engine
        .update_entry(
            seed_uuid,
            keys_engine::EntryUpdate {
                username: Some("local-user".into()),
                ..Default::default()
            },
        )
        .expect("local edit");

    // Disk: an independent new entry (no overlap with the local edit).
    let mut external = reopen_kdbx(&f.kdbx_path);
    let root = external.vault().root.id;
    external
        .add_entry(root, NewEntry::new("disk-addition"))
        .expect("disk add");
    let bytes = external.save_to_bytes().expect("save");
    std::fs::write(&f.kdbx_path, &bytes).expect("write");

    let result = f
        .engine
        .reconcile_with_disk_park_conflicts(&f.kdbx_path, &composite(), chrono::Utc::now())
        .expect("reconcile");
    match result {
        ParkConflictsResult::Applied {
            applied,
            needs_write_back,
            ..
        } => {
            assert_eq!(applied.entries_added, 1, "the disk addition advanced local");
            assert!(
                needs_write_back,
                "the merged state holds a local edit the file lacks — push it back",
            );
        }
        other => panic!("expected Applied, got {other:?}"),
    }
}

#[test]
fn reconcile_round_trip_with_file_watcher() {
    // End-to-end: real NotifyFileWatcher fires when the disk file is
    // mutated externally; the watcher's reconcile-trigger drives a
    // call into `reconcile_with_disk_park_conflicts`; the observer
    // captures the resulting `ExternalChangeMerged` event.
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("keys.db");
    let kdbx_path = dir.path().join("vault.kdbx");

    let mut kdbx = fresh_kdbx();
    let root = kdbx.vault().root.id;
    kdbx.add_entry(root, NewEntry::new("seed")).expect("seed");

    let watcher: Arc<dyn keys_engine::FileWatcher> =
        Arc::new(NotifyFileWatcher::new(kdbx_path.clone()).expect("watcher"));

    let mut engine = Engine::open(
        &db_path,
        &FixedKey(DB_KEY_BYTES),
        protector(),
        Some(Arc::clone(&watcher)),
    )
    .expect("open engine");
    engine.ingest_from_kdbx(&kdbx).expect("ingest");
    engine
        .save_to_kdbx(&kdbx_path, &mut kdbx, None)
        .expect("initial save");

    let observer = Arc::new(CaptureObserver::default());
    engine.set_observer(observer.clone());

    // We can't call `engine.reconcile_with_disk_park_conflicts` directly from a
    // ReconcileTrigger because the engine is owned outside the
    // trigger. Use a channel: the trigger pushes a "go" signal, the
    // test thread drains it and calls reconcile on the engine.
    let (tx, rx) = std::sync::mpsc::channel::<()>();
    engine.set_reconcile_trigger(Arc::new(ChannelTrigger(Mutex::new(tx))));

    // External edit: open the kdbx, add an entry, write the bytes.
    let mut external = reopen_kdbx(&kdbx_path);
    let ext_root = external.vault().root.id;
    external
        .add_entry(ext_root, NewEntry::new("ext"))
        .expect("ext add");
    let bytes = external.save_to_bytes().expect("save");
    // Replace, not "rename over" — the watcher will see a Modify event.
    std::fs::write(&kdbx_path, &bytes).expect("write");

    // Wait for the trigger to fire (give the watcher a generous window).
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    let mut got_signal = false;
    while std::time::Instant::now() < deadline {
        if rx.recv_timeout(Duration::from_millis(200)).is_ok() {
            got_signal = true;
            break;
        }
    }
    assert!(got_signal, "file watcher trigger did not fire in time");

    // Drain any further triggers before reconciling.
    while rx.try_recv().is_ok() {}

    let result = engine
        .reconcile_with_disk_park_conflicts(&kdbx_path, &composite(), chrono::Utc::now())
        .expect("reconcile");
    assert!(
        matches!(result, ParkConflictsResult::Applied { .. }),
        "expected Applied from watcher-driven reconcile, got {result:?}",
    );
    let events = observer.snapshot();
    assert!(
        events
            .iter()
            .any(|e| matches!(e, ChangeEvent::ExternalChangeMerged { .. })),
        "expected ExternalChangeMerged event",
    );
}

/// ARC C watermark semantics, direction 1: adopting a one-sided disk
/// edit into a CLEAN mirror is a digest-proven correspondence point —
/// the engine settles the persistence watermark itself, so a
/// save-iff-dirty orchestrator won't rewrite identical bytes (mtime
/// churn, the reconcile ping-pong seed).
#[test]
fn digest_equal_adoption_settles_a_clean_mirror() {
    let mut f = fixture();
    f.engine
        .record_ingested_kdbx_signature(
            keys_engine::VouchedFile::read(&f.kdbx_path)
                .expect("read")
                .1,
            &reopen_kdbx(&f.kdbx_path),
        )
        .expect("settle");
    assert!(!f.engine.persistence_state().expect("state").is_dirty());
    let seed_uuid = f
        .engine
        .list_entries(None, keys_engine::Pagination::all())
        .expect("list")[0]
        .uuid;

    let mut external = reopen_kdbx(&f.kdbx_path);
    external
        .edit_entry(
            keepass_core::model::EntryId(seed_uuid),
            keepass_core::model::HistoryPolicy::Snapshot,
            |e| e.set_title("disk-rename"),
        )
        .expect("disk edit");
    let bytes = external.save_to_bytes().expect("save");
    std::fs::write(&f.kdbx_path, &bytes).expect("write");

    let result = f
        .engine
        .reconcile_with_disk_park_conflicts(&f.kdbx_path, &composite(), chrono::Utc::now())
        .expect("reconcile");
    assert!(
        matches!(
            result,
            ParkConflictsResult::Applied {
                needs_write_back: false,
                ..
            }
        ),
        "one-sided adoption should be digest-equal, got {result:?}"
    );
    assert!(
        !f.engine.persistence_state().expect("state").is_dirty(),
        "a clean mirror adopting a one-sided disk edit must settle — \
         flushing here would rewrite identical bytes"
    );
}

/// ARC C watermark semantics, direction 2 (the data-loss guard): the
/// content digest deliberately excludes history/timestamps, so
/// digest-equality can NEVER prove a pending digest-invisible local
/// change (here: a last-accessed touch) reached the file. A mirror
/// that was dirty going into the reconcile must come out dirty, or the
/// pending change silently dies at the next mirror rebuild.
#[test]
fn digest_equal_adoption_never_settles_over_pending_local_change() {
    let mut f = fixture();
    f.engine
        .record_ingested_kdbx_signature(
            keys_engine::VouchedFile::read(&f.kdbx_path)
                .expect("read")
                .1,
            &reopen_kdbx(&f.kdbx_path),
        )
        .expect("settle");
    let seed_uuid = f
        .engine
        .list_entries(None, keys_engine::Pagination::all())
        .expect("list")[0]
        .uuid;

    // Digest-invisible local change: accessed_at projects into the
    // KDBX but is outside the digest's scope.
    f.engine.touch_entry(seed_uuid).expect("touch");
    assert!(
        f.engine.persistence_state().expect("state").is_dirty(),
        "the touch must owe a write"
    );

    let mut external = reopen_kdbx(&f.kdbx_path);
    external
        .edit_entry(
            keepass_core::model::EntryId(seed_uuid),
            keepass_core::model::HistoryPolicy::Snapshot,
            |e| e.set_title("disk-rename"),
        )
        .expect("disk edit");
    let bytes = external.save_to_bytes().expect("save");
    std::fs::write(&f.kdbx_path, &bytes).expect("write");

    let result = f
        .engine
        .reconcile_with_disk_park_conflicts(&f.kdbx_path, &composite(), chrono::Utc::now())
        .expect("reconcile");
    assert!(
        matches!(
            result,
            ParkConflictsResult::Applied {
                needs_write_back: false,
                ..
            }
        ),
        "the touch is digest-invisible, so this still reads digest-equal, got {result:?}"
    );
    assert!(
        f.engine.persistence_state().expect("state").is_dirty(),
        "a dirty mirror must stay dirty through a digest-equal adoption — \
         settling would silently drop the pending change"
    );
}

// ── The file's side of a held conflict ──────────────────────────────────

/// A mirror holding a conflict with the vault file, with its own version
/// since saved over the file's: the file's is in the conflict alone.
fn fixture_with_the_only_copy_held() -> (Fixture, uuid::Uuid) {
    let mut f = fixture();
    let seed = f
        .engine
        .list_entries(None, keys_engine::Pagination::all())
        .expect("list")[0]
        .uuid;
    rename(&mut f.engine, seed, "ours");
    write_externally(&f, |kdbx| {
        kdbx.edit_entry(
            keepass_core::model::EntryId(seed),
            keepass_core::model::HistoryPolicy::Snapshot,
            |e| e.set_title("theirs"),
        )
        .expect("external edit");
    });
    reconcile(&mut f);
    assert_eq!(f.engine.conflict_owners(seed).expect("owners"), ["file"]);
    save_over_the_file(&mut f);
    (f, seed)
}

fn save_over_the_file(f: &mut Fixture) {
    // Without a protector, as `Kdbx::replace_vault` asks: with one, the save
    // would restore the passwords the file had.
    let mut envelope = Kdbx::open(&f.kdbx_path)
        .expect("open kdbx")
        .read_header()
        .expect("read header")
        .unlock(&composite())
        .expect("unlock kdbx");
    f.engine
        .save_to_kdbx(&f.kdbx_path, &mut envelope, None)
        .expect("save over the file");
}

fn rename(engine: &mut Engine, entry: uuid::Uuid, title: &str) {
    let update = keys_engine::EntryUpdate {
        title: Some(title.into()),
        ..Default::default()
    };
    engine.update_entry(entry, update).expect("rename");
}

/// Another app opens the vault file, changes it with `edit` and writes it.
fn write_externally(f: &Fixture, edit: impl FnOnce(&mut Kdbx<Unlocked>)) {
    let mut external = reopen_kdbx(&f.kdbx_path);
    edit(&mut external);
    let bytes = external.save_to_bytes().expect("serialise");
    std::fs::write(&f.kdbx_path, bytes).expect("write");
}

fn reconcile(f: &mut Fixture) -> ParkConflictsResult {
    f.engine
        .reconcile_with_disk_park_conflicts(&f.kdbx_path, &composite(), chrono::Utc::now())
        .expect("reconcile")
}

/// The file agreeing with the mirror settles nothing when the mirror wrote
/// it: the held version is still there to choose.
#[test]
fn a_file_the_mirror_wrote_does_not_settle_the_conflict() {
    let (mut f, seed) = fixture_with_the_only_copy_held();
    write_externally(&f, |_| {});
    reconcile(&mut f);
    assert_eq!(f.engine.conflict_owners(seed).expect("owners"), ["file"]);
}

/// A second clashing version from the file doesn't displace a held one that
/// neither copy has, and a third that descends from the second adds nothing.
#[test]
fn another_clash_from_the_file_keeps_the_version_held() {
    let (mut f, seed) = fixture_with_the_only_copy_held();
    // Ours moves on unsaved, so the file's next rename clashes with it.
    rename(&mut f.engine, seed, "ours again");
    for title in ["theirs too", "theirs three"] {
        write_externally(&f, |kdbx| {
            kdbx.edit_entry(
                keepass_core::model::EntryId(seed),
                keepass_core::model::HistoryPolicy::Snapshot,
                |e| e.set_title(title),
            )
            .expect("external edit");
        });
        reconcile(&mut f);
        let owners = f.engine.conflict_owners(seed).expect("owners");
        assert_eq!(owners.len(), 2, "{title}: {owners:?}");
        assert_eq!(owners[0], "file");
        assert!(owners[1].starts_with("file:"), "{owners:?}");
    }
}

/// A deletion of an entry whose conflict holds a version nobody else has
/// brings the entry back, dated after the deletion so that every copy agrees,
/// even when the deletion is dated ahead of this clock.
#[test]
fn a_deletion_does_not_take_a_held_version_with_it() {
    for ahead in [chrono::TimeDelta::zero(), chrono::TimeDelta::days(1)] {
        let (mut f, seed) = fixture_with_the_only_copy_held();
        let deleted_at = chrono::Utc::now() + ahead;
        write_externally(&f, |kdbx| {
            kdbx.delete_entry(keepass_core::model::EntryId(seed))
                .expect("external delete");
            let mut vault = kdbx.vault().clone();
            for tombstone in &mut vault.deleted_objects {
                tombstone.deleted_at = Some(deleted_at);
            }
            kdbx.replace_vault(vault);
        });
        let result = reconcile(&mut f);
        assert!(
            matches!(
                result,
                ParkConflictsResult::Applied {
                    needs_write_back: true,
                    ..
                }
            ),
            "{result:?}"
        );
        assert_eq!(f.engine.conflict_owners(seed).expect("owners"), ["file"]);
        let kept = f.engine.entry(seed).expect("read").expect("entry kept");
        assert!(
            kept.modified_at / 1000 > deleted_at.timestamp(),
            "{} doesn't win over {deleted_at:?}",
            kept.modified_at
        );
    }
}

fn retitle_externally(f: &Fixture, entry: uuid::Uuid, title: &str) {
    write_externally(f, |kdbx| {
        kdbx.edit_entry(
            keepass_core::model::EntryId(entry),
            keepass_core::model::HistoryPolicy::Snapshot,
            |e| e.set_title(title),
        )
        .expect("external edit");
    });
}

/// A file going back and forth between clashing versions is asked about once
/// for each, not once for each time it came.
#[test]
fn versions_that_come_back_are_set_aside_once() {
    let (mut f, seed) = fixture_with_the_only_copy_held();
    rename(&mut f.engine, seed, "ours again");
    let versions = ["one", "two"].map(|title| {
        let before = std::fs::read(&f.kdbx_path).expect("read");
        retitle_externally(&f, seed, title);
        let version = std::fs::read(&f.kdbx_path).expect("read");
        std::fs::write(&f.kdbx_path, before).expect("write");
        version
    });
    for version in versions.iter().cycle().take(6) {
        std::fs::write(&f.kdbx_path, version).expect("write");
        reconcile(&mut f);
    }
    // The first held, and one or both of these two set aside, plus the file's.
    let owners = f.engine.conflict_owners(seed).expect("owners");
    assert_eq!(owners.len(), 4, "{owners:?}");
}

/// Typing the held version's value ends the conflict, and what that version
/// had been before goes in the history: no other copy may have it.
#[test]
fn versions_before_the_one_held_are_kept_when_its_value_is_typed() {
    let mut f = fixture();
    let seed = f
        .engine
        .list_entries(None, keys_engine::Pagination::all())
        .expect("list")[0]
        .uuid;
    rename(&mut f.engine, seed, "ours");
    retitle_externally(&f, seed, "before theirs");
    retitle_externally(&f, seed, "theirs");
    reconcile(&mut f);
    assert_eq!(f.engine.conflict_owners(seed).expect("owners").len(), 1);
    save_over_the_file(&mut f);

    rename(&mut f.engine, seed, "theirs");
    assert_eq!(f.engine.conflict_owners(seed).expect("owners").len(), 0);
    let history = f.engine.history(seed).expect("history");
    assert!(history.iter().any(|v| v.title == "before theirs"));
    save_over_the_file(&mut f);
    let file = reopen_kdbx(&f.kdbx_path);
    let entry = file
        .vault()
        .iter_entries()
        .find(|e| e.id.0 == seed)
        .expect("entry");
    assert!(entry.history.iter().any(|v| v.title == "before theirs"));
}

/// A value put back in another app stands, and the version held goes in the
/// entry's history and is owed to the file. Whether or not it is put back in
/// the second the clash arose in: a vault file holds times to the second.
#[test]
fn a_value_put_back_is_not_replaced_by_the_held_version() {
    for a_second_later in [false, true] {
        let (mut f, seed) = fixture_with_the_only_copy_held();
        let original = f.engine.history(seed).expect("history")[0].title.clone();
        if a_second_later {
            std::thread::sleep(Duration::from_millis(1_100));
        }
        retitle_externally(&f, seed, &original);
        let put_back_at = modified_in_file(&f, seed);
        let result = reconcile(&mut f);
        assert!(
            matches!(
                result,
                ParkConflictsResult::Applied {
                    needs_write_back: true,
                    ..
                }
            ),
            "{result:?}"
        );
        assert_eq!(f.engine.conflict_owners(seed).expect("owners").len(), 0);
        let live = f.engine.entry(seed).expect("read").expect("entry");
        assert_eq!(live.title, original);
        assert_eq!(live.modified_at, put_back_at);
        let history = f.engine.history(seed).expect("history");
        let titles: Vec<_> = history.iter().map(|v| v.title.as_str()).collect();
        assert_eq!(titles, [original.as_str(), "ours", "theirs"]);
    }
}

fn modified_in_file(f: &Fixture, entry: uuid::Uuid) -> i64 {
    let file = reopen_kdbx(&f.kdbx_path);
    let entry = file
        .vault()
        .iter_entries()
        .find(|e| e.id.0 == entry)
        .expect("entry");
    let modified = entry.times.last_modification_time.expect("a time");
    modified.timestamp_millis()
}

/// When the version held in [`fixture_with_a_password_held`] expires, in Unix
/// seconds.
const HELD_EXPIRY: i64 = 1_900_000_000;

fn at_seconds(seconds: i64) -> chrono::DateTime<chrono::Utc> {
    chrono::DateTime::from_timestamp(seconds, 0).expect("time")
}

/// As [`fixture_with_the_only_copy_held`], but the held version also has a new
/// password, a tag and an expiry, which clash with nothing, and has lost its
/// oldest version, from before the password was first set. Returns the title
/// both sides changed too.
fn fixture_with_a_password_held() -> (Fixture, uuid::Uuid, String) {
    let mut f = fixture();
    let seed = f
        .engine
        .list_entries(None, keys_engine::Pagination::all())
        .expect("list")[0]
        .clone();
    let password = keys_engine::EntryUpdate {
        password: Some(SecretString::from("our password".to_string())),
        ..Default::default()
    };
    f.engine
        .update_entry(seed.uuid, password)
        .expect("password");
    save_over_the_file(&mut f);
    rename(&mut f.engine, seed.uuid, "ours");
    write_externally(&f, |kdbx| {
        let id = keepass_core::model::EntryId(seed.uuid);
        kdbx.edit_entry(id, keepass_core::model::HistoryPolicy::Snapshot, |e| {
            e.set_title("theirs");
            e.set_password(SecretString::from("their password".to_string()));
            e.set_tags(vec!["theirs".to_string()]);
            e.set_expiry(Some(at_seconds(HELD_EXPIRY)));
        })
        .expect("external edit");
        kdbx.edit_entry(id, keepass_core::model::HistoryPolicy::NoSnapshot, |e| {
            assert_eq!(e.history().len(), 2);
            assert!(e.remove_history_at(0));
        })
        .expect("external clear-out");
    });
    reconcile(&mut f);
    assert_eq!(
        f.engine.conflict_owners(seed.uuid).expect("owners"),
        ["file"]
    );
    save_over_the_file(&mut f);
    (f, seed.uuid, seed.title)
}

/// Nothing is held any more, and the held version's password is live.
fn assert_their_password_landed(f: &Fixture, seed: uuid::Uuid) {
    assert_eq!(f.engine.conflict_owners(seed).expect("owners").len(), 0);
    let password = f.engine.reveal_password(seed).expect("reveal");
    assert_eq!(password.expose_secret(), "their password");
}

/// Only the value put back stands: a new password that came with the held
/// version clashed with nothing, so it lands.
#[test]
fn what_else_the_held_version_changed_lands_beside_a_value_put_back() {
    let (mut f, seed, original) = fixture_with_a_password_held();
    retitle_externally(&f, seed, &original);
    reconcile(&mut f);
    assert_their_password_landed(&f, seed);
    let live = f.engine.entry(seed).expect("read").expect("entry");
    assert_eq!(live.title, original);
    assert_eq!(live.tags, ["theirs"]);
    let history = f.engine.history(seed).expect("history");
    assert!(history.iter().any(|v| v.title == "theirs"));
}

/// Taking the held version's title puts nothing back, whatever old versions
/// the held copy has lost.
#[test]
fn what_else_the_held_version_changed_lands_once_its_title_is_taken() {
    let (mut f, seed, _) = fixture_with_a_password_held();
    rename(&mut f.engine, seed, "theirs");
    reconcile(&mut f);
    assert_their_password_landed(&f, seed);
}

/// Nor does a tag added here, though the merge then changes the tags too.
#[test]
fn what_else_the_held_version_changed_lands_beside_a_tag_added_here() {
    let (mut f, seed, _) = fixture_with_a_password_held();
    f.engine
        .set_tags(seed, vec!["ours".to_string()])
        .expect("tag");
    rename(&mut f.engine, seed, "theirs");
    reconcile(&mut f);
    assert_their_password_landed(&f, seed);
    let mut tags = f.engine.entry(seed).expect("read").expect("entry").tags;
    tags.sort();
    assert_eq!(tags, ["ours", "theirs"]);
}

/// An expiry set in another app after the clash stays when the held version
/// lands beside it, whether its title is taken or put back. The merge compares
/// no expiry, and takes the older version's.
#[test]
fn a_later_expiry_is_not_undone_by_the_held_version() {
    for take_theirs in [true, false] {
        let (mut f, seed, original) = fixture_with_a_password_held();
        let expiry = at_seconds(HELD_EXPIRY + 1);
        write_externally(&f, |kdbx| {
            kdbx.edit_entry(
                keepass_core::model::EntryId(seed),
                keepass_core::model::HistoryPolicy::Snapshot,
                |e| {
                    e.set_title(if take_theirs { "theirs" } else { &original });
                    e.set_expiry(Some(expiry));
                    e.set_override_url("cmd://ours");
                    e.custom_data_mut()
                        .push(keepass_core::model::CustomDataItem::new(
                            "app.item".to_string(),
                            "ours".to_string(),
                            None,
                        ));
                },
            )
            .expect("external edit");
        });
        reconcile(&mut f);
        assert_their_password_landed(&f, seed);
        let live = f.engine.entry(seed).expect("read").expect("entry");
        assert_eq!(live.expires_at, Some(expiry.timestamp_millis()));
        save_over_the_file(&mut f);
        let file = reopen_kdbx(&f.kdbx_path);
        let entry = file
            .vault()
            .iter_entries()
            .find(|e| e.id.0 == seed)
            .expect("entry");
        assert_eq!(entry.override_url, "cmd://ours");
        assert!(entry.custom_data.iter().any(|c| c.key == "app.item"));
    }
}

/// The version edited last keeps an expiry set in it. The held version's is
/// then in no live entry, so that version goes in the history.
#[test]
fn an_expiry_that_does_not_land_is_in_the_history() {
    let (mut f, seed, _) = fixture_with_a_password_held();
    let ours = Some(at_seconds(HELD_EXPIRY + 1).timestamp_millis());
    std::thread::sleep(Duration::from_millis(1_100));
    let both = keys_engine::EntryUpdate {
        title: Some("theirs".to_string()),
        expires_at: Some(ours),
        ..Default::default()
    };
    f.engine.update_entry(seed, both).expect("edit");
    reconcile(&mut f);
    assert_their_password_landed(&f, seed);
    let live = f.engine.entry(seed).expect("read").expect("entry");
    assert_eq!(live.expires_at, ours);
    let held_expiry = Some(at_seconds(HELD_EXPIRY).timestamp_millis());
    let history = f.engine.history(seed).expect("history");
    assert!(history.iter().any(|v| v.expires_at == held_expiry));
}

/// One never touched here lands, though this version is the later: it clashed
/// with nothing.
#[test]
fn an_expiry_that_clashes_with_nothing_lands() {
    let (mut f, seed, _) = fixture_with_a_password_held();
    std::thread::sleep(Duration::from_millis(1_100));
    rename(&mut f.engine, seed, "theirs");
    reconcile(&mut f);
    let live = f.engine.entry(seed).expect("read").expect("entry");
    let held_expiry = Some(at_seconds(HELD_EXPIRY).timestamp_millis());
    assert_eq!(live.expires_at, held_expiry);
}
