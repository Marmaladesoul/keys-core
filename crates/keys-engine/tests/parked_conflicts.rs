//! Integration tests for non-blocking reconcile via
//! [`keys_engine::Engine::reconcile_with_disk_park_conflicts`] plus the
//! held-conflict badge ([`Engine::entries_with_parked_conflict`]).
//!
//! Under the hold-open redesign a genuine clash keeps each side's own
//! current value — no winner, no history marker — and the divergent entry
//! is *derived* into a held-conflict set the engine caches locally for the
//! badge. These tests assert that derived-set behaviour, not the retired
//! `keys.field_conflict.v1` history marker.
//!
//! Mirrors the fixture posture of `external_change_merge.rs`
//! (`FixedKey` + `FixedProtector` + seeded one-entry vault) so the two
//! test files exercise the same code path with different merge modes.

use std::sync::Arc;

use keepass_core::CompositeKey;
use keepass_core::kdbx::{Kdbx, Unlocked};
use keepass_core::model::{NewEntry, NewGroup};
use keepass_core::protector::{FieldProtector, ProtectorError, SessionKey};
use keys_engine::{
    ChangeEvent, DataChangeObserver, DbKey, Engine, FileStanding, HistoryVersionId, KeyProvider,
    KeyProviderError, ParkConflictsResult, PermanentDelete,
};

// ── Fixtures (duplicated from external_change_merge.rs intentionally —
//    `tests/` files can't share helpers without a shared `common` mod,
//    and the existing test posture is to inline). ──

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

/// Reopen `path` in an app whose clock stands at `now`.
fn reopen_kdbx_at(path: &std::path::Path, now: chrono::DateTime<chrono::Utc>) -> Kdbx<Unlocked> {
    Kdbx::open(path)
        .expect("open kdbx")
        .read_header()
        .expect("read header")
        .unlock_with_clock_and_protector(
            &composite(),
            Box::new(keepass_core::model::FixedClock(now)),
            Some(protector()),
        )
        .expect("unlock kdbx")
}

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
        Engine::open(&db_path, &FixedKey(DB_KEY_BYTES), protector()).expect("open engine");
    engine.ingest_from_kdbx(&kdbx).expect("ingest");
    engine
        .save_to_kdbx(&kdbx_path, &mut kdbx, None)
        .expect("initial save");
    let kdbx_reread = reopen_kdbx(&kdbx_path);
    engine
        .ingest_from_kdbx(&kdbx_reread)
        .expect("re-ingest from disk");
    Fixture {
        _dir: dir,
        kdbx_path,
        engine,
    }
}

// ── Tests ──

/// Trivial sanity: a clean reconcile with no actual divergence
/// returns `NoChange` from the park-conflicts surface too.
/// The identity of the version at `index` in the entry's history now.
fn version(engine: &Engine, entry: uuid::Uuid, index: usize) -> HistoryVersionId {
    engine.history(entry).expect("history")[index].id.clone()
}

#[test]
fn park_conflicts_no_change_when_in_sync() {
    let mut f = fixture();
    let result = f
        .engine
        .reconcile_with_disk_park_conflicts(&f.kdbx_path, &composite(), chrono::Utc::now())
        .expect("reconcile");
    assert!(matches!(result, ParkConflictsResult::NoChange));
}

/// Owner-rows scope (Phase 4): a peer-only **add** propagates. An add is
/// unambiguous (present beats absent) and needs no tombstone; a delete is
/// recognised via the peer's `<DeletedObjects>` tombstone (Phase 5b — see
/// `park_conflicts_propagates_peer_delete`). So a disk-side add advances local
/// ⇒ `Applied`, and the entry appears locally — not a conflict.
#[test]
fn park_conflicts_applies_peer_only_add() {
    let mut f = fixture();

    let mut external = reopen_kdbx(&f.kdbx_path);
    let root = external.vault().root.id;
    let new_id = external
        .add_entry(root, NewEntry::new("from-disk"))
        .expect("add external");
    let bytes = external.save_to_bytes().expect("save");
    std::fs::write(&f.kdbx_path, &bytes).expect("write");

    let result = f
        .engine
        .reconcile_with_disk_park_conflicts(&f.kdbx_path, &composite(), chrono::Utc::now())
        .expect("reconcile");

    assert!(
        matches!(result, ParkConflictsResult::Applied { .. }),
        "a peer-only add advances local and applies, got {result:?}",
    );

    let summaries = f
        .engine
        .list_entries(None, keys_engine::Pagination::all())
        .expect("list");
    assert!(
        summaries.iter().any(|s| s.uuid == new_id.0),
        "peer-only add is ingested locally",
    );
    assert!(
        f.engine
            .entries_with_parked_conflict()
            .expect("query")
            .is_empty(),
        "a peer-only add is not a conflict",
    );
}

/// Phase 5b on the live path: a disk-side **delete** (a `<DeletedObjects>`
/// tombstone) propagates — the entry is removed locally, the reconcile is
/// `Applied` (a real local change, like a peer-only add), and a re-reconcile is
/// a stable no-op (loop-safe). End-to-end: keepass-core records the disk
/// tombstone, `ingest_peer` consumes it.
#[test]
fn park_conflicts_propagates_peer_delete() {
    let mut f = fixture();
    let summaries = f
        .engine
        .list_entries(None, keys_engine::Pagination::all())
        .expect("list");
    let seed_uuid = summaries[0].uuid;

    // Disk side deletes the seed entry (keepass-core records the tombstone).
    let mut external = reopen_kdbx(&f.kdbx_path);
    external
        .delete_entry(keepass_core::model::EntryId(seed_uuid))
        .expect("disk delete");
    let bytes = external.save_to_bytes().expect("save");
    std::fs::write(&f.kdbx_path, &bytes).expect("write");

    let result = f
        .engine
        .reconcile_with_disk_park_conflicts(&f.kdbx_path, &composite(), chrono::Utc::now())
        .expect("reconcile");
    match result {
        ParkConflictsResult::Applied { applied, .. } => {
            assert_eq!(applied.entries_deleted, 1, "one entry deleted");
        }
        other => panic!("expected Applied, got {other:?}"),
    }

    let after = f
        .engine
        .list_entries(None, keys_engine::Pagination::all())
        .expect("list after");
    assert!(
        !after.iter().any(|s| s.uuid == seed_uuid),
        "peer-deleted entry removed locally",
    );

    // Loop-safety: the disk file no longer changes, so a re-reconcile is a
    // stable no-op (the unioned tombstone matches; nothing to advance).
    let again = f
        .engine
        .reconcile_with_disk_park_conflicts(&f.kdbx_path, &composite(), chrono::Utc::now())
        .expect("reconcile 2");
    assert!(
        matches!(again, ParkConflictsResult::NoChange),
        "re-reconcile after a propagated delete is a stable no-op, got {again:?}",
    );
}

/// The headline test under hold-open: a same-entry field clash on disk +
/// locally lands non-blocking. Each side keeps its **own** current value
/// (no winner, no `keys.field_conflict.v1` marker written to history), the
/// divergent entry surfaces in the derived held-conflict set, and a
/// re-reconcile with no further disk change is a stable no-op that leaves
/// the badge in place (loop-safe — no re-park, no churn).
#[test]
fn park_conflicts_holds_field_conflict_keeping_local() {
    let mut f = fixture();
    let summaries = f
        .engine
        .list_entries(None, keys_engine::Pagination::all())
        .expect("list");
    let seed_uuid = summaries[0].uuid;

    // Local edit via the engine.
    f.engine
        .update_entry(
            seed_uuid,
            keys_engine::EntryUpdate {
                title: Some("local-rename".into()),
                ..Default::default()
            },
        )
        .expect("local edit");

    // Concurrent disk edit via keepass-core.
    let mut external = reopen_kdbx(&f.kdbx_path);
    external
        .edit_entry(
            keepass_core::model::EntryId(seed_uuid),
            keepass_core::model::HistoryPolicy::Snapshot,
            |e| {
                e.set_title("disk-rename");
            },
        )
        .expect("disk edit");
    let bytes = external.save_to_bytes().expect("save");
    std::fs::write(&f.kdbx_path, &bytes).expect("write");

    // Hold-open: a held conflict that keeps local changes NOTHING locally,
    // so the loop-safety guard returns `NoChange` (NOT `Applied`) — that is
    // what stops a re-merge from re-saving + re-pushing forever. The badge
    // is still recorded (asserted below).
    let result = f
        .engine
        .reconcile_with_disk_park_conflicts(&f.kdbx_path, &composite(), chrono::Utc::now())
        .expect("reconcile");
    assert!(
        matches!(result, ParkConflictsResult::NoChange),
        "a held conflict that keeps local must be a no-op (loop-safe), got {result:?}",
    );

    // Hold-open keeps local: our current value is untouched (no winner).
    let after = f.engine.entry(seed_uuid).expect("entry").expect("present");
    assert_eq!(after.title, "local-rename");

    // The derived held set surfaces the entry for the badge.
    let held = f.engine.entries_with_parked_conflict().expect("query");
    assert_eq!(held, vec![seed_uuid]);

    // Clean cut: hold-open writes no `keys.field_conflict.v1` marker into
    // history (the divergence lives in current state, not on a marker).
    let history = f.engine.history(seed_uuid).expect("history");
    assert!(
        !history.iter().any(|h| h
            .custom_data
            .iter()
            .any(|cd| cd.key == "keys.field_conflict.v1")),
        "hold-open must not write a conflict marker into history",
    );

    // Loop-safety: disk is unchanged, so a second reconcile is a stable
    // no-op and the badge persists — no re-park, no doc-version churn.
    let again = f
        .engine
        .reconcile_with_disk_park_conflicts(&f.kdbx_path, &composite(), chrono::Utc::now())
        .expect("reconcile 2");
    assert!(
        matches!(again, ParkConflictsResult::NoChange),
        "re-reconcile of a held conflict must be a no-op, got {again:?}",
    );
    assert_eq!(
        f.engine.entries_with_parked_conflict().expect("query"),
        vec![seed_uuid],
        "badge persists across a no-op reconcile",
    );
}

/// The vault file's conflicts are kept under an id no peer's copy can be
/// ingested under, so a peer can't replace or clear them.
#[test]
fn a_peer_cannot_take_the_vault_files_owner_id() {
    const FILE_OWNER_ID: &str = "file";
    let mut f = fixture();
    let seed = f
        .engine
        .list_entries(None, keys_engine::Pagination::all())
        .expect("list")[0]
        .uuid;
    let mut external = reopen_kdbx(&f.kdbx_path);
    // A copy with no clash of its own: merged as the file, it would clear
    // the file's row.
    let peer_path = f.kdbx_path.with_file_name("peer.kdbx");
    f.engine
        .update_entry(
            seed,
            keys_engine::EntryUpdate {
                title: Some("local-rename".into()),
                ..Default::default()
            },
        )
        .expect("local edit");
    std::fs::copy(&f.kdbx_path, &peer_path).expect("peer copy");
    external
        .edit_entry(
            keepass_core::model::EntryId(seed),
            keepass_core::model::HistoryPolicy::Snapshot,
            |e| {
                e.set_title("disk-rename");
            },
        )
        .expect("disk edit");
    std::fs::write(&f.kdbx_path, external.save_to_bytes().expect("bytes")).expect("write");
    f.engine
        .reconcile_with_disk_park_conflicts(&f.kdbx_path, &composite(), chrono::Utc::now())
        .expect("reconcile");
    assert_eq!(
        f.engine.conflict_owners(seed).expect("owners"),
        [FILE_OWNER_ID]
    );

    let refused = f
        .engine
        .ingest_peer_from_kdbx(&peer_path, &composite(), FILE_OWNER_ID);
    assert!(
        matches!(refused, Err(keys_engine::EngineError::ReservedOwner)),
        "{refused:?}"
    );
    let peer = reopen_kdbx(&peer_path);
    // Nor any id under the file's, where versions it held before are kept.
    for id in [FILE_OWNER_ID, "file:", "file:0123"] {
        assert!(matches!(
            f.engine.ingest_peer(id, peer.vault()),
            Err(keys_engine::EngineError::ReservedOwner)
        ));
    }
    assert_eq!(
        f.engine.conflict_owners(seed).expect("owners"),
        [FILE_OWNER_ID],
        "a refused peer changed the file's conflict"
    );
}

/// Owner-rows contract (Phase 4): a held conflict advances **nothing** locally
/// — there is no silent facet-folding onto the held entry. Here the disk side
/// renames the title (→ held conflict) AND adds a tag local lacks. Under the
/// owner-rows model the entry classifies as a Conflict (item granularity: both
/// touched the same entry), so it holds open: local is untouched, the peer's
/// value (including its tag) is captured in the owner row for the resolver, and
/// the reconcile is `NoChange` (loop-safe — nothing advanced ⇒ nothing to
/// save). The peer's tag does NOT silently appear on the local entry; it
/// surfaces through the resolver's "theirs" instead. A re-reconcile stays a
/// stable no-op. The disk's edit is the later one, so its tag order would be
/// the one to take if the tags had settled.
#[test]
fn park_conflicts_held_entry_does_not_fold_peer_tag() {
    let mut f = fixture();
    let seed_uuid = f
        .engine
        .list_entries(None, keys_engine::Pagination::all())
        .expect("list")[0]
        .uuid;

    // Local: rename the title (one half of the field conflict).
    f.engine
        .update_entry(
            seed_uuid,
            keys_engine::EntryUpdate {
                title: Some("local-rename".into()),
                ..Default::default()
            },
        )
        .expect("local edit");

    // Disk: rename the SAME entry's title differently (→ Conflict) AND add a
    // tag local doesn't have.
    let later = chrono::Utc::now() + chrono::Duration::minutes(1);
    let mut external = reopen_kdbx_at(&f.kdbx_path, later);
    external
        .edit_entry(
            keepass_core::model::EntryId(seed_uuid),
            keepass_core::model::HistoryPolicy::Snapshot,
            |e| {
                e.set_title("disk-rename");
                e.add_tag("disk-only-tag");
            },
        )
        .expect("disk edit");
    let bytes = external.save_to_bytes().expect("save");
    std::fs::write(&f.kdbx_path, &bytes).expect("write");

    // Held conflict ⇒ nothing advances locally ⇒ NoChange (loop-safe).
    let result = f
        .engine
        .reconcile_with_disk_park_conflicts(&f.kdbx_path, &composite(), chrono::Utc::now())
        .expect("reconcile");
    assert!(
        matches!(result, ParkConflictsResult::NoChange),
        "a held conflict advances nothing locally ⇒ NoChange, got {result:?}",
    );

    // Held: local's conflicting title is kept, and the peer's tag is NOT
    // silently folded onto the local entry (it rides in the owner row).
    let after = f.engine.entry(seed_uuid).expect("entry").expect("present");
    assert_eq!(after.title, "local-rename", "hold-open keeps local's title");
    assert!(
        !after.tags.iter().any(|t| t == "disk-only-tag"),
        "the peer's tag must NOT be silently folded onto the held entry, got {:?}",
        after.tags,
    );

    // Badge set for the held entry.
    assert_eq!(
        f.engine.entries_with_parked_conflict().expect("query"),
        vec![seed_uuid],
    );

    // Loop-safety: disk unchanged → second reconcile is a stable no-op and the
    // badge persists.
    let again = f
        .engine
        .reconcile_with_disk_park_conflicts(&f.kdbx_path, &composite(), chrono::Utc::now())
        .expect("reconcile 2");
    assert!(
        matches!(again, ParkConflictsResult::NoChange),
        "re-reconcile of a held conflict must stay a no-op, got {again:?}",
    );
    assert_eq!(
        f.engine.entries_with_parked_conflict().expect("query"),
        vec![seed_uuid],
        "badge persists across a no-op reconcile",
    );
}

/// Phase 5d: a concurrent **group** rename alongside a held entry conflict is
/// adopted (group metadata LWW), while the entry conflict still holds —
/// the two facets are orthogonal. The reconcile is therefore `Applied` (the
/// group rename advanced the local side), the held entry keeps local's title
/// and stays badged, and a re-reconcile against the unchanged disk is a
/// stable no-op (loop-safe — the group name converged, the entry is still
/// held). Was `NoChange` before 5d group reconciliation, when the rename was
/// deferred rather than applied.
#[test]
fn park_conflicts_held_entry_group_rename_adopts_and_stays_loop_safe() {
    let mut f = fixture();
    let seed_uuid = f
        .engine
        .list_entries(None, keys_engine::Pagination::all())
        .expect("list")[0]
        .uuid;

    // Local: rename the entry title (one half of the field conflict).
    f.engine
        .update_entry(
            seed_uuid,
            keys_engine::EntryUpdate {
                title: Some("local-rename".into()),
                ..Default::default()
            },
        )
        .expect("local edit");

    // Disk: rename the SAME entry's title differently (→ Conflict) AND rename
    // the group that holds the entry (Phase-5 group scope).
    let mut external = reopen_kdbx(&f.kdbx_path);
    let root_id = external.vault().root.id;
    external
        .edit_entry(
            keepass_core::model::EntryId(seed_uuid),
            keepass_core::model::HistoryPolicy::Snapshot,
            |e| {
                e.set_title("disk-rename");
            },
        )
        .expect("disk entry edit");
    external
        .edit_group(root_id, |g| g.set_name("disk-renamed-group"))
        .expect("disk group rename");
    let bytes = external.save_to_bytes().expect("save");
    std::fs::write(&f.kdbx_path, &bytes).expect("write");

    // Held entry conflict + group rename ⇒ the rename is adopted (group
    // metadata LWW) ⇒ Applied; the entry stays held.
    let result = f
        .engine
        .reconcile_with_disk_park_conflicts(&f.kdbx_path, &composite(), chrono::Utc::now())
        .expect("reconcile");
    match result {
        ParkConflictsResult::Applied {
            applied, parked, ..
        } => {
            assert_eq!(applied.groups_updated, 1, "the group rename was adopted");
            assert_eq!(
                parked.entries_with_parked_conflict,
                vec![seed_uuid.to_string()],
                "the entry conflict is still held alongside the group rename",
            );
        }
        other => panic!("expected Applied (group rename adopted), got {other:?}"),
    }

    // The group rename landed locally.
    let root_name = f
        .engine
        .group_tree()
        .expect("groups")
        .into_iter()
        .find(|g| g.uuid == root_id.0)
        .expect("root group")
        .name;
    assert_eq!(root_name, "disk-renamed-group", "group rename adopted");

    // The held entry kept local's conflicting title and stays badged.
    let after = f.engine.entry(seed_uuid).expect("entry").expect("present");
    assert_eq!(after.title, "local-rename", "hold-open keeps local's title");
    assert_eq!(
        f.engine.entries_with_parked_conflict().expect("query"),
        vec![seed_uuid],
    );

    // Loop-safety: disk unchanged + group rename converged → second
    // reconcile is a stable no-op (nothing new to advance; entry still held).
    let again = f
        .engine
        .reconcile_with_disk_park_conflicts(&f.kdbx_path, &composite(), chrono::Utc::now())
        .expect("reconcile 2");
    assert!(
        matches!(again, ParkConflictsResult::NoChange),
        "re-reconcile must stay a no-op once the rename converged, got {again:?}",
    );
}

/// Regression for the icon-conflict sync loop (the soak bug): a held ICON
/// conflict must be loop-safe just like a field conflict. The danger is the
/// shared custom-icon POOL — the merge transiently unions the peer's icon
/// (here the disk side carries it in its `<CustomIcons>` pool), but that
/// icon is unreferenced (hold-open keeps local's icon) and the save-time GC
/// would strip it, so it must NOT count as a real change. If it did, every
/// merge would re-save with different bytes → push → peer merges → push →
/// forever. Asserts the reconcile takes no content, the badge is set, local's
/// icon is kept, and a re-reconcile of the same file, phantom icon and all, is
/// a no-op.
#[test]
fn park_conflicts_holds_icon_conflict_loop_safe() {
    let mut f = fixture();
    let seed_uuid = f
        .engine
        .list_entries(None, keys_engine::Pagination::all())
        .expect("list")[0]
        .uuid;

    // Local: set the entry's icon to a custom UUID (no pool bitmap needed —
    // the merge keys on the entry's `custom_icon_uuid`).
    let local_icon = uuid::Uuid::new_v4();
    f.engine
        .update_entry(
            seed_uuid,
            keys_engine::EntryUpdate {
                icon: Some(keys_engine::IconRef::Custom(local_icon)),
                ..Default::default()
            },
        )
        .expect("local icon");

    // Disk: a DIFFERENT custom icon, and put it in the disk's <CustomIcons>
    // pool so the merge's pool-union actually has the peer icon to fold in —
    // this is what reproduced the loop.
    let mut external = reopen_kdbx(&f.kdbx_path);
    let disk_icon = external.add_custom_icon(vec![0x89, 0x50, 0x4e, 0x47, 1, 2, 3, 4]);
    external
        .edit_entry(
            keepass_core::model::EntryId(seed_uuid),
            keepass_core::model::HistoryPolicy::Snapshot,
            |e| e.set_custom_icon(Some(disk_icon)),
        )
        .expect("disk icon");
    let bytes = external.save_to_bytes().expect("save");
    std::fs::write(&f.kdbx_path, &bytes).expect("write");

    // A held icon conflict takes no content (hold-open keeps local_icon; the
    // peer's pool icon is a phantom the save-GC strips). Adding an icon does
    // stamp the file's `settings_changed`, and that date is taken, once.
    let result = f
        .engine
        .reconcile_with_disk_park_conflicts(&f.kdbx_path, &composite(), chrono::Utc::now())
        .expect("reconcile");
    let ParkConflictsResult::Applied { applied, .. } = &result else {
        panic!("the file's newer settings date must be reported, got {result:?}");
    };
    assert!(applied.settings_updated, "got {applied:?}");
    let mut content = applied.clone();
    content.settings_updated = false;
    assert_eq!(
        content,
        keys_engine::MergeStats::default(),
        "a held icon conflict must take no content",
    );

    // Badge set; local icon kept.
    assert_eq!(
        f.engine.entries_with_parked_conflict().expect("query"),
        vec![seed_uuid],
        "the icon-conflicted entry is badged",
    );
    let after = f.engine.entry(seed_uuid).expect("entry").expect("present");
    assert!(
        matches!(after.icon, keys_engine::IconRef::Custom(u) if u == local_icon),
        "hold-open keeps the local icon, got {:?}",
        after.icon,
    );

    // A second reconcile with no further disk change is a no-op and the badge
    // persists — the loop is dead.
    let again = f
        .engine
        .reconcile_with_disk_park_conflicts(&f.kdbx_path, &composite(), chrono::Utc::now())
        .expect("reconcile 2");
    assert!(
        matches!(again, ParkConflictsResult::NoChange),
        "re-reconcile of a held icon conflict must stay a no-op, got {again:?}",
    );
    assert_eq!(
        f.engine.entries_with_parked_conflict().expect("query"),
        vec![seed_uuid],
    );
}

/// Regression test for Bug #1 — `vaults_equivalent` short-circuited
/// reconcile on content-only edits (password/tags/custom fields/
/// attachments/custom icon), so a password edit on one Mac never
/// propagated to a peer. The fix replaces the field-content comparator
/// with a byte-equivalence check against the engine's last-saved
/// baseline. If the disk bytes differ from the baseline, the merge
/// runs unconditionally; identical content produces empty buckets that
/// the apply path treats as a no-op.
#[test]
fn two_engine_one_sided_password_edit_propagates() {
    use secrecy::{ExposeSecret, SecretString};

    let dir = tempfile::tempdir().expect("tempdir");
    let kdbx_path = dir.path().join("vault.kdbx");
    let mut kdbx = fresh_kdbx();
    let root = kdbx.vault().root.id;
    kdbx.add_entry(root, NewEntry::new("seed")).expect("seed");

    // Engine A: ingests, saves the kdbx to disk.
    let db_a = dir.path().join("a.db");
    let mut engine_a = Engine::open(&db_a, &FixedKey(DB_KEY_BYTES), protector()).expect("open a");
    engine_a.ingest_from_kdbx(&kdbx).expect("a ingest");
    engine_a
        .save_to_kdbx(&kdbx_path, &mut kdbx, None)
        .expect("a save");

    // Engine B: reads the kdbx A wrote, ingests, then re-ingests after
    // re-reading from disk so its baseline equals the disk bytes.
    let kdbx_b_view = reopen_kdbx(&kdbx_path);
    let db_b = dir.path().join("b.db");
    let mut engine_b = Engine::open(&db_b, &FixedKey(DB_KEY_BYTES), protector()).expect("open b");
    engine_b.ingest_from_kdbx(&kdbx_b_view).expect("b ingest");
    // Run an initial reconcile so B picks up the current disk bytes as
    // its baseline. (Without this, B's `last_saved_kdbx_bytes` is None
    // and the short-circuit falls through anyway, but we want to
    // exercise the post-baseline path.)
    let _ = engine_b
        .reconcile_with_disk_park_conflicts(&kdbx_path, &composite(), chrono::Utc::now())
        .expect("b initial reconcile");

    let seed_uuid = engine_a
        .list_entries(None, keys_engine::Pagination::all())
        .expect("list")[0]
        .uuid;

    // A edits ONLY the password — the kind of edit `vaults_equivalent`
    // used to ignore (it only compared title/username/url/notes).
    engine_a
        .update_entry(
            seed_uuid,
            keys_engine::EntryUpdate {
                password: Some(SecretString::from("new-secret-pw".to_string())),
                ..Default::default()
            },
        )
        .expect("a edit pw");
    engine_a
        .save_to_kdbx(&kdbx_path, &mut kdbx, None)
        .expect("a save 2");

    // B reconciles — must see the password edit, not NoChange.
    let result = engine_b
        .reconcile_with_disk_park_conflicts(&kdbx_path, &composite(), chrono::Utc::now())
        .expect("b reconcile");
    match result {
        ParkConflictsResult::Applied { .. } => {
            // The merge ran. Whether the change lands in
            // `entries_updated` or via the park path is incidental for
            // Bug #1 — what matters is that the short-circuit didn't
            // swallow it. The password assertion below proves the
            // edit actually reached B.
        }
        ParkConflictsResult::NoChange => {
            panic!("password-only edit was lost (Bug #1 — vaults_equivalent ignored password)")
        }
        other => panic!("unexpected: {other:?}"),
    }

    // Verify the password actually landed in B's projection.
    let revealed = engine_b.reveal_password(seed_uuid).expect("reveal");
    assert_eq!(revealed.expose_secret(), "new-secret-pw");
}

/// Regression test for the iroh ping-pong loop: after both sides
/// converge on the same logical content, the receiving engine must
/// return `NoChange` even though the disk bytes don't byte-equal the
/// engine's last-saved baseline (every save produces fresh
/// encryption nonces). Without this guard, every reconcile would
/// return `Applied` with zero stats, triggering a save+push cascade
/// that the peer answers with another save+push, forever.
#[test]
fn empty_outcome_after_byte_different_input_returns_no_change() {
    use std::io::Write;

    let dir = tempfile::tempdir().expect("tempdir");
    let kdbx_path = dir.path().join("vault.kdbx");
    let mut kdbx = fresh_kdbx();
    let root = kdbx.vault().root.id;
    kdbx.add_entry(root, NewEntry::new("seed")).expect("seed");
    let db_a = dir.path().join("a.db");
    let mut engine_a = Engine::open(&db_a, &FixedKey(DB_KEY_BYTES), protector()).expect("open a");
    engine_a.ingest_from_kdbx(&kdbx).expect("a ingest");
    engine_a
        .save_to_kdbx(&kdbx_path, &mut kdbx, None)
        .expect("a initial save");

    // Engine A re-saves the kdbx WITHOUT mutating any content. The
    // re-save produces fresh bytes (new encryption nonce) but the
    // logical content is identical. Simulates peer's "save +
    // push-back" after an empty-merge reconcile.
    engine_a
        .save_to_kdbx(&kdbx_path, &mut kdbx, None)
        .expect("a re-save");
    let disk_bytes_after_resave = std::fs::read(&kdbx_path).expect("read");
    // Rewrite the file so the on-disk bytes differ from what A just
    // wrote (fresh nonce, identical content) — this exercises the
    // content-digest no-op discrimination on the park path, where
    // byte-different-but-content-identical must still resolve to
    // NoChange. Open the kdbx fresh and re-save it via a separate
    // handle so the bytes on disk differ from what A wrote.
    let external = reopen_kdbx(&kdbx_path);
    let alt_bytes = external.save_to_bytes().expect("external save");
    assert_ne!(
        disk_bytes_after_resave, alt_bytes,
        "fresh nonce should produce different bytes",
    );
    {
        let mut f = std::fs::File::create(&kdbx_path).expect("open for write");
        f.write_all(&alt_bytes).expect("overwrite");
    }

    // Now A's last-saved baseline (disk_bytes_after_resave) differs
    // from disk_bytes (alt_bytes). Reconcile should run the merge,
    // see empty buckets, and return NoChange.
    let result = engine_a
        .reconcile_with_disk_park_conflicts(&kdbx_path, &composite(), chrono::Utc::now())
        .expect("reconcile");
    assert!(
        matches!(result, ParkConflictsResult::NoChange),
        "byte-different but content-equivalent disk must yield NoChange, got: {result:?}",
    );
}

/// Bug #2 regression: a one-sided engine edit on Mac-A must reconcile
/// cleanly on Mac-B without parking a conflict. Before the fix the
/// engine's mutations didn't push a history snapshot of the pre-edit
/// state, so the projected kdbx had empty `<History>` for the edited
/// entry — the peer's merger then had no common ancestor and fell back
/// to parking. After the fix, A's save carries the pre-edit snapshot
/// and the merger adopts the change as a clean update.
#[test]
fn two_engine_one_sided_title_edit_updates_without_parking() {
    let dir = tempfile::tempdir().expect("tempdir");
    let kdbx_path = dir.path().join("vault.kdbx");

    let mut kdbx = fresh_kdbx();
    let root = kdbx.vault().root.id;
    kdbx.add_entry(root, NewEntry::new("seed"))
        .expect("seed entry");

    // Mac-A engine: owns the kdbx, will edit and save.
    let db_a = dir.path().join("a.db");
    let mut engine_a = Engine::open(&db_a, &FixedKey(DB_KEY_BYTES), protector()).expect("open a");
    engine_a.ingest_from_kdbx(&kdbx).expect("a ingest");
    engine_a
        .save_to_kdbx(&kdbx_path, &mut kdbx, None)
        .expect("a initial save");

    // Mac-B engine: ingests from the same disk file.
    let kdbx_b_view = reopen_kdbx(&kdbx_path);
    let db_b = dir.path().join("b.db");
    let mut engine_b = Engine::open(&db_b, &FixedKey(DB_KEY_BYTES), protector()).expect("open b");
    engine_b.ingest_from_kdbx(&kdbx_b_view).expect("b ingest");

    let summaries = engine_a
        .list_entries(None, keys_engine::Pagination::all())
        .expect("list");
    let seed_uuid = summaries[0].uuid;

    // Mac-A: edit the title via the engine, save to disk.
    engine_a
        .update_entry(
            seed_uuid,
            keys_engine::EntryUpdate {
                title: Some("edited-on-A".into()),
                ..Default::default()
            },
        )
        .expect("a edit");
    engine_a
        .save_to_kdbx(&kdbx_path, &mut kdbx, None)
        .expect("a save");

    // Mac-B: reconcile against the updated disk. No conflict should be parked.
    let result = engine_b
        .reconcile_with_disk_park_conflicts(&kdbx_path, &composite(), chrono::Utc::now())
        .expect("b reconcile");

    match result {
        ParkConflictsResult::Applied {
            applied, parked, ..
        } => {
            assert!(
                parked.entries_with_parked_conflict.is_empty(),
                "B should not park; got: {:?}",
                parked.entries_with_parked_conflict
            );
            assert_eq!(
                applied.entries_updated, 1,
                "B should adopt A's edit as a clean update"
            );
        }
        other => panic!("expected Applied with one update, got {other:?}"),
    }

    let after = engine_b.entry(seed_uuid).expect("entry").expect("present");
    assert_eq!(after.title, "edited-on-A");
}

/// Phase 5d: a one-sided entry MOVE reconciles across peers via
/// `<LocationChanged>` LWW, and the replicas CONVERGE on one location.
/// A and B fork from a shared base holding a Folder group; A moves the
/// seed into Folder; both sync both ways. A pure move is
/// content-identical, so classify alone verdicts `InSync` —
/// `reconcile_entry_location` is what carries it; the two sides must
/// end up agreeing on the entry's group (whichever the deterministic
/// LWW + tiebreak selects).
///
/// We assert *convergence* rather than a fixed destination: the move's
/// `location_changed` and the entry's creation-time stamp can land in
/// the same floored second in a fast test (keepass-core stamps
/// `location_changed` on creation too), so the same-second tiebreak —
/// not wall-clock — decides the winner. Convergence is the contract;
/// the deterministic-winner direction is pinned by keyhole's
/// `move-lww.sh` (which separates the seconds with a sleep).
#[test]
fn two_engine_move_reconciles_and_converges() {
    let dir = tempfile::tempdir().expect("tempdir");

    // Shared base: one entry at root + a Folder group, so the move has a
    // destination both replicas already hold (peer-only group adoption is
    // a later 5d slice).
    let mut kdbx = fresh_kdbx();
    let root = kdbx.vault().root.id;
    let folder = kdbx
        .add_group(root, NewGroup::new("Folder"))
        .expect("add folder");
    let seed = kdbx
        .add_entry(root, NewEntry::new("Mover"))
        .expect("seed")
        .0;

    let kdbx_a = dir.path().join("a.kdbx");
    let kdbx_b = dir.path().join("b.kdbx");
    let db_a = dir.path().join("a.db");
    let mut engine_a = Engine::open(&db_a, &FixedKey(DB_KEY_BYTES), protector()).expect("open a");
    engine_a.ingest_from_kdbx(&kdbx).expect("a ingest");
    engine_a
        .save_to_kdbx(&kdbx_a, &mut kdbx, None)
        .expect("a save");

    // B forks from the same on-disk base and keeps its own KDBX file.
    let db_b = dir.path().join("b.db");
    let mut engine_b = Engine::open(&db_b, &FixedKey(DB_KEY_BYTES), protector()).expect("open b");
    engine_b
        .ingest_from_kdbx(&reopen_kdbx(&kdbx_a))
        .expect("b ingest");
    let mut handle_b = reopen_kdbx(&kdbx_a);
    engine_b
        .save_to_kdbx(&kdbx_b, &mut handle_b, None)
        .expect("b save");

    // Pre-state: the two replicas disagree on the entry's group (B at
    // root, A about to move it), so a no-op reconcile would leave them
    // diverged — the assertion below has teeth.
    engine_a.move_entry(seed, folder.0).expect("a move");
    let mut handle_a = reopen_kdbx(&kdbx_a);
    engine_a
        .save_to_kdbx(&kdbx_a, &mut handle_a, None)
        .expect("a save 2");

    // Exchange both ways: B ingests A, then A ingests B (re-saving each
    // so the next pull reads the reconciled state).
    engine_b
        .ingest_peer_from_kdbx(&kdbx_a, &composite(), "device-a")
        .expect("b ingest a");
    let mut hb = reopen_kdbx(&kdbx_b);
    engine_b
        .save_to_kdbx(&kdbx_b, &mut hb, None)
        .expect("b save 2");
    engine_a
        .ingest_peer_from_kdbx(&kdbx_b, &composite(), "device-b")
        .expect("a ingest b");

    // Converged: both digests equal, and the entry sits in exactly one
    // group on each side — the same group.
    assert_eq!(
        engine_a.content_digest().expect("a digest"),
        engine_b.content_digest().expect("b digest"),
        "replicas converged after the move exchange",
    );
    let a_in_folder = !engine_a
        .list_entries(Some(folder.0), keys_engine::Pagination::all())
        .expect("a folder")
        .is_empty();
    let b_in_folder = !engine_b
        .list_entries(Some(folder.0), keys_engine::Pagination::all())
        .expect("b folder")
        .is_empty();
    assert_eq!(a_in_folder, b_in_folder, "both agree on the entry's group");
}

/// History-deletion privacy fix (part 2): deleting one history snapshot
/// (the "scrub this old/leaked version" action) must PROPAGATE cross-peer.
/// The deletion leaves the LIVE entry untouched, so classify verdicts the
/// entry `InSync` and the per-entry history-tombstone reconcile is what
/// carries it — `delete_history_version` writes a `keys.history_tombstones.v2`
/// record (part 1), and `ingest_peer` unions + prunes against it (part 2).
///
/// A builds history [v0, v1, v2] (live v3); B forks with the full history;
/// A scrubs v1. After a both-ways sync the replicas must AGREE on the
/// surviving history {v0, v2} — not diverge, not resurrect v1 — and the
/// deletion must survive a fresh disk read on the receiving side.
#[test]
#[allow(clippy::too_many_lines)]
fn two_engine_history_delete_propagates() {
    let dir = tempfile::tempdir().expect("tempdir");

    // Base: one entry, username v0. A builds the history via engine edits.
    let mut kdbx = fresh_kdbx();
    let root = kdbx.vault().root.id;
    kdbx.add_entry(root, NewEntry::new("E").username("v0"))
        .expect("seed entry");

    let kdbx_a = dir.path().join("a.kdbx");
    let kdbx_b = dir.path().join("b.kdbx");
    let db_a = dir.path().join("a.db");
    let mut engine_a = Engine::open(&db_a, &FixedKey(DB_KEY_BYTES), protector()).expect("open a");
    engine_a.ingest_from_kdbx(&kdbx).expect("a ingest");

    let seed = engine_a
        .list_entries(None, keys_engine::Pagination::all())
        .expect("list")[0]
        .uuid;

    // Three edits → history snapshots v0, v1, v2 (live entry is v3).
    for u in ["v1", "v2", "v3"] {
        engine_a
            .update_entry(
                seed,
                keys_engine::EntryUpdate {
                    username: Some(u.to_string()),
                    ..Default::default()
                },
            )
            .expect("a edit");
    }
    engine_a
        .save_to_kdbx(&kdbx_a, &mut kdbx, None)
        .expect("a save");

    let hist_usernames = |e: &Engine, uuid| -> Vec<String> {
        let mut us: Vec<String> = e
            .history(uuid)
            .expect("history")
            .into_iter()
            .map(|h| h.username)
            .collect();
        us.sort();
        us
    };
    assert_eq!(
        hist_usernames(&engine_a, seed),
        vec!["v0", "v1", "v2"],
        "base history before the scrub",
    );

    // B forks from A's on-disk base with the full history, keeps its own file.
    let db_b = dir.path().join("b.db");
    let mut engine_b = Engine::open(&db_b, &FixedKey(DB_KEY_BYTES), protector()).expect("open b");
    engine_b
        .ingest_from_kdbx(&reopen_kdbx(&kdbx_a))
        .expect("b ingest");
    let mut handle_b = reopen_kdbx(&kdbx_a);
    engine_b
        .save_to_kdbx(&kdbx_b, &mut handle_b, None)
        .expect("b save");
    assert_eq!(
        hist_usernames(&engine_b, seed),
        vec!["v0", "v1", "v2"],
        "B forked with the full history",
    );

    // A scrubs the middle snapshot (v1, index 1 in oldest-first [v0, v1, v2]).
    engine_a
        .delete_history_version(seed, &version(&engine_a, seed, 1))
        .expect("a delete history");
    assert_eq!(
        hist_usernames(&engine_a, seed),
        vec!["v0", "v2"],
        "A's local delete dropped v1",
    );
    let mut handle_a = reopen_kdbx(&kdbx_a);
    engine_a
        .save_to_kdbx(&kdbx_a, &mut handle_a, None)
        .expect("a save 2");

    // Exchange both ways (re-saving so the next pull reads reconciled state).
    let applied = engine_b
        .ingest_peer_from_kdbx(&kdbx_a, &composite(), "device-a")
        .expect("b ingest a")
        .result;
    assert!(
        matches!(applied, ParkConflictsResult::Applied { .. }),
        "B must apply the history-deletion (not NoChange), got {applied:?}",
    );
    let mut hb = reopen_kdbx(&kdbx_b);
    engine_b
        .save_to_kdbx(&kdbx_b, &mut hb, None)
        .expect("b save 2");
    engine_a
        .ingest_peer_from_kdbx(&kdbx_b, &composite(), "device-b")
        .expect("a ingest b");

    // Converged: both agree on {v0, v2}; v1 did not resurrect or survive.
    assert_eq!(
        hist_usernames(&engine_a, seed),
        vec!["v0", "v2"],
        "A still {{v0, v2}} after the round trip",
    );
    assert_eq!(
        hist_usernames(&engine_b, seed),
        vec!["v0", "v2"],
        "the deletion propagated to B (v1 scrubbed)",
    );

    // Honest disk read: a fresh engine opening B's saved KDBX must see the
    // pruned history — i.e. the tombstone really hit the file, not just B's
    // warm mirror.
    let db_b2 = dir.path().join("b2.db");
    let mut engine_b2 =
        Engine::open(&db_b2, &FixedKey(DB_KEY_BYTES), protector()).expect("open b2");
    engine_b2
        .ingest_from_kdbx(&reopen_kdbx(&kdbx_b))
        .expect("b2 ingest");
    assert_eq!(
        hist_usernames(&engine_b2, seed),
        vec!["v0", "v2"],
        "deletion survives a fresh disk read of B's KDBX",
    );
}

/// Engine twin of the keyhole `history-quota-trim-propagates.sh` scenario:
/// a history snapshot dropped to satisfy the merged `HistoryMaxItems` quota
/// goes from every copy with that quota: each trims the same merged history to
/// it. The note a trim leaves deletes nothing, unlike the user delete above.
///
/// With a cap of 2 on both copies: A builds history [v0, v1] (live v2); B forks
/// holding that at-cap history; A edits to v3, which pushes v2 onto history →
/// [v0, v1, v2], over the cap, so A trims the oldest (v0). B's merge with A
/// folds the union [v0, v1, v2] and trims it to the merged cap of 2, which
/// drops v0 there too. After a both-ways
/// sync v0 lives on NEITHER replica and the replicas agree on [v1, v2]. Both
/// survive a fresh disk read on the receiving side.
#[test]
#[allow(clippy::too_many_lines)]
fn two_engine_history_quota_trim_propagates() {
    let dir = tempfile::tempdir().expect("tempdir");

    // Base: one entry, username v0. A builds the history via engine edits.
    let mut kdbx = fresh_kdbx();
    let root = kdbx.vault().root.id;
    kdbx.add_entry(root, NewEntry::new("E").username("v0"))
        .expect("seed entry");

    let kdbx_a = dir.path().join("a.kdbx");
    let kdbx_b = dir.path().join("b.kdbx");
    let db_a = dir.path().join("a.db");
    let mut engine_a = Engine::open(&db_a, &FixedKey(DB_KEY_BYTES), protector()).expect("open a");
    engine_a.ingest_from_kdbx(&kdbx).expect("a ingest");
    // Cap history at 2 snapshots so a single extra edit trips the quota trim.
    engine_a.set_history_max_items(2).expect("set cap");

    let seed = engine_a
        .list_entries(None, keys_engine::Pagination::all())
        .expect("list")[0]
        .uuid;

    let hist_usernames = |e: &Engine, uuid| -> Vec<String> {
        let mut us: Vec<String> = e
            .history(uuid)
            .expect("history")
            .into_iter()
            .map(|h| h.username)
            .collect();
        us.sort();
        us
    };

    // Two edits → history [v0, v1] (live v2); still at the cap, nothing trimmed.
    for u in ["v1", "v2"] {
        engine_a
            .update_entry(
                seed,
                keys_engine::EntryUpdate {
                    username: Some(u.to_string()),
                    ..Default::default()
                },
            )
            .expect("a edit");
    }
    assert_eq!(
        hist_usernames(&engine_a, seed),
        vec!["v0", "v1"],
        "base history is at the cap before the trimming edit",
    );
    engine_a
        .save_to_kdbx(&kdbx_a, &mut kdbx, None)
        .expect("a save");

    // B forks from A's on-disk base holding the at-cap history {v0, v1}.
    let db_b = dir.path().join("b.db");
    let mut engine_b = Engine::open(&db_b, &FixedKey(DB_KEY_BYTES), protector()).expect("open b");
    engine_b
        .ingest_from_kdbx(&reopen_kdbx(&kdbx_a))
        .expect("b ingest");
    let mut handle_b = reopen_kdbx(&kdbx_a);
    engine_b
        .save_to_kdbx(&kdbx_b, &mut handle_b, None)
        .expect("b save");
    assert_eq!(
        hist_usernames(&engine_b, seed),
        vec!["v0", "v1"],
        "B forked with the at-cap history",
    );

    // One more edit on A pushes v2 onto history → [v0, v1, v2], over the cap of
    // 2, so the oldest (v0) is trimmed.
    engine_a
        .update_entry(
            seed,
            keys_engine::EntryUpdate {
                username: Some("v3".to_string()),
                ..Default::default()
            },
        )
        .expect("a trimming edit");
    assert_eq!(
        hist_usernames(&engine_a, seed),
        vec!["v1", "v2"],
        "A quota-trimmed the oldest snapshot (v0)",
    );
    let mut handle_a = reopen_kdbx(&kdbx_a);
    engine_a
        .save_to_kdbx(&kdbx_a, &mut handle_a, None)
        .expect("a save 2");

    // Exchange both ways (re-saving so the next pull reads reconciled state).
    let applied = engine_b
        .ingest_peer_from_kdbx(&kdbx_a, &composite(), "device-a")
        .expect("b ingest a")
        .result;
    assert!(
        matches!(applied, ParkConflictsResult::Applied { .. }),
        "B must apply the quota trim (not NoChange), got {applied:?}",
    );
    let mut hb = reopen_kdbx(&kdbx_b);
    engine_b
        .save_to_kdbx(&kdbx_b, &mut hb, None)
        .expect("b save 2");
    engine_a
        .ingest_peer_from_kdbx(&kdbx_b, &composite(), "device-b")
        .expect("a ingest b");

    // Privacy guarantee: the quota-trimmed v0 lives on NEITHER replica, and the
    // trimmer A did not have it resurrected.
    let a_hist = hist_usernames(&engine_a, seed);
    let b_hist = hist_usernames(&engine_b, seed);
    assert!(
        !a_hist.contains(&"v0".to_string()),
        "v0 must not resurrect on the trimmer A (got {a_hist:?})",
    );
    assert!(
        !b_hist.contains(&"v0".to_string()),
        "the quota-trimmed v0 must be purged from peer B (got {b_hist:?})",
    );
    assert_eq!(a_hist, vec!["v1", "v2"], "A keeps its post-trim set");
    assert_eq!(
        b_hist, a_hist,
        "B pruned the trimmed v0 and folded in A's post-fork v2"
    );

    // Honest disk read: a fresh engine opening B's saved KDBX must see v0 gone —
    // the trim really hit the file, not just B's warm mirror.
    let db_b2 = dir.path().join("b2.db");
    let mut engine_b2 =
        Engine::open(&db_b2, &FixedKey(DB_KEY_BYTES), protector()).expect("open b2");
    engine_b2
        .ingest_from_kdbx(&reopen_kdbx(&kdbx_b))
        .expect("b2 ingest");
    assert_eq!(
        hist_usernames(&engine_b2, seed),
        vec!["v1", "v2"],
        "the quota trim and the fold survive a fresh disk read of B's KDBX",
    );
}

/// Engine twin of the keyhole `ingest-ancestor-settles.sh` scenario's history
/// half. A copy merely behind still holds a version this copy trimmed at its
/// own cap and noted. Pulling it re-adds that version to the
/// union and the merged-cap trim drops it again: that is no change. It must not
/// report a change, save, or note the version again.
#[test]
fn pulling_a_copy_behind_a_local_trim_is_no_change() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut kdbx = fresh_kdbx();
    let root = kdbx.vault().root.id;
    kdbx.add_entry(root, NewEntry::new("E").username("v0"))
        .expect("seed entry");
    let kdbx_a = dir.path().join("a.kdbx");
    let kdbx_b = dir.path().join("b.kdbx");
    let mut engine_a = Engine::open(
        &dir.path().join("a.db"),
        &FixedKey(DB_KEY_BYTES),
        protector(),
    )
    .expect("open a");
    engine_a.ingest_from_kdbx(&kdbx).expect("a ingest");
    engine_a.set_history_max_items(2).expect("set cap");
    let seed = engine_a
        .list_entries(None, keys_engine::Pagination::all())
        .expect("list")[0]
        .uuid;
    for u in ["v1", "v2"] {
        set_username(&mut engine_a, seed, u);
    }
    engine_a
        .save_to_kdbx(&kdbx_a, &mut kdbx, None)
        .expect("a save");
    // B is A's file as it stood: history [v0, v1], live v2.
    std::fs::copy(&kdbx_a, &kdbx_b).expect("fork b");

    // A moves on: v0 drops at A's own cap.
    set_username(&mut engine_a, seed, "v3");
    engine_a
        .save_to_kdbx(&kdbx_a, &mut reopen_kdbx(&kdbx_a), None)
        .expect("a save 2");
    let held: Vec<String> = engine_a
        .history(seed)
        .expect("history")
        .into_iter()
        .map(|h| h.username)
        .collect();
    let noted = history_tombstones(&engine_a, seed);
    assert_eq!(noted.len(), 1, "v0 is noted");

    let result = engine_a
        .ingest_peer_from_kdbx(&kdbx_b, &composite(), "device-b")
        .expect("a ingest b")
        .result;
    assert!(
        matches!(result, ParkConflictsResult::NoChange),
        "a copy merely behind is no change, got {result:?}",
    );
    let after: Vec<String> = engine_a
        .history(seed)
        .expect("history")
        .into_iter()
        .map(|h| h.username)
        .collect();
    assert_eq!(after, held, "the history is as it was");
    assert_eq!(history_tombstones(&engine_a, seed), noted);
}

/// Engine twin of the keyhole `history-propagates-after-fork.sh` scenario:
/// history born on one replica AFTER the fork must reach the other through
/// `ingest_peer`. B forks holding the entry with no history; A edits twice
/// (history [v0, v1], live v2). Adopting A's edit must bring A's snapshots with
/// it — the history merge is lossless — so both replicas hold {v0, v1}, and a
/// fresh disk read of B's KDBX agrees.
///
/// Then the history-only half: A gains a snapshot while the live values end
/// where B already is (v2 → v3 → v2). B's pull classifies `InSync`, but the
/// new snapshot is still a local change B must apply and save — not
/// `NoChange` — or it never reaches B's file.
#[test]
#[allow(clippy::too_many_lines)]
fn two_engine_history_created_after_fork_propagates() {
    let dir = tempfile::tempdir().expect("tempdir");

    let mut kdbx = fresh_kdbx();
    let root = kdbx.vault().root.id;
    kdbx.add_entry(root, NewEntry::new("E").username("v0"))
        .expect("seed entry");

    let kdbx_a = dir.path().join("a.kdbx");
    let kdbx_b = dir.path().join("b.kdbx");
    let db_a = dir.path().join("a.db");
    let mut engine_a = Engine::open(&db_a, &FixedKey(DB_KEY_BYTES), protector()).expect("open a");
    engine_a.ingest_from_kdbx(&kdbx).expect("a ingest");
    let seed = engine_a
        .list_entries(None, keys_engine::Pagination::all())
        .expect("list")[0]
        .uuid;
    engine_a
        .save_to_kdbx(&kdbx_a, &mut kdbx, None)
        .expect("a save");

    // B forks: the entry (v0) with no history.
    let db_b = dir.path().join("b.db");
    let mut engine_b = Engine::open(&db_b, &FixedKey(DB_KEY_BYTES), protector()).expect("open b");
    engine_b
        .ingest_from_kdbx(&reopen_kdbx(&kdbx_a))
        .expect("b ingest");
    let mut handle_b = reopen_kdbx(&kdbx_a);
    engine_b
        .save_to_kdbx(&kdbx_b, &mut handle_b, None)
        .expect("b save");

    let hist_usernames = |e: &Engine, uuid| -> Vec<String> {
        let mut us: Vec<String> = e
            .history(uuid)
            .expect("history")
            .into_iter()
            .map(|h| h.username)
            .collect();
        us.sort();
        us
    };
    let edit_a = |e: &mut Engine, u: &str| {
        e.update_entry(
            seed,
            keys_engine::EntryUpdate {
                username: Some(u.to_string()),
                ..Default::default()
            },
        )
        .expect("a edit");
    };
    let save = |e: &mut Engine, path: &std::path::Path| {
        let mut handle = reopen_kdbx(path);
        e.save_to_kdbx(path, &mut handle, None).expect("save");
    };
    let fresh_read = |name: &str, path: &std::path::Path| -> Engine {
        let mut e = Engine::open(&dir.path().join(name), &FixedKey(DB_KEY_BYTES), protector())
            .expect("open fresh");
        e.ingest_from_kdbx(&reopen_kdbx(path))
            .expect("fresh ingest");
        e
    };

    // A edits after the fork: history [v0, v1], live v2.
    edit_a(&mut engine_a, "v1");
    edit_a(&mut engine_a, "v2");
    save(&mut engine_a, &kdbx_a);

    engine_b
        .ingest_peer_from_kdbx(&kdbx_a, &composite(), "device-a")
        .expect("b ingest a");
    save(&mut engine_b, &kdbx_b);
    engine_a
        .ingest_peer_from_kdbx(&kdbx_b, &composite(), "device-b")
        .expect("a ingest b");

    assert_eq!(hist_usernames(&engine_a, seed), vec!["v0", "v1"]);
    assert_eq!(
        hist_usernames(&engine_b, seed),
        vec!["v0", "v1"],
        "B adopted A's edit together with A's post-fork snapshots",
    );
    assert_eq!(
        hist_usernames(&fresh_read("b2.db", &kdbx_b), seed),
        vec!["v0", "v1"],
        "the folded history survives a fresh disk read of B's KDBX",
    );

    // History-only change: the live value returns to v2, so B's pull is
    // InSync on content, but A's history grew {v2, v3}.
    edit_a(&mut engine_a, "v3");
    edit_a(&mut engine_a, "v2");
    save(&mut engine_a, &kdbx_a);
    let applied = engine_b
        .ingest_peer_from_kdbx(&kdbx_a, &composite(), "device-a")
        .expect("b ingest a again")
        .result;
    assert!(
        matches!(applied, ParkConflictsResult::Applied { .. }),
        "a history-only change must apply (and so be saved), got {applied:?}",
    );
    save(&mut engine_b, &kdbx_b);
    assert_eq!(
        hist_usernames(&fresh_read("b3.db", &kdbx_b), seed),
        hist_usernames(&engine_a, seed),
        "B's file holds A's full history after a history-only pull",
    );
}

/// Phase 5c custom-icon pool union: a one-sided custom-icon add on B must
/// carry its BYTES to A on `ingest_peer`, not just the entry's
/// content-addressed `custom_icon_uuid` ref. The ref rides the normal
/// content merge, but the bytes live in the separate vault-level
/// `meta_custom_icon` pool — without `union_peer_custom_icons` A adopts the
/// ref while its pool stays empty (a dangling reference the convergence
/// digest, which covers the ref but not the pool bytes, cannot see).
#[test]
fn two_engine_custom_icon_pool_unions() {
    let dir = tempfile::tempdir().expect("tempdir");

    // Shared base: one entry both replicas hold.
    let mut kdbx = fresh_kdbx();
    let root = kdbx.vault().root.id;
    let seed = kdbx
        .add_entry(root, NewEntry::new("Iconned"))
        .expect("seed")
        .0;

    let kdbx_a = dir.path().join("a.kdbx");
    let kdbx_b = dir.path().join("b.kdbx");
    let db_a = dir.path().join("a.db");
    let mut engine_a = Engine::open(&db_a, &FixedKey(DB_KEY_BYTES), protector()).expect("open a");
    engine_a.ingest_from_kdbx(&kdbx).expect("a ingest");
    engine_a
        .save_to_kdbx(&kdbx_a, &mut kdbx, None)
        .expect("a save");

    let db_b = dir.path().join("b.db");
    let mut engine_b = Engine::open(&db_b, &FixedKey(DB_KEY_BYTES), protector()).expect("open b");
    engine_b
        .ingest_from_kdbx(&reopen_kdbx(&kdbx_a))
        .expect("b ingest");
    let mut handle_b = reopen_kdbx(&kdbx_a);
    engine_b
        .save_to_kdbx(&kdbx_b, &mut handle_b, None)
        .expect("b save");

    // B adds a custom icon to the shared entry (one-sided).
    let icon_bytes = vec![0x89, 0x50, 0x4e, 0x47, 5, 6, 7, 8];
    let icon_str = engine_b.add_custom_icon(&icon_bytes).expect("b add icon");
    let icon = uuid::Uuid::parse_str(&icon_str).expect("icon uuid");
    engine_b
        .link_entry_custom_icon(seed, icon)
        .expect("b link icon");
    let mut hb = reopen_kdbx(&kdbx_b);
    engine_b
        .save_to_kdbx(&kdbx_b, &mut hb, None)
        .expect("b save 2");

    // Teeth: A has no idea about this icon before the sync.
    assert!(
        engine_a
            .custom_icon_bytes(icon)
            .expect("a icon pre")
            .is_none(),
        "A must not hold B's custom icon before any sync",
    );

    // A ingests B: it adopts the ref AND must union the bytes.
    engine_a
        .ingest_peer_from_kdbx(&kdbx_b, &composite(), "device-b")
        .expect("a ingest b");

    assert_eq!(
        engine_a.custom_icon_bytes(icon).expect("a icon post"),
        Some(icon_bytes),
        "A unioned B's custom-icon bytes on ingest (no dangling reference)",
    );
    // The ref rode across too — digests converge (and would converge even if
    // the bytes were missing, which is exactly why the pool assertion above
    // is the one with teeth).
    assert_eq!(
        engine_a.content_digest().expect("a digest"),
        engine_b.content_digest().expect("b digest"),
        "replicas converged after the icon add",
    );
}

/// Phase 5 vault-meta convergence: a recycle-bin toggle on one peer must
/// converge on the other via `ingest_peer`. Before `reconcile_peer_meta`,
/// `ingest_peer` ignored Meta entirely, so B kept its own recycle-bin state
/// and the content digest (which covers `recycle_bin_enabled` + the bin
/// pointer) diverged permanently.
#[test]
fn two_engine_recycle_bin_meta_converges() {
    let dir = tempfile::tempdir().expect("tempdir");

    let mut kdbx = fresh_kdbx();
    kdbx.add_entry(kdbx.vault().root.id, NewEntry::new("E"))
        .expect("seed");

    let kdbx_a = dir.path().join("a.kdbx");
    let kdbx_b = dir.path().join("b.kdbx");
    let db_a = dir.path().join("a.db");
    let mut engine_a = Engine::open(&db_a, &FixedKey(DB_KEY_BYTES), protector()).expect("open a");
    engine_a.ingest_from_kdbx(&kdbx).expect("a ingest");
    engine_a
        .save_to_kdbx(&kdbx_a, &mut kdbx, None)
        .expect("a save");

    let db_b = dir.path().join("b.db");
    let mut engine_b = Engine::open(&db_b, &FixedKey(DB_KEY_BYTES), protector()).expect("open b");
    engine_b
        .ingest_from_kdbx(&reopen_kdbx(&kdbx_a))
        .expect("b ingest");
    let mut handle_b = reopen_kdbx(&kdbx_a);
    engine_b
        .save_to_kdbx(&kdbx_b, &mut handle_b, None)
        .expect("b save");

    // A toggles the recycle bin on (a Meta change, stamping recycle_bin_changed).
    engine_a.set_recycle_bin(true, None).expect("a enable bin");
    let mut ha = reopen_kdbx(&kdbx_a);
    engine_a
        .save_to_kdbx(&kdbx_a, &mut ha, None)
        .expect("a save 2");

    // Teeth: the two diverge before any sync (A enabled, B still default).
    assert_ne!(
        engine_a.content_digest().expect("a digest pre"),
        engine_b.content_digest().expect("b digest pre"),
        "A's bin toggle should diverge the replicas before sync",
    );

    // B ingests A: it must adopt A's recycle-bin state, re-converging.
    engine_b
        .ingest_peer_from_kdbx(&kdbx_a, &composite(), "device-a")
        .expect("b ingest a");

    assert_eq!(
        engine_a.content_digest().expect("a digest"),
        engine_b.content_digest().expect("b digest"),
        "replicas re-converged after B adopted A's recycle-bin toggle",
    );
}

/// Phase 5d group adoption: a peer-only GROUP (one B has never seen)
/// is adopted on ingest, and an entry the peer moved into it lands
/// there rather than at root. Group adoption is unconditional (not
/// LWW-gated), so this asserts the group's presence directly; the
/// entry placement converges via the same ingest.
#[test]
fn two_engine_adopts_peer_only_group() {
    use keys_engine::{IconRef, NewGroupFields};

    let dir = tempfile::tempdir().expect("tempdir");
    let kdbx_a = dir.path().join("a.kdbx");

    // Shared base: one entry at root, no extra groups.
    let mut kdbx = fresh_kdbx();
    let root = kdbx.vault().root.id;
    let seed = kdbx
        .add_entry(root, NewEntry::new("Mover"))
        .expect("seed")
        .0;

    let db_a = dir.path().join("a.db");
    let mut engine_a = Engine::open(&db_a, &FixedKey(DB_KEY_BYTES), protector()).expect("open a");
    engine_a.ingest_from_kdbx(&kdbx).expect("a ingest");
    engine_a
        .save_to_kdbx(&kdbx_a, &mut kdbx, None)
        .expect("a save");

    let kdbx_b = dir.path().join("b.kdbx");
    let db_b = dir.path().join("b.db");
    let mut engine_b = Engine::open(&db_b, &FixedKey(DB_KEY_BYTES), protector()).expect("open b");
    engine_b
        .ingest_from_kdbx(&reopen_kdbx(&kdbx_a))
        .expect("b ingest");
    let mut hb0 = reopen_kdbx(&kdbx_a);
    engine_b
        .save_to_kdbx(&kdbx_b, &mut hb0, None)
        .expect("b save");

    // A creates a brand-new group B has never seen and moves the entry in.
    let fresh = engine_a
        .create_group(
            root.0,
            NewGroupFields {
                name: "Fresh".into(),
                notes: String::new(),
                icon: IconRef::Builtin(0),
            },
        )
        .expect("a create group");
    engine_a.move_entry(seed, fresh).expect("a move");
    let mut handle = reopen_kdbx(&kdbx_a);
    engine_a
        .save_to_kdbx(&kdbx_a, &mut handle, None)
        .expect("a save 2");

    // Precondition: B doesn't hold the group yet.
    assert!(
        !engine_b
            .group_tree()
            .expect("b groups")
            .iter()
            .any(|g| g.uuid == fresh),
        "precondition: B lacks the peer-only group before ingest",
    );

    // B ingests A — adopts the group, and the move lands in it.
    let result = engine_b
        .ingest_peer_from_kdbx(&kdbx_a, &composite(), "device-a")
        .expect("b ingest peer")
        .result;
    assert!(
        matches!(result, ParkConflictsResult::Applied { .. }),
        "adopting a peer-only group is a local change → Applied, got {result:?}",
    );
    assert!(
        engine_b
            .group_tree()
            .expect("b groups")
            .iter()
            .any(|g| g.uuid == fresh && g.parent_uuid == Some(root.0)),
        "B adopted the peer-only group under root",
    );

    // Entry PLACEMENT into the adopted group rides location LWW, which can
    // tie on the floored second in a fast test (create + move land in the
    // same second as the base entry's creation stamp). So assert the
    // timing-independent contract — the replicas CONVERGE on one placement
    // — rather than a fixed destination (the deterministic
    // entry-lands-in-the-group direction is pinned by keyhole's
    // group-adopt.sh, which separates the seconds with a sleep). Sync the
    // other way and compare digests.
    let mut hb = reopen_kdbx(&kdbx_b);
    engine_b
        .save_to_kdbx(&kdbx_b, &mut hb, None)
        .expect("b save back");
    engine_a
        .ingest_peer_from_kdbx(&kdbx_b, &composite(), "device-b")
        .expect("a ingest b");
    assert_eq!(
        engine_a.content_digest().expect("a digest"),
        engine_b.content_digest().expect("b digest"),
        "replicas converge after adopting the peer-only group",
    );
}

/// Phase 5d group metadata LWW: a group rename on one side reconciles
/// across peers and the replicas CONVERGE. A and B fork from a shared
/// base holding a "Shared" group; A renames it; both sync both ways
/// and must agree (digest equal). Convergence is the contract;
/// the deterministic newer-wins direction is pinned by keyhole's
/// group-rename-lww.sh (sleep-separated seconds).
#[test]
fn two_engine_group_rename_reconciles_and_converges() {
    use keys_engine::{GroupUpdate, IconRef, NewGroupFields};

    let dir = tempfile::tempdir().expect("tempdir");
    let kdbx_a = dir.path().join("a.kdbx");
    let kdbx_b = dir.path().join("b.kdbx");

    let mut kdbx = fresh_kdbx();
    let root = kdbx.vault().root.id;
    kdbx.add_entry(root, NewEntry::new("seed")).expect("seed");

    let db_a = dir.path().join("a.db");
    let mut engine_a = Engine::open(&db_a, &FixedKey(DB_KEY_BYTES), protector()).expect("open a");
    engine_a.ingest_from_kdbx(&kdbx).expect("a ingest");
    // Create the shared group on A, save — both replicas fork from this.
    let shared = engine_a
        .create_group(
            root.0,
            NewGroupFields {
                name: "Shared".into(),
                notes: String::new(),
                icon: IconRef::Builtin(48),
            },
        )
        .expect("a create group");
    engine_a
        .save_to_kdbx(&kdbx_a, &mut kdbx, None)
        .expect("a save");

    let db_b = dir.path().join("b.db");
    let mut engine_b = Engine::open(&db_b, &FixedKey(DB_KEY_BYTES), protector()).expect("open b");
    engine_b
        .ingest_from_kdbx(&reopen_kdbx(&kdbx_a))
        .expect("b ingest");
    let mut hb0 = reopen_kdbx(&kdbx_a);
    engine_b
        .save_to_kdbx(&kdbx_b, &mut hb0, None)
        .expect("b save");

    // A renames the shared group (B does nothing → A's rename is newer).
    engine_a
        .update_group(
            shared,
            GroupUpdate {
                name: Some("Renamed".into()),
                ..Default::default()
            },
        )
        .expect("a rename");
    let mut ha = reopen_kdbx(&kdbx_a);
    engine_a
        .save_to_kdbx(&kdbx_a, &mut ha, None)
        .expect("a save 2");

    // Exchange both ways.
    engine_b
        .ingest_peer_from_kdbx(&kdbx_a, &composite(), "device-a")
        .expect("b ingest a");
    let mut hb = reopen_kdbx(&kdbx_b);
    engine_b
        .save_to_kdbx(&kdbx_b, &mut hb, None)
        .expect("b save 2");
    engine_a
        .ingest_peer_from_kdbx(&kdbx_b, &composite(), "device-b")
        .expect("a ingest b");

    // The group's name reconciled to a SINGLE value on both replicas.
    // (Which value rides metadata LWW, which can tie on the floored
    // second when create + rename land together in a fast test — so this
    // asserts agreement + convergence, not a fixed name; the
    // deterministic newer-wins direction is pinned by keyhole's
    // group-rename-lww.sh with its sleep-separated seconds.)
    let group_name = |e: &Engine| {
        e.group_tree()
            .expect("groups")
            .into_iter()
            .find(|g| g.uuid == shared)
            .expect("shared group present")
            .name
    };
    assert_eq!(
        group_name(&engine_a),
        group_name(&engine_b),
        "both replicas agree on the group's name",
    );
    assert_eq!(
        engine_a.content_digest().expect("a digest"),
        engine_b.content_digest().expect("b digest"),
        "replicas converge after the rename exchange",
    );
}

/// Phase 5d group move: a group re-parent on one side reconciles across
/// peers and the replicas CONVERGE. A and B fork from a shared base
/// with a Home group and two parent candidates; A re-parents Home; both
/// sync both ways and must agree (digest equal). Convergence is the
/// contract; the deterministic newer-wins direction is pinned by
/// keyhole's group-move-lww.sh (sleep-separated seconds).
#[test]
fn two_engine_group_move_reconciles_and_converges() {
    use keys_engine::{IconRef, NewGroupFields};

    let dir = tempfile::tempdir().expect("tempdir");
    let kdbx_a = dir.path().join("a.kdbx");
    let kdbx_b = dir.path().join("b.kdbx");

    let mut kdbx = fresh_kdbx();
    let root = kdbx.vault().root.id;
    kdbx.add_entry(root, NewEntry::new("seed")).expect("seed");

    let db_a = dir.path().join("a.db");
    let mut engine_a = Engine::open(&db_a, &FixedKey(DB_KEY_BYTES), protector()).expect("open a");
    engine_a.ingest_from_kdbx(&kdbx).expect("a ingest");
    let mk = |name: &str| NewGroupFields {
        name: name.into(),
        notes: String::new(),
        icon: IconRef::Builtin(48),
    };
    let home = engine_a.create_group(root.0, mk("Home")).expect("home");
    let px = engine_a.create_group(root.0, mk("Parent-X")).expect("px");
    engine_a
        .save_to_kdbx(&kdbx_a, &mut kdbx, None)
        .expect("a save");

    let db_b = dir.path().join("b.db");
    let mut engine_b = Engine::open(&db_b, &FixedKey(DB_KEY_BYTES), protector()).expect("open b");
    engine_b
        .ingest_from_kdbx(&reopen_kdbx(&kdbx_a))
        .expect("b ingest");
    let mut hb0 = reopen_kdbx(&kdbx_a);
    engine_b
        .save_to_kdbx(&kdbx_b, &mut hb0, None)
        .expect("b save");

    // A re-parents Home under Parent-X (B does nothing → A's move newer).
    engine_a.move_group(home, px).expect("a move group");
    let mut ha = reopen_kdbx(&kdbx_a);
    engine_a
        .save_to_kdbx(&kdbx_a, &mut ha, None)
        .expect("a save 2");

    engine_b
        .ingest_peer_from_kdbx(&kdbx_a, &composite(), "device-a")
        .expect("b ingest a");
    let mut hb = reopen_kdbx(&kdbx_b);
    engine_b
        .save_to_kdbx(&kdbx_b, &mut hb, None)
        .expect("b save 2");
    engine_a
        .ingest_peer_from_kdbx(&kdbx_b, &composite(), "device-b")
        .expect("a ingest b");

    // Both replicas agree on Home's parent, and converge.
    let parent_of = |e: &Engine| {
        e.group_tree()
            .expect("groups")
            .into_iter()
            .find(|g| g.uuid == home)
            .expect("home present")
            .parent_uuid
    };
    assert_eq!(
        parent_of(&engine_a),
        parent_of(&engine_b),
        "both replicas agree on the moved group's parent",
    );
    assert_eq!(
        engine_a.content_digest().expect("a digest"),
        engine_b.content_digest().expect("b digest"),
        "replicas converge after the group-move exchange",
    );
}

/// Phase 5d cross-peer group delete: a group deleted on one side is
/// removed on the other (its `<DeletedObjects>` tombstone is consumed),
/// and the replicas converge — including the cascade case where the
/// deleted group held an entry (the entry tombstone clears it first, so
/// the group reads empty and is removed).
#[test]
fn two_engine_group_delete_propagates_and_converges() {
    let dir = tempfile::tempdir().expect("tempdir");
    let kdbx_a = dir.path().join("a.kdbx");
    let kdbx_b = dir.path().join("b.kdbx");

    let mut kdbx = fresh_kdbx();
    let root = kdbx.vault().root.id;
    let doomed = kdbx
        .add_group(root, NewGroup::new("Doomed"))
        .expect("group");
    // An entry inside the doomed group, so the delete cascades.
    kdbx.add_entry(doomed, NewEntry::new("inside")).expect("e");

    let db_a = dir.path().join("a.db");
    let mut engine_a = Engine::open(&db_a, &FixedKey(DB_KEY_BYTES), protector()).expect("open a");
    engine_a.ingest_from_kdbx(&kdbx).expect("a ingest");
    engine_a
        .save_to_kdbx(&kdbx_a, &mut kdbx, None)
        .expect("a save");

    let db_b = dir.path().join("b.db");
    let mut engine_b = Engine::open(&db_b, &FixedKey(DB_KEY_BYTES), protector()).expect("open b");
    engine_b
        .ingest_from_kdbx(&reopen_kdbx(&kdbx_a))
        .expect("b ingest");
    let mut hb0 = reopen_kdbx(&kdbx_a);
    engine_b
        .save_to_kdbx(&kdbx_b, &mut hb0, None)
        .expect("b save");

    // Precondition: B holds the doomed group.
    assert!(
        engine_b
            .group_tree()
            .expect("b groups")
            .iter()
            .any(|g| g.uuid == doomed.0),
        "precondition: B has the group before the delete",
    );

    // A deletes the group (cascading the entry + recording tombstones).
    engine_a.delete_group(doomed.0).expect("a delete group");
    let mut ha = reopen_kdbx(&kdbx_a);
    engine_a
        .save_to_kdbx(&kdbx_a, &mut ha, None)
        .expect("a save 2");

    // B ingests A → the group (and its cascaded entry) are removed; Applied.
    let result = engine_b
        .ingest_peer_from_kdbx(&kdbx_a, &composite(), "device-a")
        .expect("b ingest a")
        .result;
    assert!(
        matches!(result, ParkConflictsResult::Applied { .. }),
        "a propagated group delete is a local change → Applied, got {result:?}",
    );
    assert!(
        !engine_b
            .group_tree()
            .expect("b groups")
            .iter()
            .any(|g| g.uuid == doomed.0),
        "B removed the peer-deleted group",
    );

    // Converge: B re-saves, A pulls back, both agree (incl. tombstones).
    let mut hb = reopen_kdbx(&kdbx_b);
    engine_b
        .save_to_kdbx(&kdbx_b, &mut hb, None)
        .expect("b save 2");
    engine_a
        .ingest_peer_from_kdbx(&kdbx_b, &composite(), "device-b")
        .expect("a ingest b");
    assert_eq!(
        engine_a.content_digest().expect("a digest"),
        engine_b.content_digest().expect("b digest"),
        "replicas converge after the group delete",
    );
}

/// Phase 5d cross-peer group delete, option 2 (content saves the group):
/// A deletes an empty group while B moves an entry into it; the group
/// SURVIVES with the entry (delete overridden) and the replicas
/// converge. A truly-empty deleted group, with no content anywhere,
/// stays deleted. Liveness is derived from the merged tree, so both
/// devices reach the same verdict — convergence, asserted by digest.
#[test]
fn two_engine_group_delete_content_saves_group() {
    let dir = tempfile::tempdir().expect("tempdir");
    let kdbx_a = dir.path().join("a.kdbx");
    let kdbx_b = dir.path().join("b.kdbx");

    // Shared base: a "Box" group + a loose entry at root.
    let mut kdbx = fresh_kdbx();
    let root = kdbx.vault().root.id;
    let boxg = kdbx.add_group(root, NewGroup::new("Box")).expect("box");
    let loose = kdbx.add_entry(root, NewEntry::new("Loose")).expect("e").0;

    let db_a = dir.path().join("a.db");
    let mut engine_a = Engine::open(&db_a, &FixedKey(DB_KEY_BYTES), protector()).expect("open a");
    engine_a.ingest_from_kdbx(&kdbx).expect("a ingest");
    engine_a
        .save_to_kdbx(&kdbx_a, &mut kdbx, None)
        .expect("a save");

    let db_b = dir.path().join("b.db");
    let mut engine_b = Engine::open(&db_b, &FixedKey(DB_KEY_BYTES), protector()).expect("open b");
    engine_b
        .ingest_from_kdbx(&reopen_kdbx(&kdbx_a))
        .expect("b ingest");
    let mut hb0 = reopen_kdbx(&kdbx_a);
    engine_b
        .save_to_kdbx(&kdbx_b, &mut hb0, None)
        .expect("b save");

    // A deletes Box (empty on A); B fills Box with the loose entry.
    engine_a.delete_group(boxg.0).expect("a delete box");
    engine_b.move_entry(loose, boxg.0).expect("b fill box");
    let mut ha = reopen_kdbx(&kdbx_a);
    engine_a
        .save_to_kdbx(&kdbx_a, &mut ha, None)
        .expect("a save 2");
    let mut hb = reopen_kdbx(&kdbx_b);
    engine_b
        .save_to_kdbx(&kdbx_b, &mut hb, None)
        .expect("b save 2");

    // Exchange both ways.
    engine_a
        .ingest_peer_from_kdbx(&kdbx_b, &composite(), "device-b")
        .expect("a ingest b");
    let mut ha2 = reopen_kdbx(&kdbx_a);
    engine_a
        .save_to_kdbx(&kdbx_a, &mut ha2, None)
        .expect("a save 3");
    engine_b
        .ingest_peer_from_kdbx(&kdbx_a, &composite(), "device-a")
        .expect("b ingest a");

    // Both replicas AGREE on Box's fate and converge. (Whether the loose
    // entry's move-into-Box wins the location LWW can tie on the floored
    // second in a fast test — so this asserts agreement + convergence, not
    // a fixed "Box survives"; the deterministic content-saves-the-group
    // direction is pinned by keyhole's group-delete-keeps-content.sh with
    // its sleep-separated seconds.)
    let box_present = |e: &Engine| {
        e.group_tree()
            .expect("groups")
            .iter()
            .any(|g| g.uuid == boxg.0)
    };
    assert_eq!(
        box_present(&engine_a),
        box_present(&engine_b),
        "both replicas agree on whether the deleted group survives",
    );
    assert_eq!(
        engine_a.content_digest().expect("a digest"),
        engine_b.content_digest().expect("b digest"),
        "replicas converge after the delete-vs-fill exchange",
    );
}

/// `empty_recycle_bin` permanently purges the bin's contents, and the purge
/// PROPAGATES cross-peer: the per-entry `<DeletedObjects>` tombstones the
/// purge records (the permanent-delete contract it composes) remove the
/// items on the peer too, the items don't resurrect, and the bin group
/// itself survives on both. A live entry outside the bin is untouched.
#[test]
fn two_engine_empty_recycle_bin_propagates() {
    let dir = tempfile::tempdir().expect("tempdir");
    let kdbx_a = dir.path().join("a.kdbx");
    let kdbx_b = dir.path().join("b.kdbx");

    // Shared base: a keeper + two soon-to-be-recycled entries at root.
    let mut kdbx = fresh_kdbx();
    let root = kdbx.vault().root.id;
    let keeper = kdbx.add_entry(root, NewEntry::new("Keeper")).expect("k").0;
    let v1 = kdbx
        .add_entry(root, NewEntry::new("Victim1"))
        .expect("v1")
        .0;
    let v2 = kdbx
        .add_entry(root, NewEntry::new("Victim2"))
        .expect("v2")
        .0;

    let db_a = dir.path().join("a.db");
    let mut engine_a = Engine::open(&db_a, &FixedKey(DB_KEY_BYTES), protector()).expect("open a");
    engine_a.ingest_from_kdbx(&kdbx).expect("a ingest");
    // Enable the bin (a bare `create_empty` vault leaves it off, where a
    // "recycle" would be a permanent delete) so recycling soft-deletes into a
    // lazily-created bin — the state B forks from.
    engine_a.set_recycle_bin(true, None).expect("enable bin");
    // A recycles both victims (bin lazily created), then saves — so the
    // recycled state is what B forks from.
    engine_a
        .recycle_entry(v1, PermanentDelete::Allow)
        .expect("recycle v1");
    engine_a
        .recycle_entry(v2, PermanentDelete::Allow)
        .expect("recycle v2");
    engine_a
        .save_to_kdbx(&kdbx_a, &mut kdbx, None)
        .expect("a save recycled");

    let db_b = dir.path().join("b.db");
    let mut engine_b = Engine::open(&db_b, &FixedKey(DB_KEY_BYTES), protector()).expect("open b");
    engine_b
        .ingest_from_kdbx(&reopen_kdbx(&kdbx_a))
        .expect("b ingest");
    let mut hb0 = reopen_kdbx(&kdbx_a);
    engine_b
        .save_to_kdbx(&kdbx_b, &mut hb0, None)
        .expect("b save");
    // Precondition: B really did fork WITH the two recycled victims.
    assert!(engine_b.entry(v1).expect("q").is_some());
    assert!(engine_b.entry(v2).expect("q").is_some());

    // A empties the bin (purges both victims, tombstoned), then saves.
    engine_a.empty_recycle_bin().expect("empty bin");
    assert!(engine_a.entry(v1).expect("q").is_none(), "purged on A");
    assert!(engine_a.entry(v2).expect("q").is_none(), "purged on A");
    let mut ha = reopen_kdbx(&kdbx_a);
    engine_a
        .save_to_kdbx(&kdbx_a, &mut ha, None)
        .expect("a save purged");

    // Sync both ways: the purge must reach B and must NOT resurrect on A.
    engine_b
        .ingest_peer_from_kdbx(&kdbx_a, &composite(), "device-a")
        .expect("b ingest a");
    let mut hb = reopen_kdbx(&kdbx_b);
    engine_b
        .save_to_kdbx(&kdbx_b, &mut hb, None)
        .expect("b save 2");
    engine_a
        .ingest_peer_from_kdbx(&kdbx_b, &composite(), "device-b")
        .expect("a ingest b");

    // Both victims gone on BOTH; the keeper and the bin survive on both.
    for (e, label) in [(&engine_a, "A"), (&engine_b, "B")] {
        assert!(
            e.entry(v1).expect("q").is_none(),
            "victim-one present on {label} after sync (purge didn't propagate / resurrected)",
        );
        assert!(
            e.entry(v2).expect("q").is_none(),
            "victim-two present on {label} after sync",
        );
        assert!(
            e.entry(keeper).expect("q").is_some(),
            "keeper missing on {label} — purge over-reached",
        );
        assert!(
            e.recycle_bin_uuid().expect("bin").is_some(),
            "bin group missing on {label} after the empty",
        );
    }
    assert_eq!(
        engine_a.content_digest().expect("a digest"),
        engine_b.content_digest().expect("b digest"),
        "replicas converge after the bin purge propagates",
    );
}

/// `delete_group` cascade-deletes descendant entries, but `conflict_entry`
/// has no FK to `entry` — so the cascade removes the entry's own child
/// tables, NOT its parked conflict rows. Without a per-entry reconcile after
/// the cascade those rows are orphaned, and the cheap badge query
/// ([`Engine::entries_with_parked_conflict`], a plain
/// `SELECT DISTINCT entry_uuid FROM conflict_entry`) keeps counting a
/// conflict on an entry that no longer exists — a ghost badge healed only by
/// a later ingest sweep. This asserts the badge clears IMMEDIATELY on the
/// group delete, the same Finding #11 parity already held by `delete_entry`
/// and `empty_recycle_bin`.
#[test]
fn delete_group_cascade_clears_parked_conflict_immediately() {
    // Build a vault whose seed entry lives inside a deletable child group, so
    // the group delete cascades the entry. (The standard `fixture()` seeds at
    // the root group, which `delete_group` can't target.)
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("keys.db");
    let kdbx_path = dir.path().join("vault.kdbx");
    let mut kdbx = fresh_kdbx();
    let root = kdbx.vault().root.id;
    let group = kdbx
        .add_group(root, NewGroup::new("Doomed"))
        .expect("group");
    let entry = kdbx
        .add_entry(group, NewEntry::new("inside"))
        .expect("entry")
        .0;
    let group = group.0;
    let mut engine =
        Engine::open(&db_path, &FixedKey(DB_KEY_BYTES), protector()).expect("open engine");
    engine.ingest_from_kdbx(&kdbx).expect("ingest");
    engine
        .save_to_kdbx(&kdbx_path, &mut kdbx, None)
        .expect("initial save");
    engine
        .ingest_from_kdbx(&reopen_kdbx(&kdbx_path))
        .expect("re-ingest from disk");

    // Park a conflict on the entry: a local edit plus a concurrent disk edit
    // of the same field, then a park-conflicts reconcile (same machinery as
    // `park_conflicts_holds_field_conflict_keeping_local`).
    engine
        .update_entry(
            entry,
            keys_engine::EntryUpdate {
                title: Some("local-rename".into()),
                ..Default::default()
            },
        )
        .expect("local edit");
    let mut external = reopen_kdbx(&kdbx_path);
    external
        .edit_entry(
            keepass_core::model::EntryId(entry),
            keepass_core::model::HistoryPolicy::Snapshot,
            |e| {
                e.set_title("disk-rename");
            },
        )
        .expect("disk edit");
    let bytes = external.save_to_bytes().expect("save");
    std::fs::write(&kdbx_path, &bytes).expect("write");
    engine
        .reconcile_with_disk_park_conflicts(&kdbx_path, &composite(), chrono::Utc::now())
        .expect("reconcile");

    // Precondition: the conflict is parked, so the badge reports the entry.
    assert_eq!(
        engine.entries_with_parked_conflict().expect("badge"),
        vec![entry],
        "precondition: the conflict is parked before the delete",
    );

    // Delete the entry's group — the entry cascade-deletes with it.
    engine.delete_group(group).expect("delete group");
    assert!(
        engine.entry(entry).expect("query").is_none(),
        "the cascade-deleted entry is gone",
    );

    // The badge must clear IMMEDIATELY: no orphaned `conflict_entry` row left
    // to ghost the deleted entry, with no later ingest sweep required.
    assert!(
        engine
            .entries_with_parked_conflict()
            .expect("badge")
            .is_empty(),
        "delete_group must reconcile the cascade-deleted entry's parked conflict rows",
    );
}

// ── Local history trims are noted; unreadable tombstone lists ──

/// `entry`'s `keys.history_tombstones.v2` value in `engine`'s mirror, if any.
fn history_tombstone_slot(engine: &Engine, entry: uuid::Uuid) -> Option<String> {
    engine
        .entry(entry)
        .expect("entry")
        .expect("present")
        .custom_data
        .into_iter()
        .find(|c| c.key == keepass_merge::TOMBSTONE_CUSTOM_DATA_KEY)
        .map(|c| c.value)
}

/// `entry`'s tombstones in `engine`'s mirror.
fn history_tombstones(engine: &Engine, entry: uuid::Uuid) -> Vec<keepass_merge::HistoryTombstone> {
    let entry = engine.entry(entry).expect("entry").expect("present");
    let items: Vec<_> = entry
        .custom_data
        .into_iter()
        .map(|c| keepass_core::model::CustomDataItem::new(c.key, c.value, None))
        .collect();
    keepass_merge::parse_tombstones(&items).expect("a readable list")
}

/// Assert that `entry` holds one old version and notes four as trimmed, none
/// as deleted, and that the version held carries no copy of the list.
fn assert_four_trims_noted(engine: &Engine, entry: uuid::Uuid) {
    assert_eq!(engine.history(entry).expect("history").len(), 1);
    let noted = history_tombstones(engine, entry);
    assert_eq!(noted.len(), 4);
    let trimmed = keepass_merge::TombstoneKind::Trimmed;
    assert!(noted.iter().all(|t| t.kind == trimmed), "{noted:?}");
    let saved = engine.project_to_vault().expect("project");
    let versions = &saved.root.entries[0].history;
    assert_eq!(versions.len(), 1);
    let list = keepass_merge::TOMBSTONE_CUSTOM_DATA_KEY;
    assert!(versions[0].custom_data.iter().all(|c| c.key != list));
}

/// A tombstone list no build can parse: JSON, but not a list.
const UNREADABLE_TOMBSTONES: &str = r#"{"not":"a tombstone list"}"#;

/// Edit `entry`'s username through `engine`.
fn set_username(engine: &mut Engine, entry: uuid::Uuid, username: &str) {
    engine
        .update_entry(
            entry,
            keys_engine::EntryUpdate {
                username: Some(username.to_string()),
                ..Default::default()
            },
        )
        .expect("edit");
}

/// The fixture's seed entry with history [v0, v1, v2] (live v3).
fn seed_with_history(f: &mut Fixture) -> uuid::Uuid {
    let seed = f
        .engine
        .list_entries(None, keys_engine::Pagination::all())
        .expect("list")[0]
        .uuid;
    for u in ["v0", "v1", "v2", "v3"] {
        set_username(&mut f.engine, seed, u);
    }
    assert_eq!(f.engine.history(seed).expect("history").len(), 4);
    seed
}

/// An edit that trims history to this copy's own cap notes each version it
/// drops as trimmed, which deletes it on no copy that keeps more.
#[test]
fn an_edit_at_a_low_cap_notes_what_it_trims() {
    let mut f = fixture();
    let seed = seed_with_history(&mut f);
    f.engine.set_history_max_items(1).expect("cap");
    set_username(&mut f.engine, seed, "v4");
    assert_four_trims_noted(&f.engine, seed);
}

/// The restore twin of [`an_edit_at_a_low_cap_notes_what_it_trims`].
#[test]
fn a_restore_at_a_low_cap_notes_what_it_trims() {
    let mut f = fixture();
    let seed = seed_with_history(&mut f);
    f.engine.set_history_max_items(1).expect("cap");
    f.engine
        .restore_history_version(seed, &version(&f.engine, seed, 0))
        .expect("restore");
    assert_four_trims_noted(&f.engine, seed);
}

/// Put `value` in the seed entry's tombstone slot of the fixture's vault file,
/// with keepass-core's own editor, and re-ingest the file.
fn write_tombstone_slot_to_file(f: &mut Fixture, seed: uuid::Uuid, value: &str) {
    let mut file = reopen_kdbx(&f.kdbx_path);
    file.edit_entry(
        keepass_core::model::EntryId(seed),
        keepass_core::model::HistoryPolicy::NoSnapshot,
        |e| {
            e.custom_data_mut()
                .push(keepass_core::model::CustomDataItem::new(
                    keepass_merge::TOMBSTONE_CUSTOM_DATA_KEY.to_string(),
                    value.to_string(),
                    None,
                ));
        },
    )
    .expect("edit file");
    std::fs::write(&f.kdbx_path, file.save_to_bytes().expect("save")).expect("write");
}

/// An entry whose tombstone list doesn't parse can still be edited at its cap;
/// the trim leaves the slot exactly as it is.
#[test]
fn an_edit_at_the_cap_leaves_an_unreadable_tombstone_list_alone() {
    let mut f = fixture();
    let seed = seed_with_history(&mut f);
    f.engine
        .save_to_kdbx(&f.kdbx_path, &mut reopen_kdbx(&f.kdbx_path), None)
        .expect("save history");
    write_tombstone_slot_to_file(&mut f, seed, UNREADABLE_TOMBSTONES);
    f.engine
        .ingest_from_kdbx(&reopen_kdbx(&f.kdbx_path))
        .expect("re-ingest");
    f.engine.set_history_max_items(1).expect("cap");
    set_username(&mut f.engine, seed, "v4");
    assert_eq!(f.engine.history(seed).expect("history").len(), 1);
    assert_eq!(
        history_tombstone_slot(&f.engine, seed).as_deref(),
        Some(UNREADABLE_TOMBSTONES),
    );
}

/// A copy carrying an unreadable tombstone list on one entry merges in full,
/// that entry too, from a peer and from the vault file, and the damaged list
/// isn't passed on.
#[test]
fn a_copy_with_an_unreadable_tombstone_list_merges_in_full() {
    let mut f = fixture();
    let seed = seed_with_history(&mut f);
    f.engine
        .save_to_kdbx(&f.kdbx_path, &mut reopen_kdbx(&f.kdbx_path), None)
        .expect("save history");
    // The copy: one more history version and an unreadable tombstone list on
    // the seed, and an ordinary added entry.
    let mut copy = reopen_kdbx(&f.kdbx_path);
    copy.edit_entry(
        keepass_core::model::EntryId(seed),
        keepass_core::model::HistoryPolicy::Snapshot,
        |e| {
            e.set_username("v4");
            e.custom_data_mut()
                .push(keepass_core::model::CustomDataItem::new(
                    keepass_merge::TOMBSTONE_CUSTOM_DATA_KEY.to_string(),
                    UNREADABLE_TOMBSTONES.to_string(),
                    None,
                ));
        },
    )
    .expect("edit copy");
    let root = copy.vault().root.id;
    copy.add_entry(root, NewEntry::new("added-in-copy"))
        .expect("add");
    let copy_path = f.kdbx_path.with_file_name("copy.kdbx");
    std::fs::write(&copy_path, copy.save_to_bytes().expect("save")).expect("write");

    let history_before = f.engine.history(seed).expect("history").len();
    let ingested = f
        .engine
        .ingest_peer_from_kdbx(&copy_path, &composite(), "device-b")
        .expect("the pass succeeds");
    assert!(ingested.settled, "nothing was left behind");
    assert!(
        matches!(ingested.result, ParkConflictsResult::Applied { .. }),
        "the rest of the copy applies, got {:?}",
        ingested.result,
    );
    assert!(
        f.engine
            .list_entries(None, keys_engine::Pagination::all())
            .expect("list")
            .iter()
            .any(|e| e.title == "added-in-copy"),
        "the copy's added entry arrived",
    );
    let username = |e: &Engine| e.entry(seed).expect("entry").expect("present").username;
    assert_eq!(username(&f.engine), "v4");
    assert_eq!(
        f.engine.history(seed).expect("history").len(),
        history_before + 1,
    );
    assert_eq!(history_tombstone_slot(&f.engine, seed), None);

    // As the vault file, it settles: nothing is owed, and nothing written.
    save(&mut f);
    std::fs::copy(&copy_path, &f.kdbx_path).expect("copy over the vault file");
    for _ in 0..2 {
        let _ = reconcile(&mut f);
        assert!(!f.engine.persistence_state().expect("state").is_dirty());
    }
    assert_eq!(username(&f.engine), "v4");
}

// ── What the file still lacks once a conflict is parked ──

/// Rename the seed entry on both sides and leave the mirror clean over the
/// file the other side wrote. Returns the entry.
fn both_sides_renamed(f: &mut Fixture, edit_mirror: impl FnOnce(&mut Engine)) -> uuid::Uuid {
    let seed = f
        .engine
        .list_entries(None, keys_engine::Pagination::all())
        .expect("list")[0]
        .uuid;
    let mut theirs = reopen_kdbx(&f.kdbx_path);
    theirs
        .edit_entry(
            keepass_core::model::EntryId(seed),
            keepass_core::model::HistoryPolicy::Snapshot,
            |e| {
                e.set_title("theirs");
            },
        )
        .expect("their edit");
    f.engine
        .update_entry(
            seed,
            keys_engine::EntryUpdate {
                title: Some("ours".into()),
                ..Default::default()
            },
        )
        .expect("our edit");
    edit_mirror(&mut f.engine);
    let mut envelope = reopen_kdbx(&f.kdbx_path);
    f.engine
        .save_to_kdbx(&f.kdbx_path, &mut envelope, None)
        .expect("save ours");
    assert!(!f.engine.persistence_state().expect("state").is_dirty());
    std::fs::write(&f.kdbx_path, theirs.save_to_bytes().expect("serialise")).expect("write");
    seed
}

fn reconcile(f: &mut Fixture) -> ParkConflictsResult {
    f.engine
        .reconcile_with_disk_park_conflicts(&f.kdbx_path, &composite(), chrono::Utc::now())
        .expect("reconcile")
}

/// The file differs from the mirror in the held entry alone: nothing is
/// written, or two devices sharing the file would answer each other for ever.
#[test]
fn a_held_conflict_alone_owes_the_file_nothing() {
    let mut f = fixture();
    let seed = both_sides_renamed(&mut f, |_| {});
    let result = reconcile(&mut f);
    assert!(
        matches!(result, ParkConflictsResult::NoChange),
        "got {result:?}"
    );
    assert_eq!(
        f.engine.entries_with_parked_conflict().expect("held"),
        vec![seed]
    );
    assert_eq!(
        f.engine.file_standing(&f.kdbx_path).expect("standing"),
        FileStanding::Absorbed { owes_write: false }
    );
}

/// The file also lacks an entry the clean mirror holds: the conflict doesn't
/// hide it, and the write is owed until it is made.
#[test]
fn a_held_conflict_does_not_hide_what_else_the_file_lacks() {
    let mut f = fixture();
    let seed = both_sides_renamed(&mut f, |engine| {
        let root = engine
            .group_tree()
            .expect("groups")
            .into_iter()
            .find(|g| g.parent_uuid.is_none())
            .expect("root")
            .uuid;
        engine
            .create_group(
                root,
                keys_engine::NewGroupFields {
                    name: "Newer".into(),
                    notes: String::new(),
                    icon: keys_engine::IconRef::Builtin(0),
                },
            )
            .expect("create");
    });
    let result = reconcile(&mut f);
    let ParkConflictsResult::Applied {
        needs_write_back: true,
        parked,
        ..
    } = &result
    else {
        panic!("the file lacks a group, got {result:?}");
    };
    assert_eq!(parked.entries_with_parked_conflict, vec![seed.to_string()]);
    assert_eq!(
        f.engine.file_standing(&f.kdbx_path).expect("standing"),
        FileStanding::Absorbed { owes_write: true }
    );
}

/// Commits an edit to the mirror through a second engine as soon as the first
/// reports a merge, which is before the first records the file.
#[derive(Debug)]
struct EditsOnMerge {
    db: std::path::PathBuf,
}

impl DataChangeObserver for EditsOnMerge {
    fn on_event(&self, event: ChangeEvent) {
        if matches!(event, ChangeEvent::ExternalChangeMerged { .. }) {
            let mut other = Engine::open(&self.db, &FixedKey(DB_KEY_BYTES), protector())
                .expect("a second engine");
            let seed = other
                .list_entries(None, keys_engine::Pagination::all())
                .expect("list")[0]
                .uuid;
            other
                .update_entry(
                    seed,
                    keys_engine::EntryUpdate {
                        notes: Some("from the other process".into()),
                        ..Default::default()
                    },
                )
                .expect("the other process's edit");
        }
    }
}

/// A merge that proves the file holds everything doesn't mark as saved an
/// edit another process made to the same mirror meanwhile.
#[test]
fn settling_a_merge_keeps_another_processes_edit_owed() {
    let mut f = fixture();
    let mut theirs = reopen_kdbx(&f.kdbx_path);
    let root = theirs.vault().root.id;
    theirs
        .add_entry(root, NewEntry::new("added elsewhere"))
        .expect("their entry");
    std::fs::write(&f.kdbx_path, theirs.save_to_bytes().expect("serialise")).expect("write");
    f.engine.set_observer(Arc::new(EditsOnMerge {
        db: f.kdbx_path.with_file_name("keys.db"),
    }));
    let result = reconcile(&mut f);
    assert!(
        matches!(
            result,
            ParkConflictsResult::Applied {
                needs_write_back: false,
                ..
            }
        ),
        "got {result:?}"
    );
    assert!(
        f.engine.persistence_state().expect("state").is_dirty(),
        "the other process's edit is in no file"
    );
}

/// A file put back that has an entry as it is now, but not an old version the
/// mirror holds, isn't rewritten. It is named, until the file is saved.
#[test]
fn a_file_without_an_old_version_is_named_not_rewritten() {
    let mut f = fixture();
    let older = std::fs::read(&f.kdbx_path).expect("read");
    let seed = f
        .engine
        .list_entries(None, keys_engine::Pagination::all())
        .expect("list")[0]
        .uuid;
    for title in ["changed", "seed"] {
        f.engine
            .update_entry(
                seed,
                keys_engine::EntryUpdate {
                    title: Some(title.into()),
                    ..Default::default()
                },
            )
            .expect("edit");
    }
    let mut envelope = reopen_kdbx(&f.kdbx_path);
    f.engine
        .save_to_kdbx(&f.kdbx_path, &mut envelope, None)
        .expect("save");
    std::fs::write(&f.kdbx_path, older).expect("put the older file back");

    let result = reconcile(&mut f);
    assert!(
        matches!(result, ParkConflictsResult::NoChange),
        "got {result:?}"
    );
    assert_eq!(f.engine.file_shortfall().held_in_part, vec![seed]);

    let mut envelope = reopen_kdbx(&f.kdbx_path);
    f.engine
        .save_to_kdbx(&f.kdbx_path, &mut envelope, None)
        .expect("save outright");
    assert_eq!(
        *f.engine.file_shortfall(),
        keys_engine::FileShortfall::default()
    );
}

/// The one entry in the fixture's vault.
fn the_entry(engine: &Engine) -> uuid::Uuid {
    engine
        .list_entries(None, keys_engine::Pagination::all())
        .expect("list")[0]
        .uuid
}

fn save(f: &mut Fixture) {
    let mut envelope = reopen_kdbx(&f.kdbx_path);
    f.engine
        .save_to_kdbx(&f.kdbx_path, &mut envelope, None)
        .expect("save");
}

/// Creates a group, which the older files these tests put back lack.
fn add_newer_group(engine: &mut Engine) {
    let tree = engine.group_tree().expect("groups");
    let root = tree.iter().find(|g| g.parent_uuid.is_none()).expect("root");
    engine
        .create_group(
            root.uuid,
            keys_engine::NewGroupFields {
                name: "Newer".into(),
                notes: String::new(),
                icon: keys_engine::IconRef::Builtin(0),
            },
        )
        .expect("create");
}

/// A damaged list in a file doesn't keep the file from being owed what it
/// lacks, and once written the file settles: it isn't written again.
#[test]
fn a_file_holding_an_unreadable_tombstone_list_is_written_once() {
    let mut f = fixture();
    let seed = the_entry(&f.engine);
    write_tombstone_slot_to_file(&mut f, seed, UNREADABLE_TOMBSTONES);
    let theirs = std::fs::read(&f.kdbx_path).expect("read");
    let _ = reconcile(&mut f);
    add_newer_group(&mut f.engine);
    save(&mut f);
    std::fs::write(&f.kdbx_path, &theirs).expect("put theirs back");

    let _ = reconcile(&mut f);
    assert!(f.engine.persistence_state().expect("state").is_dirty());
    save(&mut f);
    for _ in 0..2 {
        let _ = reconcile(&mut f);
        assert!(!f.engine.persistence_state().expect("state").is_dirty());
    }
}

/// The mirror's own database, opened beside the engine.
fn open_mirror(f: &Fixture) -> rusqlite::Connection {
    use std::fmt::Write as _;
    let mut key = String::new();
    for byte in DB_KEY_BYTES {
        write!(key, "{byte:02x}").expect("hex");
    }
    let db = rusqlite::Connection::open(f.kdbx_path.with_file_name("keys.db")).expect("open");
    db.execute_batch(&format!("PRAGMA key = \"x'{key}'\""))
        .expect("key");
    db
}

/// If what the file is owed can't be stored, the file still reads as changed:
/// asked again, the merge finds it again, rather than nothing being due.
#[test]
fn a_debt_that_cannot_be_stored_leaves_the_file_to_be_merged_again() {
    let mut f = fixture();
    let older = std::fs::read(&f.kdbx_path).expect("read");
    add_newer_group(&mut f.engine);
    save(&mut f);
    std::fs::write(&f.kdbx_path, older).expect("put the older file back");

    let db = open_mirror(&f);
    db.execute_batch(
        "CREATE TRIGGER no_debt BEFORE UPDATE ON setting \
         WHEN NEW.key = 'persistence.mutation_seq' \
         BEGIN SELECT RAISE(ABORT, 'no room'); END;",
    )
    .expect("refuse the debt");
    let refused =
        f.engine
            .reconcile_with_disk_park_conflicts(&f.kdbx_path, &composite(), chrono::Utc::now());
    assert!(refused.is_err(), "got {refused:?}");
    assert_eq!(
        f.engine.file_standing(&f.kdbx_path).expect("standing"),
        FileStanding::Changed
    );

    db.execute_batch("DROP TRIGGER no_debt;").expect("let it");
    let _ = reconcile(&mut f);
    assert_eq!(
        f.engine.file_standing(&f.kdbx_path).expect("standing"),
        FileStanding::Absorbed { owes_write: true }
    );
}

/// A file that lacks only an expiry, or only a built-in icon, is written again.
#[test]
fn an_expiry_or_a_built_in_icon_the_file_lacks_is_written() {
    let edits = [
        keys_engine::EntryUpdate {
            expires_at: Some(Some(4_000_000_000_000)),
            ..Default::default()
        },
        keys_engine::EntryUpdate {
            icon: Some(keys_engine::IconRef::Builtin(5)),
            ..Default::default()
        },
    ];
    for edit in edits {
        let mut f = fixture();
        f.engine.set_history_max_items(0).expect("keep no history");
        save(&mut f);
        let older = std::fs::read(&f.kdbx_path).expect("read");
        let seed = the_entry(&f.engine);
        f.engine.update_entry(seed, edit).expect("edit");
        save(&mut f);
        std::fs::write(&f.kdbx_path, older).expect("put the older file back");

        let result = reconcile(&mut f);
        assert!(
            matches!(
                result,
                ParkConflictsResult::Applied {
                    needs_write_back: true,
                    ..
                }
            ),
            "got {result:?}"
        );
        save(&mut f);
        assert!(matches!(reconcile(&mut f), ParkConflictsResult::NoChange));
    }
}

/// Two devices on one file that chose different built-in icons for an entry
/// stop writing it.
#[test]
fn two_devices_with_different_icons_stop_writing_one_file() {
    /// Turns each device takes; it may write in the first alone.
    const TURNS: usize = 4;
    let mut a = fixture();
    let seed = the_entry(&a.engine);
    let dir = tempfile::tempdir().expect("tempdir");
    let mut b = Engine::open(
        &dir.path().join("b.db"),
        &FixedKey(DB_KEY_BYTES),
        protector(),
    )
    .expect("open b");
    b.ingest_from_kdbx(&reopen_kdbx(&a.kdbx_path))
        .expect("b takes the file in");
    let set_icon = |engine: &mut Engine, icon| {
        engine
            .update_entry(
                seed,
                keys_engine::EntryUpdate {
                    icon: Some(keys_engine::IconRef::Builtin(icon)),
                    ..Default::default()
                },
            )
            .expect("set the icon");
    };
    set_icon(&mut b, 7);
    let theirs = dir.path().join("b.kdbx");
    b.save_to_kdbx(&theirs, &mut reopen_kdbx(&a.kdbx_path), None)
        .expect("b saves elsewhere");
    set_icon(&mut a.engine, 5);
    save(&mut a);

    for turn in 0..TURNS {
        for engine in [&mut b, &mut a.engine] {
            let _ = engine
                .reconcile_with_disk_park_conflicts(&a.kdbx_path, &composite(), chrono::Utc::now())
                .expect("reconcile");
            if engine.persistence_state().expect("state").is_dirty() {
                assert_eq!(turn, 0, "still written in turn {turn}");
                engine
                    .save_to_kdbx(&a.kdbx_path, &mut reopen_kdbx(&a.kdbx_path), None)
                    .expect("save");
            }
        }
    }
}

/// What a later copy of an entry changes beside its title.
#[derive(Debug, Clone, Copy)]
enum Beside {
    Nothing,
    Tag,
    Color,
}

/// A peer's edit, and how many seconds after this device's it came.
type PeerEdit = (Beside, i64);

/// This device's renamed entry, and a copy for each of `peers`, edited from
/// the same version. Each copy is taken once for each unlock, as an unsettled
/// one is offered. Says of each time whether it owed a save.
fn saves_owed_for_copies_offered_again(peers: &[PeerEdit]) -> Vec<bool> {
    const UNLOCKS: usize = 3;
    let mut f = fixture();
    let seed = f
        .engine
        .list_entries(None, keys_engine::Pagination::all())
        .expect("list")[0]
        .uuid;
    f.engine
        .update_entry(
            seed,
            keys_engine::EntryUpdate {
                title: Some("local-rename".into()),
                ..Default::default()
            },
        )
        .expect("local edit");
    let edited = chrono::Utc::now();
    let mut copies = Vec::new();
    for (n, (beside, seconds)) in peers.iter().enumerate() {
        let later = edited + chrono::Duration::seconds(*seconds);
        let mut peer = reopen_kdbx_at(&f.kdbx_path, later);
        peer.edit_entry(
            keepass_core::model::EntryId(seed),
            keepass_core::model::HistoryPolicy::Snapshot,
            |e| {
                e.set_title(format!("title-{n}"));
                match beside {
                    Beside::Nothing => {}
                    Beside::Tag => e.add_tag(format!("tag-{n}")),
                    Beside::Color => e.set_foreground_color(format!("#00000{n}")),
                }
            },
        )
        .expect("peer edit");
        let path = f.kdbx_path.with_file_name(format!("peer-{n}.kdbx"));
        std::fs::write(&path, peer.save_to_bytes().expect("bytes")).expect("write");
        copies.push((format!("peer-{n}"), path));
    }
    let mut owed = Vec::new();
    for _ in 0..UNLOCKS {
        for (owner, path) in &copies {
            let pulled = f
                .engine
                .ingest_peer_from_kdbx(path, &composite(), owner)
                .expect("pull");
            owed.push(!matches!(pulled.result, ParkConflictsResult::NoChange));
        }
    }
    owed
}

/// A copy whose conflict is held is offered again after each unlock. A value
/// that merges meanwhile owes a save when it first comes, and no copy owes one
/// again, with one other device or two.
#[test]
fn a_held_copy_offered_again_owes_no_save() {
    use Beside::{Color, Nothing, Tag};
    let cases: [(&[PeerEdit], &[bool]); 5] = [
        (&[(Tag, 60)], &[false; 3]),
        (&[(Color, 60)], &[true, false, false]),
        (&[(Color, 0)], &[true, false, false]),
        (&[(Nothing, 60), (Nothing, 120)], &[false; 6]),
        (&[(Tag, 60), (Tag, 120)], &[false; 6]),
    ];
    let wrong: Vec<String> = cases
        .iter()
        .map(|(peers, expected)| (peers, saves_owed_for_copies_offered_again(peers), expected))
        .filter(|(_, owed, expected)| owed != *expected)
        .map(|(peers, owed, expected)| format!("{peers:?}: {owed:?}, not {expected:?}"))
        .collect();
    assert!(wrong.is_empty(), "{wrong:#?}");
}
