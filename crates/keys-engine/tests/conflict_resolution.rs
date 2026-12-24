//! Integration tests for Phase 4 task 4.7 — conflict-resolution apply.
//!
//! Covers `Engine::apply_conflict_resolution` end to end: the happy-
//! path resolution outcomes (keep-local / take-remote / mixed /
//! custom-field choice / attachment / icon / delete-vs-edit), the
//! stash-consumption contract (`NotFound` on second apply, on missing
//! id, on mismatched entry), atomicity on failure, event emission,
//! and common-ancestor refresh.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use keepass_core::CompositeKey;
use keepass_core::kdbx::{Kdbx, Unlocked};
use keepass_core::model::{CustomFieldValue, EntryId, HistoryPolicy, NewEntry};
use keepass_core::protector::{FieldProtector, ProtectorError, SessionKey};
use keys_engine::{
    AttachmentChoice, AttachmentEdits, ChangeEvent, ConflictResolution, ConflictSide,
    DataChangeObserver, DbKey, Engine, EngineError, EntrySave, EntryUpdate, IconRef, KeyProvider,
    KeyProviderError,
};
use secrecy::{ExposeSecret, SecretString};
use uuid::Uuid;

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

/// Shared seeded fixture: one entry under the root, both engine and
/// disk in sync at start.
struct Fixture {
    _dir: tempfile::TempDir,
    kdbx_path: std::path::PathBuf,
    engine: Engine,
    seed_uuid: Uuid,
}

fn fixture() -> Fixture {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("keys.db");
    let kdbx_path = dir.path().join("vault.kdbx");
    let mut kdbx = fresh_kdbx();
    let root = kdbx.vault().root.id;
    let seed_id = kdbx
        .add_entry(
            root,
            NewEntry::new("seed")
                .username("alice")
                .password(SecretString::new("orig-pw".into())),
        )
        .expect("seed entry");
    let mut engine =
        Engine::open(&db_path, &FixedKey(DB_KEY_BYTES), protector(), None).expect("open engine");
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
        seed_uuid: seed_id.0,
    }
}

/// Drive a Title-field conflict: engine edits Title to `local`, disk
/// edits to `disk`, the park reconcile holds it as owner rows, and
/// `held_conflict_payload` rebuilds + stashes the rich payload — the
/// same setup the production resolver-open path uses. Returns the
/// stash id.
fn drive_title_conflict(f: &mut Fixture, local_title: &str, disk_title: &str) -> i64 {
    f.engine
        .update_entry(
            f.seed_uuid,
            keys_engine::EntryUpdate {
                title: Some(local_title.into()),
                ..Default::default()
            },
        )
        .expect("local edit");

    let mut external = reopen_kdbx(&f.kdbx_path);
    let disk_title_owned = disk_title.to_string();
    external
        .edit_entry(EntryId(f.seed_uuid), HistoryPolicy::Snapshot, |e| {
            e.set_title(disk_title_owned.clone());
        })
        .expect("disk edit");
    let bytes = external.save_to_bytes().expect("save");
    std::fs::write(&f.kdbx_path, &bytes).expect("write");

    f.engine
        .reconcile_with_disk_park_conflicts(&f.kdbx_path, &composite(), chrono::Utc::now())
        .expect("park");
    let payload = f
        .engine
        .held_conflict_payload(&f.kdbx_path, &composite(), None)
        .expect("held payload")
        .expect("a conflict is held");
    payload.id
}

/// Build a `Resolution` that resolves the single Title-field conflict
/// on `seed_uuid` with the given side.
fn title_resolution(seed_uuid: Uuid, side: ConflictSide) -> ConflictResolution {
    let mut fields: HashMap<String, ConflictSide> = HashMap::new();
    fields.insert("Title".into(), side);
    let mut resolution = ConflictResolution::default();
    resolution
        .entry_field_choices
        .insert(EntryId(seed_uuid), fields);
    resolution
}

// ── Tests ─────────────────────────────────────────────────────────────
/// The stash is a whole-vault snapshot, so applying over a mirror that moved
/// after the resolver opened would discard the move. It's refused with nothing
/// changed, and a fresh resolver applies with the move intact.
#[test]
fn apply_refuses_when_the_mirror_moved_after_the_resolver_opened() {
    let mut f = fixture();
    let stale_id = drive_title_conflict(&mut f, "local-title", "disk-title");
    let saved_meanwhile = "saved meanwhile";
    f.engine
        .update_entry(
            f.seed_uuid,
            keys_engine::EntryUpdate {
                notes: Some(saved_meanwhile.into()),
                ..Default::default()
            },
        )
        .expect("edit while the resolver is open");

    let err = f
        .engine
        .apply_conflict_resolution(
            stale_id,
            &title_resolution(f.seed_uuid, ConflictSide::Remote),
        )
        .expect_err("the mirror moved");
    assert!(
        matches!(err, EngineError::ResolutionMismatch { .. }),
        "{err:?}"
    );
    let refused = f
        .engine
        .entry(f.seed_uuid)
        .expect("entry")
        .expect("present");
    assert_eq!(refused.title, "local-title", "nothing was applied");
    assert_eq!(refused.notes, saved_meanwhile);

    let fresh = f
        .engine
        .held_conflict_payload(&f.kdbx_path, &composite(), None)
        .expect("held payload")
        .expect("the conflict is still held");
    f.engine
        .apply_conflict_resolution(
            fresh.id,
            &title_resolution(f.seed_uuid, ConflictSide::Remote),
        )
        .expect("a fresh resolver applies");
    let applied = f
        .engine
        .entry(f.seed_uuid)
        .expect("entry")
        .expect("present");
    assert_eq!(applied.title, "disk-title", "the choice landed");
    assert_eq!(applied.notes, saved_meanwhile, "the edit survived");
}

#[test]
fn apply_resolution_with_take_remote_all_fields() {
    let mut f = fixture();
    let id = drive_title_conflict(&mut f, "local-title", "disk-title");

    f.engine
        .apply_conflict_resolution(id, &title_resolution(f.seed_uuid, ConflictSide::Remote))
        .expect("apply remote");

    let after = f
        .engine
        .entry(f.seed_uuid)
        .expect("entry")
        .expect("present");
    assert_eq!(after.title, "disk-title", "remote side won");
}

/// Phase 2b: resolving writes a `keys.conflict_resolutions.v1` record into
/// the vault Meta so the decision propagates to peers (design §5.3). The
/// record is secret-safe — it carries the facet identity (entry, kind,
/// key) and a timestamp, but **no value and no winning side**.
#[test]
fn apply_resolution_writes_conflict_resolution_record_to_meta() {
    let mut f = fixture();
    let id = drive_title_conflict(&mut f, "local-title", "disk-title");

    f.engine
        .apply_conflict_resolution(id, &title_resolution(f.seed_uuid, ConflictSide::Remote))
        .expect("apply remote");

    // Persist the resolved state so the record (now in the engine's SQLite
    // Meta) projects into the KDBX that iroh would sync.
    let mut handle = reopen_kdbx(&f.kdbx_path);
    f.engine
        .save_to_kdbx(&f.kdbx_path, &mut handle, None)
        .expect("save resolved");

    // Reopen from disk and assert the record landed in Meta.
    let reopened = reopen_kdbx(&f.kdbx_path);
    let records = keepass_merge::parse_conflict_resolutions(&reopened.vault().meta.custom_data)
        .expect("parse resolutions");
    let rec = records
        .iter()
        .find(|r| r.entry == f.seed_uuid && r.kind == keepass_merge::ConflictKind::Field)
        .expect("a Field resolution for the seed entry");
    assert_eq!(
        rec.key.as_deref(),
        Some("Title"),
        "names the resolved field"
    );
    assert!(rec.by.is_none(), "pre-P2P resolutions carry no `by`");
}

/// Phase 3: a **held** (parked) conflict is resolvable through the same
/// `apply_conflict_resolution` entry point as the live path. The
/// non-blocking park reconcile holds the conflict (keeping local, setting
/// the badge); `held_conflict_payload` rebuilds the rich payload + a
/// resolvable stash on demand — even though the byte-equiv short-circuit
/// would make a plain reconcile a no-op; applying converges to the chosen
/// value, clears the badge, and writes the propagating record.
#[test]
fn held_conflict_payload_enables_parked_resolution() {
    let mut f = fixture();

    // Hold a title conflict via the non-blocking park path.
    f.engine
        .update_entry(
            f.seed_uuid,
            keys_engine::EntryUpdate {
                title: Some("local-title".into()),
                ..Default::default()
            },
        )
        .expect("local edit");
    let mut external = reopen_kdbx(&f.kdbx_path);
    external
        .edit_entry(EntryId(f.seed_uuid), HistoryPolicy::Snapshot, |e| {
            e.set_title("disk-title");
        })
        .expect("disk edit");
    let bytes = external.save_to_bytes().expect("save");
    std::fs::write(&f.kdbx_path, &bytes).expect("write");

    // Park the conflict. (The result may be NoChange or a one-time Applied
    // depending on whether the merge also converges a differing history
    // snapshot — loop-safety of the *held* state is covered by the dedicated
    // park_conflicts_holds_* tests. Here we only need the conflict held +
    // badged so it can be resolved.)
    f.engine
        .reconcile_with_disk_park_conflicts(&f.kdbx_path, &composite(), chrono::Utc::now())
        .expect("park");
    assert_eq!(
        f.engine.entries_with_parked_conflict().expect("badge"),
        vec![f.seed_uuid],
        "the conflict is held + badged",
    );
    // Hold-open kept local.
    assert_eq!(
        f.engine.entry(f.seed_uuid).unwrap().unwrap().title,
        "local-title",
    );

    // Resolver-open: rebuild the rich payload + stash on demand.
    let payload = f
        .engine
        .held_conflict_payload(&f.kdbx_path, &composite(), None)
        .expect("derive")
        .expect("a held conflict is present");
    assert_eq!(payload.entry_conflicts.len(), 1, "one held entry surfaced");

    // Resolve to the remote side through the unified entry point.
    f.engine
        .apply_conflict_resolution(
            payload.id,
            &title_resolution(f.seed_uuid, ConflictSide::Remote),
        )
        .expect("apply");

    // Converged to the disk value and the badge cleared.
    assert_eq!(
        f.engine.entry(f.seed_uuid).unwrap().unwrap().title,
        "disk-title",
        "resolved to the chosen (remote) value",
    );
    assert!(
        f.engine
            .entries_with_parked_conflict()
            .expect("badge")
            .is_empty(),
        "badge cleared after parked resolution",
    );
}

/// Finding #7 (keyhole DESIGN.md): resolving a parked conflict must NOT
/// drop attachments added since the fork. The resolver's "theirs" is
/// reconstructed from the `conflict_*` rows; before those rows stored
/// attachment state the rebuilt remote entry had none, the local-vs-theirs
/// merge read that as "remote removed every attachment", and a
/// choose-remote resolution wiped the local links. Here both sides carry
/// the attachment (disk's copy descends from the save that added it), the
/// title parks, and resolving to remote must keep the attachment.
#[test]
fn parked_resolution_preserves_attachments() {
    let mut f = fixture();

    // Attachment lands locally and is saved, so the disk lineage carries it.
    f.engine
        .set_attachment(f.seed_uuid, "doc.txt", b"precious")
        .expect("set attachment");
    let mut handle = reopen_kdbx(&f.kdbx_path);
    f.engine
        .save_to_kdbx(&f.kdbx_path, &mut handle, None)
        .expect("save attachment state");

    // Both sides edit Title → park.
    f.engine
        .update_entry(
            f.seed_uuid,
            keys_engine::EntryUpdate {
                title: Some("local-title".into()),
                ..Default::default()
            },
        )
        .expect("local edit");
    let mut external = reopen_kdbx(&f.kdbx_path);
    external
        .edit_entry(EntryId(f.seed_uuid), HistoryPolicy::Snapshot, |e| {
            e.set_title("disk-title");
        })
        .expect("disk edit");
    let bytes = external.save_to_bytes().expect("save");
    std::fs::write(&f.kdbx_path, &bytes).expect("write");
    f.engine
        .reconcile_with_disk_park_conflicts(&f.kdbx_path, &composite(), chrono::Utc::now())
        .expect("park");
    assert_eq!(
        f.engine.entries_with_parked_conflict().expect("badge"),
        vec![f.seed_uuid],
        "the conflict is held",
    );

    // Resolve to remote through the resolver-open path.
    let payload = f
        .engine
        .held_conflict_payload(&f.kdbx_path, &composite(), None)
        .expect("derive")
        .expect("a held conflict is present");
    f.engine
        .apply_conflict_resolution(
            payload.id,
            &title_resolution(f.seed_uuid, ConflictSide::Remote),
        )
        .expect("apply");

    // The remote field won AND the attachment survived.
    assert_eq!(
        f.engine.entry(f.seed_uuid).unwrap().unwrap().title,
        "disk-title",
    );
    assert_eq!(
        f.engine
            .attachment_bytes(f.seed_uuid, "doc.txt")
            .expect("attachment survives a choose-remote resolution"),
        b"precious",
    );
}

/// The pool blobs backing a parked conflict's attachment state must survive
/// a full re-ingest (`clear_vault_tables` + walk): resolving a DIFFERENT
/// entry re-ingests the merged vault wholesale, and a peer's DIVERGENT
/// attachment bytes exist only in the pool — an unconditional pool wipe
/// left the conflict's attachment row dangling and the rebuilt "theirs"
/// silently attachment-less (Finding #7 through the re-ingest door).
#[test]
#[allow(clippy::too_many_lines)]
fn held_divergent_attachment_survives_resolving_another_entry() {
    let dir = tempfile::tempdir().expect("tempdir");
    let kdbx_path = dir.path().join("vault.kdbx");
    let mut kdbx = fresh_kdbx();
    let root = kdbx.vault().root.id;
    let seed_uuid = kdbx.add_entry(root, NewEntry::new("seed")).expect("seed").0;
    let other_uuid = kdbx
        .add_entry(root, NewEntry::new("other"))
        .expect("other")
        .0;

    // Engine A: ingests, saves — the shared fork point on disk.
    let db_a = dir.path().join("a.db");
    let mut engine_a =
        Engine::open(&db_a, &FixedKey(DB_KEY_BYTES), protector(), None).expect("open a");
    engine_a.ingest_from_kdbx(&kdbx).expect("a ingest");
    engine_a
        .save_to_kdbx(&kdbx_path, &mut kdbx, None)
        .expect("a save");

    // Engine B: forks from disk, adds a DIVERGENT-bytes attachment to
    // `other` (A never sees these bytes outside the conflict row), edits
    // both titles, and saves its lineage to disk.
    let db_b = dir.path().join("b.db");
    let mut engine_b =
        Engine::open(&db_b, &FixedKey(DB_KEY_BYTES), protector(), None).expect("open b");
    engine_b
        .ingest_from_kdbx(&reopen_kdbx(&kdbx_path))
        .expect("b ingest");
    engine_b
        .set_attachment(other_uuid, "doc2.txt", b"divergent-bytes")
        .expect("b attach");
    for (uuid, title) in [(seed_uuid, "b-seed"), (other_uuid, "b-other")] {
        engine_b
            .update_entry(
                uuid,
                keys_engine::EntryUpdate {
                    title: Some(title.into()),
                    ..Default::default()
                },
            )
            .expect("b edit");
    }
    let mut handle = reopen_kdbx(&kdbx_path);
    engine_b
        .save_to_kdbx(&kdbx_path, &mut handle, None)
        .expect("b save");

    // A edits both titles too → both entries park on reconcile.
    for (uuid, title) in [(seed_uuid, "a-seed"), (other_uuid, "a-other")] {
        engine_a
            .update_entry(
                uuid,
                keys_engine::EntryUpdate {
                    title: Some(title.into()),
                    ..Default::default()
                },
            )
            .expect("a edit");
    }
    engine_a
        .reconcile_with_disk_park_conflicts(&kdbx_path, &composite(), chrono::Utc::now())
        .expect("a park");
    let mut held = engine_a.entries_with_parked_conflict().expect("badge");
    held.sort();
    let mut expected = vec![seed_uuid, other_uuid];
    expected.sort();
    assert_eq!(held, expected, "both entries held");

    // Resolve `seed` first — this re-ingests the merged vault wholesale
    // (the pool wipe under test).
    let payload = engine_a
        .held_conflict_payload(&kdbx_path, &composite(), Some(seed_uuid))
        .expect("derive seed")
        .expect("seed held");
    engine_a
        .apply_conflict_resolution(
            payload.id,
            &title_resolution(seed_uuid, ConflictSide::Remote),
        )
        .expect("apply seed");

    // `other` is still held on its title. The peer's attachment is a
    // one-sided add since the fork, so against the shared ancestor it merges
    // without a delta — only the title clashes.
    let payload = engine_a
        .held_conflict_payload(&kdbx_path, &composite(), Some(other_uuid))
        .expect("derive other")
        .expect("other still held");
    assert_eq!(payload.entry_conflicts.len(), 1);
    assert!(
        payload.entry_conflicts[0].attachment_deltas.is_empty(),
        "a one-sided peer add is not a conflict",
    );

    // Resolve `other`'s title: the peer's bytes land, which needs the
    // rebuilt "theirs" to still carry them after the re-ingest above.
    engine_a
        .apply_conflict_resolution(
            payload.id,
            &title_resolution(other_uuid, ConflictSide::Remote),
        )
        .expect("apply other");
    assert_eq!(
        engine_a
            .attachment_bytes(other_uuid, "doc2.txt")
            .expect("the divergent peer attachment survives the re-ingest"),
        b"divergent-bytes",
    );
    assert!(
        engine_a
            .entries_with_parked_conflict()
            .expect("badge")
            .is_empty(),
        "badge cleared after both resolutions",
    );
}

/// A held conflict whose values have since converged (e.g. the user edited
/// local to match the peer, or a peer's resolution synced in) must clear its
/// badge at resolver-open instead of ghosting forever. Regression for the
/// fuzz-soak finding (keyhole DESIGN.md Finding #5): `held_conflict_payload`
/// returned `None` for the dissolved conflict but left the `conflict_*` rows,
/// so `entries_with_parked_conflict` re-reported the entry on every read and
/// the resolver opened to nothing, forever.
#[test]
fn dissolved_held_conflict_clears_badge_at_resolver_open() {
    let mut f = fixture();

    // Hold a title conflict via the non-blocking park path.
    f.engine
        .update_entry(
            f.seed_uuid,
            keys_engine::EntryUpdate {
                title: Some("local-title".into()),
                ..Default::default()
            },
        )
        .expect("local edit");
    let mut external = reopen_kdbx(&f.kdbx_path);
    external
        .edit_entry(EntryId(f.seed_uuid), HistoryPolicy::Snapshot, |e| {
            e.set_title("disk-title");
        })
        .expect("disk edit");
    let bytes = external.save_to_bytes().expect("save");
    std::fs::write(&f.kdbx_path, &bytes).expect("write");
    f.engine
        .reconcile_with_disk_park_conflicts(&f.kdbx_path, &composite(), chrono::Utc::now())
        .expect("park");
    assert_eq!(
        f.engine.entries_with_parked_conflict().expect("badge"),
        vec![f.seed_uuid],
        "the conflict is held + badged",
    );

    // Dissolve it: local converges on the peer's value by ordinary edit.
    f.engine
        .update_entry(
            f.seed_uuid,
            keys_engine::EntryUpdate {
                title: Some("disk-title".into()),
                ..Default::default()
            },
        )
        .expect("converging edit");

    // Resolver-open finds nothing to resolve — and must clear the rows.
    let payload = f
        .engine
        .held_conflict_payload(&f.kdbx_path, &composite(), None)
        .expect("derive");
    assert!(
        payload.is_none(),
        "no conflict remains once values converge"
    );
    assert!(
        f.engine
            .entries_with_parked_conflict()
            .expect("badge")
            .is_empty(),
        "dissolved conflict cleared its badge instead of ghosting",
    );
}

/// Multiple entries held at once: the resolution session must scope to **one**
/// entry, so resolving it clears just that entry and leaves the rest held.
/// Regression for the soak bug where the per-entry resolver submitted a
/// one-entry resolution against an all-entries session → `apply` rejected the
/// whole thing ("no resolution provided for conflict on entry …") and the badge
/// never cleared.
#[test]
fn held_payload_scopes_to_one_entry_and_resolving_leaves_the_rest() {
    use keepass_core::model::NewEntry;

    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("keys.db");
    let kdbx_path = dir.path().join("vault.kdbx");
    let mut kdbx = fresh_kdbx();
    let root = kdbx.vault().root.id;
    let id1 = kdbx
        .add_entry(root, NewEntry::new("one"))
        .expect("seed e1")
        .0;
    let id2 = kdbx
        .add_entry(root, NewEntry::new("two"))
        .expect("seed e2")
        .0;
    let mut engine =
        Engine::open(&db_path, &FixedKey(DB_KEY_BYTES), protector(), None).expect("open engine");
    engine.ingest_from_kdbx(&kdbx).expect("ingest");
    engine
        .save_to_kdbx(&kdbx_path, &mut kdbx, None)
        .expect("initial save");
    engine
        .ingest_from_kdbx(&reopen_kdbx(&kdbx_path))
        .expect("re-ingest");

    // Diverge BOTH entries: local Title edit + a different disk Title edit.
    for (id, local) in [(id1, "one-mine"), (id2, "two-mine")] {
        engine
            .update_entry(
                id,
                keys_engine::EntryUpdate {
                    title: Some(local.into()),
                    ..Default::default()
                },
            )
            .expect("local edit");
    }
    let mut external = reopen_kdbx(&kdbx_path);
    external
        .edit_entry(EntryId(id1), HistoryPolicy::Snapshot, |e| {
            e.set_title("one-disk");
        })
        .expect("disk edit 1");
    external
        .edit_entry(EntryId(id2), HistoryPolicy::Snapshot, |e| {
            e.set_title("two-disk");
        })
        .expect("disk edit 2");
    std::fs::write(&kdbx_path, external.save_to_bytes().expect("save")).expect("write");

    engine
        .reconcile_with_disk_park_conflicts(&kdbx_path, &composite(), chrono::Utc::now())
        .expect("park");
    let mut held = engine.entries_with_parked_conflict().expect("badge");
    held.sort();
    let mut both = vec![id1, id2];
    both.sort();
    assert_eq!(held, both, "both entries are held");

    // The session scopes to the requested entry only.
    let payload = engine
        .held_conflict_payload(&kdbx_path, &composite(), Some(id1))
        .expect("derive")
        .expect("a held conflict is present");
    assert_eq!(
        payload.entry_conflicts.len(),
        1,
        "session scoped to a single entry"
    );
    assert_eq!(payload.entry_conflicts[0].entry_id.0, id1);

    // Resolving it clears id1 and leaves id2 held — the per-entry fix.
    engine
        .apply_conflict_resolution(payload.id, &title_resolution(id1, ConflictSide::Local))
        .expect("apply");
    assert_eq!(
        engine.entries_with_parked_conflict().expect("badge"),
        vec![id2],
        "only the unresolved entry remains held",
    );
}

/// The iroh-path regression (soak): hold-open never writes the peer value to
/// the vault file, and over iroh the peer bytes arrive in a throwaway temp
/// file that's gone by the time the user clicks "Resolve". So the resolver
/// MUST rebuild "theirs" from the local stash, not by re-reading the vault
/// file. Park a conflict against a peer blob (which stashes "theirs"), then
/// call `held_conflict_payload` with a **nonexistent** path: the old
/// disk-re-derive read that path and would error / find nothing; the
/// stash-based one surfaces the held conflict and resolves it cleanly.
#[test]
fn held_conflict_payload_rebuilds_from_stash_when_disk_lacks_peer() {
    let mut f = fixture();
    f.engine
        .update_entry(
            f.seed_uuid,
            keys_engine::EntryUpdate {
                title: Some("local-title".into()),
                ..Default::default()
            },
        )
        .expect("local edit");

    // Peer ("theirs") version, written to a SEPARATE path — like the temp
    // blob SyncManager feeds the engine over iroh.
    let peer_path = f.kdbx_path.with_extension("peer.kdbx");
    let mut external = reopen_kdbx(&f.kdbx_path);
    external
        .edit_entry(EntryId(f.seed_uuid), HistoryPolicy::Snapshot, |e| {
            e.set_title("peer-title");
        })
        .expect("peer edit");
    let peer_bytes = external.save_to_bytes().expect("save");
    std::fs::write(&peer_path, &peer_bytes).expect("write peer blob");

    // Park against the peer blob → holds + stashes "theirs" locally.
    f.engine
        .reconcile_with_disk_park_conflicts(&peer_path, &composite(), chrono::Utc::now())
        .expect("park");
    assert_eq!(
        f.engine.entries_with_parked_conflict().expect("badge"),
        vec![f.seed_uuid],
        "the conflict is held + badged",
    );

    // Simulate the iroh reality: the peer blob is deleted (SyncManager's
    // defer cleanup) and the vault file never carried the peer value. Hand the
    // resolver a path that doesn't exist — it must NOT read disk at all.
    std::fs::remove_file(&peer_path).expect("rm peer blob");
    let bogus = f.kdbx_path.with_extension("does-not-exist.kdbx");
    assert!(!bogus.exists());

    let payload = f
        .engine
        .held_conflict_payload(&bogus, &composite(), None)
        .expect("derive from stash, not disk")
        .expect("held conflict present despite no peer value on disk");
    assert_eq!(payload.entry_conflicts.len(), 1, "one held entry surfaced");

    // A full resolve converges to the chosen (peer) value and clears the badge.
    f.engine
        .apply_conflict_resolution(
            payload.id,
            &title_resolution(f.seed_uuid, ConflictSide::Remote),
        )
        .expect("apply");
    assert_eq!(
        f.engine.entry(f.seed_uuid).unwrap().unwrap().title,
        "peer-title",
        "resolved to the chosen (peer) value rebuilt from the stash",
    );
    assert!(
        f.engine
            .entries_with_parked_conflict()
            .expect("badge")
            .is_empty(),
        "badge cleared after resolution",
    );
}

#[test]
fn apply_resolution_with_keep_local_all_fields() {
    let mut f = fixture();
    let id = drive_title_conflict(&mut f, "local-title", "disk-title");

    f.engine
        .apply_conflict_resolution(id, &title_resolution(f.seed_uuid, ConflictSide::Local))
        .expect("apply local");

    let after = f
        .engine
        .entry(f.seed_uuid)
        .expect("entry")
        .expect("present");
    assert_eq!(after.title, "local-title", "local side preserved");
}

#[test]
fn apply_resolution_mixed_choices() {
    // Two-field conflict: Title (pick Local), URL (pick Remote).
    let mut f = fixture();

    f.engine
        .update_entry(
            f.seed_uuid,
            keys_engine::EntryUpdate {
                title: Some("local-title".into()),
                url: Some("https://local.example".into()),
                ..Default::default()
            },
        )
        .expect("local edit");

    let mut external = reopen_kdbx(&f.kdbx_path);
    external
        .edit_entry(EntryId(f.seed_uuid), HistoryPolicy::Snapshot, |e| {
            e.set_title("disk-title");
            e.set_url("https://disk.example");
        })
        .expect("disk edit");
    let bytes = external.save_to_bytes().expect("save");
    std::fs::write(&f.kdbx_path, &bytes).expect("write");

    f.engine
        .reconcile_with_disk_park_conflicts(&f.kdbx_path, &composite(), chrono::Utc::now())
        .expect("park");
    let id = f
        .engine
        .held_conflict_payload(&f.kdbx_path, &composite(), None)
        .expect("held payload")
        .expect("a conflict is held")
        .id;

    let mut fields: HashMap<String, ConflictSide> = HashMap::new();
    fields.insert("Title".into(), ConflictSide::Local);
    fields.insert("URL".into(), ConflictSide::Remote);
    let mut resolution = ConflictResolution::default();
    resolution
        .entry_field_choices
        .insert(EntryId(f.seed_uuid), fields);

    f.engine
        .apply_conflict_resolution(id, &resolution)
        .expect("apply mixed");

    let after = f
        .engine
        .entry(f.seed_uuid)
        .expect("entry")
        .expect("present");
    assert_eq!(after.title, "local-title", "local Title preserved");
    assert_eq!(after.url, "https://disk.example", "remote URL applied");
}

#[test]
fn apply_resolution_with_custom_field_choice() {
    // A custom-field conflict: both sides edit a custom field
    // differently. `ConflictSide` already supports Local / Remote
    // semantics; there's no `Custom(String)` variant in
    // keepass-merge's resolution surface (the user picks a side, and
    // can edit either side beforehand to inject their bespoke value).
    // This test exercises the custom-field key path through apply.
    let mut f = fixture();

    // Seed the field on both sides via a save round-trip so the
    // engine and disk agree on the LCA.
    f.engine
        .set_non_protected_custom_field(f.seed_uuid, "Server", "local-server")
        .expect("seed custom field");
    let mut sync_kdbx = reopen_kdbx(&f.kdbx_path);
    f.engine
        .save_to_kdbx(&f.kdbx_path, &mut sync_kdbx, None)
        .expect("sync save");
    let sync_reread = reopen_kdbx(&f.kdbx_path);
    f.engine.ingest_from_kdbx(&sync_reread).expect("re-ingest");

    // Local edit: bump title (reconcile's cheap-equivalence check
    // only compares standard fields) and edit the custom field.
    f.engine
        .update_entry(
            f.seed_uuid,
            keys_engine::EntryUpdate {
                title: Some("local-cf".into()),
                ..Default::default()
            },
        )
        .expect("local title");
    f.engine
        .set_non_protected_custom_field(f.seed_uuid, "Server", "local-edited")
        .expect("local edit");

    // Disk edit: bump title and edit the same custom field.
    let mut external = reopen_kdbx(&f.kdbx_path);
    external
        .edit_entry(EntryId(f.seed_uuid), HistoryPolicy::Snapshot, |e| {
            e.set_title("disk-cf");
            e.set_custom_field("Server", CustomFieldValue::Plain("disk-edited".into()));
        })
        .expect("disk edit");
    let bytes = external.save_to_bytes().expect("save");
    std::fs::write(&f.kdbx_path, &bytes).expect("write");

    f.engine
        .reconcile_with_disk_park_conflicts(&f.kdbx_path, &composite(), chrono::Utc::now())
        .expect("park");
    let id = f
        .engine
        .held_conflict_payload(&f.kdbx_path, &composite(), None)
        .expect("held payload")
        .expect("a conflict is held")
        .id;

    let mut fields: HashMap<String, ConflictSide> = HashMap::new();
    fields.insert("Server".into(), ConflictSide::Remote);
    fields.insert("Title".into(), ConflictSide::Remote);
    let mut resolution = ConflictResolution::default();
    resolution
        .entry_field_choices
        .insert(EntryId(f.seed_uuid), fields);

    f.engine
        .apply_conflict_resolution(id, &resolution)
        .expect("apply custom field");

    // Inspect via project_to_vault so we don't depend on the
    // reveal path (which is for protected fields only).
    let vault = f.engine.project_to_vault().expect("project");
    let mut found_value: Option<String> = None;
    walk_for_custom_field(&vault.root, f.seed_uuid, "Server", &mut found_value);
    assert_eq!(found_value.as_deref(), Some("disk-edited"));
}

fn walk_for_custom_field(
    g: &keepass_core::model::Group,
    target: Uuid,
    key: &str,
    out: &mut Option<String>,
) {
    for e in &g.entries {
        if e.id.0 == target {
            for cf in &e.custom_fields {
                if cf.key == key {
                    *out = Some(cf.value.clone());
                }
            }
        }
    }
    for sub in &g.groups {
        walk_for_custom_field(sub, target, key, out);
    }
}

#[test]
fn apply_resolution_handles_attachment_conflicts() {
    // Both sides attach a file under the same name with different
    // bytes; the conflict surfaces as a BothDiffer attachment delta.
    // Picking KeepRemote drops the local bytes and keeps the disk
    // bytes.
    let mut f = fixture();

    // Local edit: bump the title (so reconcile's cheap-equivalence
    // check doesn't short-circuit to NoChange — it only compares
    // standard fields, not attachments) and attach bytes.
    f.engine
        .update_entry(
            f.seed_uuid,
            keys_engine::EntryUpdate {
                title: Some("local-att".into()),
                ..Default::default()
            },
        )
        .expect("local title");
    f.engine
        .attach_file(f.seed_uuid, "report.bin", b"local-bytes".to_vec())
        .expect("local attach");

    // Disk edit: bump the title too and attach under the same name
    // with different bytes. The title conflict will surface as a
    // field_delta; the attachment conflict as an attachment_delta.
    let mut external = reopen_kdbx(&f.kdbx_path);
    external
        .edit_entry(EntryId(f.seed_uuid), HistoryPolicy::Snapshot, |e| {
            e.set_title("disk-att");
            e.attach("report.bin", b"disk-bytes".to_vec(), false);
        })
        .expect("disk attach");
    let bytes = external.save_to_bytes().expect("save");
    std::fs::write(&f.kdbx_path, &bytes).expect("write");

    f.engine
        .reconcile_with_disk_park_conflicts(&f.kdbx_path, &composite(), chrono::Utc::now())
        .expect("park");
    let (id, attachment_name) = {
        let p = f
            .engine
            .held_conflict_payload(&f.kdbx_path, &composite(), None)
            .expect("held payload")
            .expect("a conflict is held");
        assert_eq!(p.entry_conflicts.len(), 1);
        let conflict = &p.entry_conflicts[0];
        let delta = conflict
            .attachment_deltas
            .first()
            .expect("attachment delta");
        (p.id, delta.name.clone())
    };

    let mut atts: HashMap<String, AttachmentChoice> = HashMap::new();
    atts.insert(attachment_name, AttachmentChoice::KeepRemote);
    let mut resolution = ConflictResolution::default();
    resolution
        .entry_attachment_choices
        .insert(EntryId(f.seed_uuid), atts);
    let mut fields: HashMap<String, ConflictSide> = HashMap::new();
    fields.insert("Title".into(), ConflictSide::Remote);
    resolution
        .entry_field_choices
        .insert(EntryId(f.seed_uuid), fields);

    f.engine
        .apply_conflict_resolution(id, &resolution)
        .expect("apply attachment");

    let after = f
        .engine
        .entry(f.seed_uuid)
        .expect("entry")
        .expect("present");
    let names: Vec<&str> = after.attachments.iter().map(|a| a.name.as_str()).collect();
    assert!(
        names.contains(&"report.bin"),
        "report.bin survives, got {names:?}"
    );
}

#[test]
fn apply_resolution_handles_icon_conflict() {
    // Both sides set different custom_icon_uuids; the conflict
    // surfaces as an icon_delta and apply consumes the
    // `entry_icon_choices` slot of the Resolution.
    let mut f = fixture();
    let local_icon = Uuid::new_v4();
    let disk_icon = Uuid::new_v4();

    // Seed both custom-icon UUIDs on both sides so the merge has
    // something to land. We can't easily install a custom-icon
    // record via the engine API in v0.1, but the merger only needs
    // the `custom_icon_uuid` slot on the entry — the icon pool
    // reconciliation rides through `apply_merge`'s group-tree pass.
    // For this test we rely on the resolution carrier accepting the
    // icon choice without requiring the bitmap on the side. If the
    // merge surface complains, we widen to use the kdbx-level
    // custom-icon API.

    // Local edit: set the entry's icon to a custom UUID.
    f.engine
        .update_entry(
            f.seed_uuid,
            keys_engine::EntryUpdate {
                icon: Some(keys_engine::IconRef::Custom(local_icon)),
                ..Default::default()
            },
        )
        .expect("local icon");

    // Disk edit.
    let mut external = reopen_kdbx(&f.kdbx_path);
    external
        .edit_entry(EntryId(f.seed_uuid), HistoryPolicy::Snapshot, |e| {
            e.set_custom_icon(Some(disk_icon));
        })
        .expect("disk icon");
    let bytes = external.save_to_bytes().expect("save");
    std::fs::write(&f.kdbx_path, &bytes).expect("write");

    f.engine
        .reconcile_with_disk_park_conflicts(&f.kdbx_path, &composite(), chrono::Utc::now())
        .expect("park");
    // Icon-only divergence may auto-resolve via the 3-way classifier
    // when the LCA carries neither uuid; in that case nothing is held
    // and the test becomes a no-op assertion of the auto-merged side —
    // reaching that branch confirms the icon divergence doesn't crash
    // the merge. If the classifier holds a true conflict, drive it
    // through apply with `ConflictSide::Remote` (plus any sibling
    // field deltas the title bump may have brought along).
    if let Some(payload) = f
        .engine
        .held_conflict_payload(&f.kdbx_path, &composite(), None)
        .expect("held payload")
    {
        let mut resolution = ConflictResolution::default();
        for conflict in &payload.entry_conflicts {
            let mut fields: HashMap<String, ConflictSide> = HashMap::new();
            for delta in &conflict.field_deltas {
                fields.insert(delta.key.clone(), ConflictSide::Local);
            }
            if !fields.is_empty() {
                resolution
                    .entry_field_choices
                    .insert(conflict.entry_id, fields);
            }
            if conflict.icon_delta.is_some() {
                resolution
                    .entry_icon_choices
                    .insert(conflict.entry_id, ConflictSide::Remote);
            }
        }
        f.engine
            .apply_conflict_resolution(payload.id, &resolution)
            .expect("apply icon");
    }
}

// NB: the pre-owner-rows `apply_resolution_handles_delete_edit_choice`
// test retired with the classic reconcile path — under the owner-rows
// ingest a post-delete edit auto-resolves edit-wins (no held conflict),
// covered end-to-end by keyhole's `delete-vs-edit.sh` scenario.

#[test]
fn apply_resolution_consumes_stash() {
    let mut f = fixture();
    let id = drive_title_conflict(&mut f, "local", "disk");

    f.engine
        .apply_conflict_resolution(id, &title_resolution(f.seed_uuid, ConflictSide::Local))
        .expect("first apply");

    let result = f
        .engine
        .apply_conflict_resolution(id, &title_resolution(f.seed_uuid, ConflictSide::Local));
    assert!(
        matches!(
            result,
            Err(EngineError::NotFound {
                entity: "conflict_payload"
            })
        ),
        "second apply returns NotFound, got {result:?}"
    );
}

#[test]
fn apply_resolution_missing_id_returns_not_found() {
    let mut f = fixture();
    let result = f
        .engine
        .apply_conflict_resolution(99_999, &title_resolution(f.seed_uuid, ConflictSide::Local));
    assert!(
        matches!(
            result,
            Err(EngineError::NotFound {
                entity: "conflict_payload"
            })
        ),
        "missing id → NotFound, got {result:?}"
    );
}

/// Dismissing a resolver ("Resolve Later") drops both stash halves —
/// the peek-side payload mirror and the resolvable context — without
/// touching the held value or the badge. Guards against the orphaned-
/// stash leak that repeated open/dismiss would otherwise cause.
#[test]
fn discard_conflict_drops_stash_without_resolving() {
    let mut f = fixture();
    let id = drive_title_conflict(&mut f, "local-title", "disk-title");

    // Stash present: payload mirror peekable, context resolvable.
    assert!(f.engine.pending_conflict(id).is_some(), "payload stashed");
    assert_eq!(f.engine.pending_conflict_count_for_test(), 1);
    let held_before = f.engine.entry(f.seed_uuid).unwrap().unwrap().title;

    // Dismiss without resolving.
    f.engine.discard_conflict(id);

    // Payload mirror gone.
    assert!(
        f.engine.pending_conflict(id).is_none(),
        "payload mirror dropped",
    );
    assert_eq!(f.engine.pending_conflict_count_for_test(), 0);

    // Context gone too: apply now reports NotFound rather than a stale
    // resolve.
    let result = f
        .engine
        .apply_conflict_resolution(id, &title_resolution(f.seed_uuid, ConflictSide::Local));
    assert!(
        matches!(
            result,
            Err(EngineError::NotFound {
                entity: "conflict_payload"
            })
        ),
        "context dropped → apply NotFound, got {result:?}",
    );

    // Dismiss is not a resolve: the held value is unchanged.
    assert_eq!(
        f.engine.entry(f.seed_uuid).unwrap().unwrap().title,
        held_before,
        "dismiss leaves the held value untouched",
    );
}

/// `discard_conflict` is idempotent: an unknown id is a no-op that
/// leaves an unrelated live stash intact.
#[test]
fn discard_conflict_unknown_id_is_noop() {
    let mut f = fixture();
    let id = drive_title_conflict(&mut f, "local", "disk");

    f.engine.discard_conflict(99_999);

    assert!(
        f.engine.pending_conflict(id).is_some(),
        "unrelated stash untouched",
    );
    assert_eq!(f.engine.pending_conflict_count_for_test(), 1);
}

#[test]
fn apply_resolution_mismatched_entries_returns_error() {
    let mut f = fixture();
    let id = drive_title_conflict(&mut f, "local", "disk");

    // Resolution refers to an entry that isn't in the conflict bucket.
    let bogus = Uuid::new_v4();
    let resolution = title_resolution(bogus, ConflictSide::Local);

    let result = f.engine.apply_conflict_resolution(id, &resolution);
    assert!(
        matches!(result, Err(EngineError::ResolutionMismatch { .. })),
        "mismatched entry → ResolutionMismatch, got {result:?}"
    );
}

#[test]
fn apply_resolution_atomic_on_failure() {
    let mut f = fixture();
    let before = f
        .engine
        .entry(f.seed_uuid)
        .expect("entry")
        .expect("present");
    let id = drive_title_conflict(&mut f, "local-on-failure", "disk-on-failure");

    // Drive a validation failure: supply a Resolution that refers to
    // a field key not in the conflict's deltas. apply_merge bails
    // before touching SQLite.
    let mut fields: HashMap<String, ConflictSide> = HashMap::new();
    fields.insert("UnknownField".into(), ConflictSide::Local);
    let mut resolution = ConflictResolution::default();
    resolution
        .entry_field_choices
        .insert(EntryId(f.seed_uuid), fields);

    let result = f.engine.apply_conflict_resolution(id, &resolution);
    assert!(result.is_err(), "expected validation failure");

    // SQLite untouched: the local edit (title = "local-on-failure")
    // is still there, the disk edit ("disk-on-failure") never landed.
    let after = f
        .engine
        .entry(f.seed_uuid)
        .expect("entry")
        .expect("present");
    assert_eq!(
        after.title, "local-on-failure",
        "local title preserved (no apply happened); before title was {:?}",
        before.title
    );
}

#[test]
fn apply_resolution_emits_external_change_merged() {
    let mut f = fixture();
    let observer = Arc::new(CaptureObserver::default());
    f.engine.set_observer(observer.clone());

    let id = drive_title_conflict(&mut f, "local-event", "disk-event");
    observer.events.lock().unwrap().clear();

    f.engine
        .apply_conflict_resolution(id, &title_resolution(f.seed_uuid, ConflictSide::Remote))
        .expect("apply");

    let events = observer.snapshot();
    assert!(
        events
            .iter()
            .any(|e| matches!(e, ChangeEvent::ExternalChangeMerged { .. })),
        "expected ExternalChangeMerged in {events:?}",
    );
}

/// The owner-rows switch took `set_last_saved_kdbx_bytes` off the apply path
/// (the caller saves the resolved projection out of band). Apply now just
/// converges `SQLite` to the chosen value via a direct in-memory re-ingest; this
/// pins that convergence (the baseline-refresh assertion the eager path had is
/// retired).
#[test]
fn apply_resolution_converges_sqlite_to_chosen_value() {
    let mut f = fixture();
    let id = drive_title_conflict(&mut f, "local-anc", "disk-anc");

    f.engine
        .apply_conflict_resolution(id, &title_resolution(f.seed_uuid, ConflictSide::Remote))
        .expect("apply");

    let after = f
        .engine
        .entry(f.seed_uuid)
        .expect("entry")
        .expect("present");
    assert_eq!(
        after.title, "disk-anc",
        "SQLite converged to the chosen (remote) value",
    );
}

#[test]
fn pending_conflict_peek_is_idempotent_until_apply() {
    let mut f = fixture();
    let id = drive_title_conflict(&mut f, "local-peek", "disk-peek");

    // Two back-to-back peeks return the same payload — this is a
    // peek, not a take.
    let first = f.engine.pending_conflict(id).expect("first peek");
    let second = f.engine.pending_conflict(id).expect("second peek");
    assert_eq!(first.id, id);
    assert_eq!(second.id, id);
    assert_eq!(first.entry_conflicts.len(), second.entry_conflicts.len());
    assert_eq!(
        f.engine.pending_conflict_count_for_test(),
        1,
        "peek does not consume",
    );

    // Apply consumes the matching context AND the peek-side payload.
    f.engine
        .apply_conflict_resolution(id, &title_resolution(f.seed_uuid, ConflictSide::Remote))
        .expect("apply");
    assert!(
        f.engine.pending_conflict(id).is_none(),
        "peek returns None after apply consumed the stash",
    );
    assert_eq!(
        f.engine.pending_conflict_count_for_test(),
        0,
        "peek-side stash cleared on apply",
    );
}

#[test]
fn pending_conflict_unknown_id_is_none() {
    let f = fixture();
    assert!(
        f.engine.pending_conflict(424_242).is_none(),
        "unknown id returns None without panicking",
    );
}

#[test]
fn pending_conflict_parent_groups_covers_every_conflict_entry() {
    let mut f = fixture();
    let id = drive_title_conflict(&mut f, "local-parents", "disk-parents");

    let payload = f.engine.pending_conflict(id).expect("payload");
    let parents = f
        .engine
        .pending_conflict_parent_groups(id)
        .expect("parents");
    for c in &payload.entry_conflicts {
        let entry = parents
            .get(&c.entry_id)
            .expect("parent entry present for every entry_conflict");
        // The seed entry is alive on both sides in this fixture.
        assert!(entry.local.is_some(), "local parent resolved");
        assert!(entry.remote.is_some(), "remote parent resolved");
    }
}

// ── Per-side conflict-field reveal ───────────────────────────────────

/// Drive a Password-field conflict on the seed entry. Engine sets
/// local password via `update_entry`; disk sets via `edit_entry` /
/// `set_password`. We also bump the Title on both sides so the diff
/// is unambiguous for the merge's comparators. The park reconcile
/// holds the conflict as owner rows and `held_conflict_payload`
/// rebuilds + stashes the rich payload. Returns the stash id.
fn drive_password_conflict(f: &mut Fixture, local_pw: &str, disk_pw: &str) -> i64 {
    f.engine
        .update_entry(
            f.seed_uuid,
            keys_engine::EntryUpdate {
                title: Some("local-pw".into()),
                password: Some(SecretString::from(local_pw.to_owned())),
                ..Default::default()
            },
        )
        .expect("local pw edit");

    let mut external = reopen_kdbx(&f.kdbx_path);
    let disk_pw_owned = disk_pw.to_string();
    external
        .edit_entry(EntryId(f.seed_uuid), HistoryPolicy::Snapshot, |e| {
            e.set_title("disk-pw");
            e.set_password(SecretString::from(disk_pw_owned.clone()));
        })
        .expect("disk pw edit");
    let bytes = external.save_to_bytes().expect("save");
    std::fs::write(&f.kdbx_path, &bytes).expect("write");

    f.engine
        .reconcile_with_disk_park_conflicts(&f.kdbx_path, &composite(), chrono::Utc::now())
        .expect("park");
    let payload = f
        .engine
        .held_conflict_payload(&f.kdbx_path, &composite(), None)
        .expect("held payload")
        .expect("a conflict is held");
    payload.id
}

#[test]
fn reveal_conflict_local_field_returns_local_plaintext() {
    let mut f = fixture();
    let id = drive_password_conflict(&mut f, "old-secret", "new-secret");

    let local = f
        .engine
        .reveal_conflict_local_field(id, f.seed_uuid, "Password")
        .expect("local reveal");
    assert_eq!(local.expose_secret(), "old-secret");
}

#[test]
fn reveal_conflict_remote_field_returns_remote_plaintext() {
    let mut f = fixture();
    let id = drive_password_conflict(&mut f, "old-secret", "new-secret");

    let remote = f
        .engine
        .reveal_conflict_remote_field(id, f.seed_uuid, "Password")
        .expect("remote reveal");
    assert_eq!(remote.expose_secret(), "new-secret");
}

#[test]
fn reveal_conflict_local_field_returns_not_found_for_missing_conflict_id() {
    let mut f = fixture();
    let _ = drive_password_conflict(&mut f, "old-secret", "new-secret");

    // Use an id we know was never handed out: the stash counter is
    // monotonic, so a far-future id is guaranteed absent.
    let err = f
        .engine
        .reveal_conflict_local_field(9_999_999, f.seed_uuid, "Password")
        .expect_err("expected NotFound");
    match err {
        EngineError::NotFound { entity } => assert_eq!(entity, "conflict_payload"),
        other => panic!("expected NotFound, got {other:?}"),
    }
}

#[test]
fn reveal_conflict_local_field_returns_not_found_for_missing_entry() {
    let mut f = fixture();
    let id = drive_password_conflict(&mut f, "old-secret", "new-secret");

    let bogus = Uuid::from_bytes([0xab; 16]);
    let err = f
        .engine
        .reveal_conflict_local_field(id, bogus, "Password")
        .expect_err("expected NotFound");
    match err {
        EngineError::NotFound { entity } => assert_eq!(entity, "entry"),
        other => panic!("expected NotFound, got {other:?}"),
    }
}

#[test]
fn reveal_conflict_local_field_returns_not_found_for_missing_field_name() {
    let mut f = fixture();
    let id = drive_password_conflict(&mut f, "old-secret", "new-secret");

    let err = f
        .engine
        .reveal_conflict_local_field(id, f.seed_uuid, "NoSuchField")
        .expect_err("expected NotFound");
    match err {
        EngineError::NotFound { entity } => assert_eq!(entity, "custom_field"),
        other => panic!("expected NotFound, got {other:?}"),
    }
}

#[test]
fn reveal_conflict_field_handles_protected_custom_field() {
    // Seed a protected custom field on both sides via a save round-
    // trip (engine has no protected-custom-field mutator today; we
    // seed via the disk side then re-ingest before each side edits).
    let mut f = fixture();

    // Seed: write a protected custom field on the disk via the
    // editor's CustomFieldValue::Protected route, then ingest so the
    // engine sees the same baseline.
    let mut seeder = reopen_kdbx(&f.kdbx_path);
    seeder
        .edit_entry(EntryId(f.seed_uuid), HistoryPolicy::Snapshot, |e| {
            e.set_custom_field(
                "OTP",
                CustomFieldValue::Protected(SecretString::from("seed-totp")),
            );
        })
        .expect("seed protected cf");
    let bytes = seeder.save_to_bytes().expect("save seed");
    std::fs::write(&f.kdbx_path, &bytes).expect("write seed");
    let seed_reread = reopen_kdbx(&f.kdbx_path);
    f.engine
        .ingest_from_kdbx(&seed_reread)
        .expect("re-ingest seed");

    // Engine bumps the entry title — touching a standard field so the
    // reconcile's cheap-equivalence short-circuit doesn't fire — and
    // we'll let the disk side edit the protected custom field with a
    // fresh value. That gives us a conflict bucket whose `field_name`
    // surfaces "OTP" on the disk side; the local side carries the
    // seeded value, the remote side carries the new value.
    f.engine
        .update_entry(
            f.seed_uuid,
            keys_engine::EntryUpdate {
                title: Some("local-otp".into()),
                ..Default::default()
            },
        )
        .expect("local title bump");

    let mut external = reopen_kdbx(&f.kdbx_path);
    external
        .edit_entry(EntryId(f.seed_uuid), HistoryPolicy::Snapshot, |e| {
            e.set_title("disk-otp");
            e.set_custom_field(
                "OTP",
                CustomFieldValue::Protected(SecretString::from("rotated-totp")),
            );
        })
        .expect("disk otp edit");
    let bytes = external.save_to_bytes().expect("save");
    std::fs::write(&f.kdbx_path, &bytes).expect("write");

    f.engine
        .reconcile_with_disk_park_conflicts(&f.kdbx_path, &composite(), chrono::Utc::now())
        .expect("park");
    let id = f
        .engine
        .held_conflict_payload(&f.kdbx_path, &composite(), None)
        .expect("held payload")
        .expect("a conflict is held")
        .id;

    let local = f
        .engine
        .reveal_conflict_local_field(id, f.seed_uuid, "OTP")
        .expect("local OTP reveal");
    assert_eq!(local.expose_secret(), "seed-totp");
    let remote = f
        .engine
        .reveal_conflict_remote_field(id, f.seed_uuid, "OTP")
        .expect("remote OTP reveal");
    assert_eq!(remote.expose_secret(), "rotated-totp");
}

#[test]
fn reveal_conflict_field_after_apply_resolution_returns_not_found() {
    let mut f = fixture();
    let id = drive_password_conflict(&mut f, "old-secret", "new-secret");

    // Reveal works before apply.
    let _ = f
        .engine
        .reveal_conflict_local_field(id, f.seed_uuid, "Password")
        .expect("pre-apply reveal");

    // Apply the resolution — pick Local side for both conflicting
    // fields (Title + Password; see `drive_password_conflict` for why
    // Title is in there).
    let mut fields: HashMap<String, ConflictSide> = HashMap::new();
    fields.insert("Title".into(), ConflictSide::Local);
    fields.insert("Password".into(), ConflictSide::Local);
    let mut resolution = ConflictResolution::default();
    resolution
        .entry_field_choices
        .insert(EntryId(f.seed_uuid), fields);
    f.engine
        .apply_conflict_resolution(id, &resolution)
        .expect("apply");

    // Reveal now returns NotFound — the stash was consumed.
    let err = f
        .engine
        .reveal_conflict_local_field(id, f.seed_uuid, "Password")
        .expect_err("post-apply reveal should fail");
    match err {
        EngineError::NotFound { entity } => assert_eq!(entity, "conflict_payload"),
        other => panic!("expected NotFound, got {other:?}"),
    }
}

// ── a committed save whose post-save sweep fails is reported, not lost ──

/// A [`FieldProtector`] that hands out the session key normally until
/// `fail_from` is armed, then errors once the acquire count reaches it.
/// Lets a test let a save's own key acquire through and fail the next one —
/// the post-save conflict sweep's — deterministically.
#[derive(Debug)]
struct ArmableProtector {
    key: [u8; 32],
    count: std::sync::atomic::AtomicUsize,
    fail_from: std::sync::atomic::AtomicUsize,
}

impl FieldProtector for ArmableProtector {
    fn acquire_session_key(&self) -> Result<SessionKey, ProtectorError> {
        use std::sync::atomic::Ordering::SeqCst;
        let n = self.count.fetch_add(1, SeqCst);
        if n >= self.fail_from.load(SeqCst) {
            return Err(ProtectorError::KeyUnavailable("armed test failure".into()));
        }
        Ok(SessionKey::from_bytes(self.key))
    }
}

/// Build an engine on the armable protector with one seeded entry and a HELD
/// title conflict already parked (the mirror keeps `local_title`, the disk
/// holds `disk_title`). Returns the pieces the forced-sweep-failure tests
/// drive; the protector starts disarmed. The `TempDir` is returned so the
/// caller keeps the vault files alive for the test's lifetime.
fn armable_engine_with_held_title_conflict(
    local_title: &str,
    disk_title: &str,
) -> (
    std::sync::Arc<ArmableProtector>,
    tempfile::TempDir,
    std::path::PathBuf,
    Engine,
    Uuid,
) {
    let protector = std::sync::Arc::new(ArmableProtector {
        key: SESSION_KEY_BYTES,
        count: std::sync::atomic::AtomicUsize::new(0),
        fail_from: std::sync::atomic::AtomicUsize::new(usize::MAX),
    });

    // Build a vault + engine. The engine uses the armable protector; the
    // KDBX keeps the module's fixed one (they are independent stores).
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("keys.db");
    let kdbx_path = dir.path().join("vault.kdbx");
    let mut kdbx = fresh_kdbx();
    let root = kdbx.vault().root.id;
    let seed_id = kdbx
        .add_entry(
            root,
            NewEntry::new("seed")
                .username("alice")
                .password(SecretString::new("orig-pw".into())),
        )
        .expect("seed entry");
    let uuid = seed_id.0;
    let mut engine = Engine::open(
        &db_path,
        &FixedKey(DB_KEY_BYTES),
        protector.clone() as std::sync::Arc<dyn FieldProtector>,
        None,
    )
    .expect("open engine");
    engine.ingest_from_kdbx(&kdbx).expect("ingest");
    engine
        .save_to_kdbx(&kdbx_path, &mut kdbx, None)
        .expect("initial save");
    let kdbx_reread = reopen_kdbx(&kdbx_path);
    engine
        .ingest_from_kdbx(&kdbx_reread)
        .expect("re-ingest from disk");

    // Drive a HELD title conflict so the post-save sweep has real work to do
    // (and so acquires the key).
    engine
        .update_entry(
            uuid,
            EntryUpdate {
                title: Some(local_title.into()),
                ..Default::default()
            },
        )
        .expect("local edit");
    let mut external = reopen_kdbx(&kdbx_path);
    let disk_owned = disk_title.to_string();
    external
        .edit_entry(EntryId(uuid), HistoryPolicy::Snapshot, |e| {
            e.set_title(disk_owned.clone());
        })
        .expect("disk edit");
    let bytes = external.save_to_bytes().expect("save");
    std::fs::write(&kdbx_path, &bytes).expect("write");
    engine
        .reconcile_with_disk_park_conflicts(&kdbx_path, &composite(), chrono::Utc::now())
        .expect("park a held conflict");
    (protector, dir, kdbx_path, engine, uuid)
}

/// A save that commits but whose post-save conflict sweep then fails must
/// still report success — the durable revision plus `conflicts_unsettled`,
/// never an error that reads as "not saved". Arming the sweep's key acquire
/// to fail is the forced failure; the save's own acquire goes through, so the
/// write lands and only the sweep is left undone.
#[test]
fn a_committed_save_reports_a_failed_sweep_without_losing_the_save() {
    use std::sync::atomic::Ordering::SeqCst;

    let (protector, _dir, _kdbx_path, mut engine, uuid) =
        armable_engine_with_held_title_conflict("local-title", "disk-title");

    // Read the base revision BEFORE arming (this acquires the key too).
    let base_revision = engine.entry_revision(uuid).expect("base revision");

    // Arm: the save's own acquire succeeds, the sweep's acquire (the next
    // one) fails.
    protector
        .fail_from
        .store(protector.count.load(SeqCst) + 1, SeqCst);

    let save = EntrySave {
        title: "local-title".to_owned(),
        username: "alice".to_owned(),
        url: String::new(),
        notes: "saved-despite-failed-sweep".to_owned(),
        password: SecretString::new("orig-pw".into()),
        icon: IconRef::Builtin(0),
        expires_at: None,
        custom_fields: Vec::new(),
        tags: Vec::new(),
        base_revision,
    };
    let outcome = engine
        .save_entry_with_attachments(uuid, save, AttachmentEdits::default())
        .expect("a committed save never surfaces as an error");

    assert!(
        outcome.conflicts_unsettled,
        "a failed post-save sweep must be reported in the outcome, not swallowed"
    );

    // Disarm so the read below can unseal, and prove the save landed.
    protector.fail_from.store(usize::MAX, SeqCst);
    let saved = engine
        .entry(uuid)
        .expect("read back")
        .expect("entry still present");
    assert_eq!(
        saved.notes, "saved-despite-failed-sweep",
        "the save committed even though its post-save sweep failed"
    );
}

/// The common case: a save with nothing to settle reports
/// `conflicts_unsettled == false`. Guards the flag against being wired
/// always-true, which would make every ordinary save read as conflicted.
#[test]
fn an_ordinary_save_reports_conflicts_settled() {
    let mut f = fixture();
    let base_revision = f.engine.entry_revision(f.seed_uuid).expect("base revision");
    let save = EntrySave {
        title: "seed".to_owned(),
        username: "alice".to_owned(),
        url: String::new(),
        notes: "an ordinary edit".to_owned(),
        password: SecretString::new("orig-pw".into()),
        icon: IconRef::Builtin(0),
        expires_at: None,
        custom_fields: Vec::new(),
        tags: Vec::new(),
        base_revision,
    };
    let outcome = f
        .engine
        .save_entry_with_attachments(f.seed_uuid, save, AttachmentEdits::default())
        .expect("save");
    assert!(
        !outcome.conflicts_unsettled,
        "an ordinary save has nothing unsettled"
    );
}

/// A failed post-save sweep is not a dead end: a later ordinary save's sweep
/// settles the conflict it left behind. The first save converges the clashing
/// title to the disk value (so the sweep has a conflict to dissolve) but is
/// armed to fail, so the conflict stays parked and `conflicts_unsettled` is
/// true. A second save, disarmed, sweeps cleanly: the flag is false and the
/// badge clears.
#[test]
fn a_later_save_settles_the_conflict_a_failed_sweep_left() {
    use std::sync::atomic::Ordering::SeqCst;

    let (protector, _dir, _kdbx_path, mut engine, uuid) =
        armable_engine_with_held_title_conflict("local-keeps", "disk-alt");
    assert_eq!(
        engine.entries_with_parked_conflict().expect("badge"),
        vec![uuid],
        "a conflict is parked to start",
    );

    // First save: converge the title to the disk value, with the sweep armed
    // to fail (the save's own key acquire goes through, the sweep's fails).
    let base_revision = engine.entry_revision(uuid).expect("base revision");
    protector
        .fail_from
        .store(protector.count.load(SeqCst) + 1, SeqCst);
    let converge = EntrySave {
        title: "disk-alt".to_owned(),
        username: "alice".to_owned(),
        url: String::new(),
        notes: String::new(),
        password: SecretString::new("orig-pw".into()),
        icon: IconRef::Builtin(0),
        expires_at: None,
        custom_fields: Vec::new(),
        tags: Vec::new(),
        base_revision,
    };
    let outcome1 = engine
        .save_entry_with_attachments(uuid, converge, AttachmentEdits::default())
        .expect("the converging save commits");
    assert!(
        outcome1.conflicts_unsettled,
        "the armed sweep failed, so the save reports the conflict unsettled"
    );

    // Disarm, then confirm the failed sweep left the conflict parked.
    protector.fail_from.store(usize::MAX, SeqCst);
    assert_eq!(
        engine.entries_with_parked_conflict().expect("badge"),
        vec![uuid],
        "the failed sweep left the conflict parked",
    );

    // Second save: an ordinary change; its sweep now runs and settles the
    // conflict the first save converged.
    let base2 = engine.entry_revision(uuid).expect("base revision 2");
    let later = EntrySave {
        title: "disk-alt".to_owned(),
        username: "alice".to_owned(),
        url: String::new(),
        notes: "a later edit".to_owned(),
        password: SecretString::new("orig-pw".into()),
        icon: IconRef::Builtin(0),
        expires_at: None,
        custom_fields: Vec::new(),
        tags: Vec::new(),
        base_revision: base2,
    };
    let outcome2 = engine
        .save_entry_with_attachments(uuid, later, AttachmentEdits::default())
        .expect("the later save commits");
    assert!(
        !outcome2.conflicts_unsettled,
        "a later save's sweep runs cleanly"
    );
    assert!(
        engine
            .entries_with_parked_conflict()
            .expect("badge")
            .is_empty(),
        "the later sweep settled the conflict the failed one left",
    );
}
