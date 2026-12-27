//! A held conflict's settle, and a resolution of it, while another engine
//! writes the same mirror on its own connection.
//!
//! The settle projects the vault, decides from the owners' conflict rows,
//! then lands an adopted merge. These tests put the other engine's write in
//! that window: a field protector that runs an action on a chosen session
//! key request, the one point a test sees inside an engine call. The engine
//! asks for the key at fixed points, so the timing is exact.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use crate::{
    AttachmentEdits, ConflictPayload, ConflictResolution, ConflictSide, DbKey, Engine, EntrySave,
    EntryUpdate, IconRef, KdfCeiling, KdfCost, KeyProvider, KeyProviderError,
};
use keepass_core::CompositeKey;
use keepass_core::format::KdfParams;
use keepass_core::kdbx::{Kdbx, Unlocked};
use keepass_core::model::{EntryId, Group, HistoryPolicy, NewEntry, Vault};
use keepass_core::protector::{FieldProtector, ProtectorError, SessionKey};
use secrecy::SecretString;
use uuid::Uuid;

const SESSION_KEY_BYTES: [u8; 32] = [0x9c; 32];
const DB_KEY_BYTES: [u8; 32] = [0x42; 32];
const PASSWORD: &[u8] = b"pw";

/// Session-key requests an `update_entry` of an entry with parked rows
/// makes before its settle lands: the edit's own, the settle's projection,
/// and the settle's own. The landing's is the next one.
const UPDATE_REQUESTS_BEFORE_LANDING: usize = 3;
/// Session-key requests resolver-open makes before its settle lands: the
/// projection's and its own. The landing's is the next one.
const RESOLVER_OPEN_REQUESTS_BEFORE_LANDING: usize = 2;
/// Session-key requests the sweep before a merge makes before it lands a held
/// version: the projection's and its own. The landing's is the next one.
const SWEEP_REQUESTS_BEFORE_LANDING: usize = 2;
/// Session-key requests between an abandoned settle's landing and its
/// retry's: the re-projection the abandoned settle takes.
const REQUESTS_BEFORE_RETRY_LANDING: usize = 1;

#[derive(Debug)]
struct FixedKey;

impl KeyProvider for FixedKey {
    fn acquire_db_key(&self) -> Result<DbKey, KeyProviderError> {
        Ok(DbKey::from_bytes(DB_KEY_BYTES))
    }
}

#[derive(Debug)]
struct FixedProtector;

impl FieldProtector for FixedProtector {
    fn acquire_session_key(&self) -> Result<SessionKey, ProtectorError> {
        Ok(SessionKey::from_bytes(SESSION_KEY_BYTES))
    }
}

type Action = Box<dyn FnOnce() + Send>;

/// [`FixedProtector`] that runs an armed action on a chosen request.
#[derive(Default)]
struct HookedProtector {
    /// The action and how many requests to let pass before running it.
    armed: Mutex<Option<(usize, Action)>>,
    /// Every session-key request, counted. A merge's loop asks once per
    /// projection and once per `ingest_peer`, so the count tells a retry
    /// (more than one pass) from a single pass.
    calls: AtomicUsize,
}

impl std::fmt::Debug for HookedProtector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("HookedProtector")
    }
}

impl HookedProtector {
    /// Run `action` on the request after the next `skip` requests. There is
    /// one slot: arming over a pending action would drop it unrun, and the
    /// test would pass without testing what it was for.
    fn arm(&self, skip: usize, action: impl FnOnce() + Send + 'static) {
        let mut armed = self.armed.lock().unwrap();
        assert!(armed.is_none(), "an action is already armed and hasn't run");
        *armed = Some((skip, Box::new(action)));
    }

    fn fired(&self) -> bool {
        self.armed.lock().unwrap().is_none()
    }

    /// Total session-key requests so far.
    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }

    /// Drop any still-armed action — breaks the `Arc` cycle a self-re-arming
    /// action makes (the action holds an `Arc` back to this protector), so a
    /// test that leaves one armed doesn't leak it.
    fn disarm(&self) {
        *self.armed.lock().unwrap() = None;
    }
}

impl FieldProtector for HookedProtector {
    fn acquire_session_key(&self) -> Result<SessionKey, ProtectorError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let due = {
            let mut armed = self.armed.lock().unwrap();
            match armed.as_mut() {
                Some((0, _)) => armed.take().map(|(_, action)| action),
                Some((skip, _)) => {
                    *skip -= 1;
                    None
                }
                None => None,
            }
        };
        // Unlocked first: the action opens an engine of its own.
        if let Some(action) = due {
            action();
        }
        Ok(SessionKey::from_bytes(SESSION_KEY_BYTES))
    }
}

fn composite() -> CompositeKey {
    CompositeKey::from_password(PASSWORD)
}

fn plain() -> Arc<dyn FieldProtector> {
    Arc::new(FixedProtector)
}

fn reopen_kdbx(path: &std::path::Path) -> Kdbx<Unlocked> {
    Kdbx::open(path)
        .expect("open kdbx")
        .read_header()
        .expect("read header")
        .unlock_with_protector(&composite(), Some(plain()))
        .expect("unlock kdbx")
}

struct Fixture {
    _dir: tempfile::TempDir,
    db_path: std::path::PathBuf,
    kdbx_path: std::path::PathBuf,
    engine: Engine,
    hook: Arc<HookedProtector>,
    seed: Uuid,
    other: Uuid,
}

/// An engine over a saved vault holding `seed` (username `alice`) and an
/// unrelated `other`.
fn fixture() -> Fixture {
    let dir = tempfile::tempdir().expect("tempdir");
    let db_path = dir.path().join("keys.db");
    let kdbx_path = dir.path().join("vault.kdbx");
    let mut kdbx =
        Kdbx::create_empty_v4_with_protector(&composite(), "test", Some(plain())).expect("create");
    let root = kdbx.vault().root.id;
    let seed = kdbx
        .add_entry(
            root,
            NewEntry::new("seed")
                .username("alice")
                .password(SecretString::new("pw0".into())),
        )
        .expect("seed")
        .0;
    let other = kdbx
        .add_entry(root, NewEntry::new("other"))
        .expect("other")
        .0;
    let hook = Arc::new(HookedProtector::default());
    let mut engine = Engine::open(&db_path, &FixedKey, hook.clone(), None).expect("open");
    engine.ingest_from_kdbx(&kdbx).expect("ingest");
    engine
        .save_to_kdbx(&kdbx_path, &mut kdbx, None)
        .expect("save");
    engine
        .ingest_from_kdbx(&reopen_kdbx(&kdbx_path))
        .expect("re-ingest");
    Fixture {
        _dir: dir,
        db_path,
        kdbx_path,
        engine,
        hook,
        seed,
        other,
    }
}

/// A new vault file whose settle fails AFTER the durable write surfaces the
/// typed `SaveWrittenNotRecorded`, not a bare error: the file's bytes are on
/// disk, so the caller must keep it rather than treat the save as failed.
///
/// The fault is a trigger armed from the pre-settle interpose — after
/// `record_after_write` has already run clean — so it lands precisely on the
/// new-file settle tail (`settle_new_file`), the step that used to escape the
/// written-not-recorded wrap and reach a client as `Internal`.
#[test]
fn a_new_vault_file_whose_settle_fails_is_written_not_recorded() {
    let mut f = fixture();
    let new_path = f.kdbx_path.with_file_name("new-vault.kdbx");
    let mut envelope = new_envelope(&f);

    let db_path = f.db_path.clone();
    crate::save::arm_pre_settle_interpose(move || {
        let conn = keyed_conn(&db_path);
        conn.execute_batch(
            "CREATE TRIGGER fail_settle BEFORE INSERT ON setting \
             WHEN NEW.key = 'kdbx_state_signature_mtime_ms' \
             BEGIN SELECT RAISE(ABORT, 'injected settle fault'); END;",
        )
        .expect("install the settle-fault trigger");
    });

    let err = crate::save::save_new(
        &mut f.engine,
        &new_path,
        &mut envelope,
        crate::save::NewFileRole::VaultFile,
        None,
    )
    .expect_err("a settle fault after the write surfaces an error");
    assert!(
        matches!(err, crate::EngineError::SaveWrittenNotRecorded(_)),
        "a new-file settle-tail failure must be typed written-not-recorded, got {err:?}",
    );
    assert!(
        new_path.exists(),
        "the new vault file's bytes landed despite the settle fault",
    );
}

/// An envelope for a new file of the fixture's vault.
fn new_envelope(f: &Fixture) -> crate::save::NewEnvelope {
    f.engine
        .new_envelope_settings()
        .expect("settings")
        .mint(&composite())
        .expect("envelope")
}

/// A peer's replica of the saved vault, with `seed` retitled and given
/// another username.
fn peer(f: &Fixture, title: &str, username: &str) -> Vault {
    let mut kdbx = reopen_kdbx(&f.kdbx_path);
    let (title, username) = (title.to_owned(), username.to_owned());
    kdbx.edit_entry(EntryId(f.seed), HistoryPolicy::Snapshot, |e| {
        e.set_title(title);
        e.set_username(username);
    })
    .expect("peer edit");
    kdbx.vault_with_unwrapped_protected().expect("unwrap")
}

/// A second engine on the fixture's mirror, as another process sharing it
/// would open one.
fn sidecar(db_path: &std::path::Path) -> Engine {
    Engine::open(db_path, &FixedKey, plain(), None).expect("open a second engine")
}

/// An action editing `other`'s notes through a second engine on the mirror:
/// a vault write, so it moves `mutation_seq` (if `notes` differ from what
/// `other` already has: a no-op edit writes nothing).
fn edit_other(db_path: std::path::PathBuf, other: Uuid, notes: &'static str) -> impl FnOnce() {
    move || {
        sidecar(&db_path)
            .update_entry(
                other,
                EntryUpdate {
                    notes: Some(notes.into()),
                    ..Default::default()
                },
            )
            .expect("write through the second engine");
    }
}

/// An action moving the mirror (see [`edit_other`]) at the landing it is
/// armed for, and again at the landing of the settle's one retry.
fn move_twice(f: &Fixture) -> impl FnOnce() + Send + 'static {
    let (hook, db_path, other) = (f.hook.clone(), f.db_path.clone(), f.other);
    move || {
        edit_other(db_path.clone(), other, "moved at the landing")();
        hook.arm(
            REQUESTS_BEFORE_RETRY_LANDING,
            edit_other(db_path, other, "moved at the retry's landing"),
        );
    }
}

/// A converged local with owner a's row dissolved but still parked: a's
/// adoption of its title was abandoned because the mirror moved.
fn dissolved_but_parked() -> Fixture {
    let mut f = fixture();
    set_username(&mut f, "u-local");
    f.engine
        .ingest_peer("a", &peer(&f, "seed-a", "u-a"))
        .expect("ingest a");
    f.hook.arm(
        UPDATE_REQUESTS_BEFORE_LANDING,
        edit_other(f.db_path.clone(), f.other, "meanwhile"),
    );
    set_username(&mut f, "u-a");
    assert!(f.hook.fired(), "the second engine never wrote");
    assert_eq!(
        f.engine.conflict_owners(f.seed).unwrap(),
        vec!["a".to_owned()]
    );
    f
}

fn set_username(f: &mut Fixture, username: &str) {
    f.engine
        .update_entry(
            f.seed,
            EntryUpdate {
                username: Some(username.into()),
                ..Default::default()
            },
        )
        .expect("local edit");
}

/// The choice of `side` for every field `payload` asks about.
fn choosing(payload: &ConflictPayload, side: ConflictSide) -> ConflictResolution {
    let mut resolution = ConflictResolution::default();
    for conflict in &payload.entry_conflicts {
        resolution.entry_field_choices.insert(
            conflict.entry_id,
            conflict
                .field_deltas
                .iter()
                .map(|d| (d.key.clone(), side))
                .collect(),
        );
    }
    resolution
}

fn seed_title(f: &Fixture) -> String {
    f.engine
        .entry(f.seed)
        .expect("entry")
        .expect("present")
        .title
}

/// A settle consumes the conflict row it merged, as it read it. Another
/// engine re-parking the peer's newer version of that row in the window
/// moves no `mutation_seq` (only vault tables do), so the landing goes
/// ahead; the newer row must survive it, since the landed merge never saw
/// it.
#[test]
fn a_settle_keeps_a_row_re_parked_while_it_lands() {
    let mut f = fixture();
    set_username(&mut f, "u-local");
    let first = peer(&f, "seed-peer", "u-peer");
    f.engine.ingest_peer("peer", &first).expect("ingest peer");
    assert_eq!(
        f.engine.entries_with_parked_conflict().unwrap(),
        vec![f.seed]
    );

    // Local converges on the peer's username, so the row dissolves and its
    // title is adopted; as the adoption lands, the peer's next version
    // (another username: a fresh clash) is parked through a second engine.
    let newer = peer(&f, "seed-peer-2", "u-peer-2");
    let db_path = f.db_path.clone();
    f.hook.arm(UPDATE_REQUESTS_BEFORE_LANDING, move || {
        sidecar(&db_path)
            .ingest_peer("peer", &newer)
            .expect("park the newer version");
    });
    set_username(&mut f, "u-peer");
    assert!(f.hook.fired(), "the second engine never wrote");

    assert_eq!(
        seed_title(&f),
        "seed-peer",
        "the adoption didn't land, so the row guard went untested"
    );
    assert_eq!(
        f.engine.entries_with_parked_conflict().unwrap(),
        vec![f.seed],
        "the newer row was dropped with the one the settle consumed"
    );
    assert!(
        f.engine
            .held_conflict_payload(&f.kdbx_path, &composite(), Some(f.seed))
            .expect("held payload")
            .is_some(),
        "the newer row's clash is still there to resolve"
    );
}

/// When a settle is abandoned because the mirror moved, its dissolved row
/// stays parked, and its owner can sort ahead of one that still clashes.
/// Resolver-open must surface the clashing owner, not give up on the entry
/// at the first owner it finds clean.
#[test]
fn resolver_open_surfaces_a_live_owner_behind_a_dissolved_one() {
    let mut f = fixture();
    set_username(&mut f, "u-local");
    f.engine
        .ingest_peer("a", &peer(&f, "seed-a", "u-a"))
        .expect("ingest a");
    f.engine
        .ingest_peer("b", &peer(&f, "seed", "u-b"))
        .expect("ingest b");

    // Local converges on a's username, dissolving a's row; a write through
    // a second engine during each settle leaves it parked.
    f.hook.arm(
        UPDATE_REQUESTS_BEFORE_LANDING,
        edit_other(f.db_path.clone(), f.other, "meanwhile 1"),
    );
    set_username(&mut f, "u-a");
    assert!(f.hook.fired(), "the second engine never wrote");

    f.hook
        .arm(RESOLVER_OPEN_REQUESTS_BEFORE_LANDING, move_twice(&f));
    let payload = f
        .engine
        .held_conflict_payload(&f.kdbx_path, &composite(), Some(f.seed))
        .expect("held payload");
    assert!(f.hook.fired(), "the second engine never wrote");
    assert_eq!(
        seed_title(&f),
        "seed",
        "a's adoption landed, so no dissolved row was left parked ahead of b"
    );
    let payload = payload.expect("b still clashes with local, so the resolver shows it");

    // Resolving b's clash consumes b's row only. a's row still carries a
    // title local lacks, so dropping it with b's would lose that change.
    let resolution = choosing(&payload, ConflictSide::Local);
    f.engine
        .apply_conflict_resolution(payload.id, &resolution)
        .expect("resolve b");
    assert_eq!(
        f.engine.conflict_owners(f.seed).expect("owners"),
        vec!["a".to_owned()],
        "resolving b's clash dropped a's unmerged row"
    );

    // With nothing writing meanwhile, the next settle lands a's change.
    assert!(
        f.engine
            .held_conflict_payload(&f.kdbx_path, &composite(), Some(f.seed))
            .expect("held payload")
            .is_none()
    );
    assert_eq!(seed_title(&f), "seed-a", "a's title was never adopted");
    assert_eq!(
        f.engine.conflict_owners(f.seed).expect("owners"),
        Vec::<String>::new()
    );
}

/// A settle decides on one projection which rows to drop as dissolved and
/// which to land. A peer's newer version of a row it judged dissolved,
/// re-parked while it lands, was never judged: it must survive.
#[test]
fn a_settle_keeps_a_re_parked_row_it_judged_dissolved() {
    let mut f = fixture();
    set_username(&mut f, "u-local");
    // Converging on "u-shared" dissolves both rows: a's carries nothing
    // else, so it is dropped; b's carries a title, so it is landed.
    f.engine
        .ingest_peer("a", &peer(&f, "seed", "u-shared"))
        .expect("ingest a");
    f.engine
        .ingest_peer("b", &peer(&f, "seed-b", "u-shared"))
        .expect("ingest b");

    // a's next version (a fresh clash) is parked through a second engine
    // as the landing starts. Parked directly: a peer ingest there would
    // also settle b itself, moving the mirror under this settle.
    let newer = peer(&f, "seed", "u-a-2");
    let (db_path, seed) = (f.db_path.clone(), f.seed);
    f.hook.arm(UPDATE_REQUESTS_BEFORE_LANDING, move || {
        let sidecar = sidecar(&db_path);
        let entry = crate::util::tree::find_entry(&newer.root, EntryId(seed))
            .expect("peer entry")
            .clone();
        crate::conflict_rows::drop_conflict_rows_for_owner(sidecar.conn(), "a", seed)
            .expect("unpark a");
        crate::conflict_rows::write_peer_entry(
            sidecar.conn(),
            "a",
            &entry,
            &SessionKey::from_bytes(SESSION_KEY_BYTES),
            &[],
        )
        .expect("re-park a");
    });
    set_username(&mut f, "u-shared");
    assert!(f.hook.fired(), "the second engine never wrote");

    assert_eq!(
        seed_title(&f),
        "seed-b",
        "b's change didn't land, so the drop as read went untested"
    );
    assert_eq!(
        f.engine.conflict_owners(f.seed).expect("owners"),
        vec!["a".to_owned()],
        "a's newer row was dropped as the dissolved one it replaced"
    );
}

/// A settle whose landing finds the mirror moved applies none of its
/// decision: the rows it judged dissolved against the stale projection are
/// not dropped either.
#[test]
fn a_settle_drops_nothing_once_the_mirror_moves() {
    let mut f = fixture();
    set_username(&mut f, "u-local");
    f.engine
        .ingest_peer("a", &peer(&f, "seed", "u-shared"))
        .expect("ingest a");
    f.engine
        .ingest_peer("b", &peer(&f, "seed-b", "u-shared"))
        .expect("ingest b");

    f.hook.arm(
        UPDATE_REQUESTS_BEFORE_LANDING,
        edit_other(f.db_path.clone(), f.other, "meanwhile"),
    );
    set_username(&mut f, "u-shared");
    assert!(f.hook.fired(), "the second engine never wrote");

    assert_eq!(
        seed_title(&f),
        "seed",
        "b's change landed over a moved mirror"
    );
    assert_eq!(
        f.engine.conflict_owners(f.seed).expect("owners"),
        vec!["a".to_owned(), "b".to_owned()],
        "a row judged on a stale projection was dropped"
    );
}

/// An abandoned settle sets `conflicts_unsettled` on the save that triggered
/// it. Two owners park the same value, so a save that converges local onto
/// that value dissolves both; but a second connection moves the mirror as the
/// settle lands, so it abandons. The save still commits — and reports, through
/// the only mutation that carries the flag, that the sweep did not finish.
/// (Without the flag being wired, the save would silently claim the conflict
/// settled.)
#[test]
fn an_abandoned_settle_reports_conflicts_unsettled() {
    let mut f = fixture();
    set_username(&mut f, "u-local");
    f.engine
        .ingest_peer("a", &peer(&f, "seed", "u-shared"))
        .expect("ingest a");
    f.engine
        .ingest_peer("b", &peer(&f, "seed-b", "u-shared"))
        .expect("ingest b");

    // Converge onto the shared username through the atomic save path — the
    // only mutation that returns `conflicts_unsettled` — rebuilding the seed's
    // other fields exactly as they stand so only the username changes, as
    // `set_username` would. A second engine moves the mirror as the dissolve
    // lands, abandoning the settle.
    f.hook.arm(
        UPDATE_REQUESTS_BEFORE_LANDING,
        edit_other(f.db_path.clone(), f.other, "meanwhile"),
    );
    let base = f.engine.entry_revision(f.seed).expect("revision");
    let outcome = f
        .engine
        .save_entry_with_attachments(
            f.seed,
            EntrySave {
                title: "seed".to_owned(),
                username: "u-shared".to_owned(),
                url: String::new(),
                notes: String::new(),
                password: SecretString::from("pw0".to_owned()),
                icon: IconRef::Builtin(0),
                expires_at: None,
                custom_fields: Vec::new(),
                tags: Vec::new(),
                base_revision: base,
            },
            AttachmentEdits::default(),
        )
        .expect("the save commits even when its sweep can't finish");
    assert!(f.hook.fired(), "the second engine never wrote");

    assert!(
        outcome.conflicts_unsettled,
        "an abandoned settle must report that the sweep did not finish"
    );
    // The save committed, and the settle abandoned its landing, so the rows it
    // would have dissolved stay parked for a later pass.
    assert!(
        !f.engine
            .entries_with_parked_conflict()
            .expect("parked")
            .is_empty(),
        "the abandoned settle left the conflict parked"
    );
}

/// A post-commit conflict sweep that genuinely FAILS (not merely abandons) on a
/// non-atomic mutation is swallowed: the edit still commits, and the conflict
/// stays held for a later settle rather than the saved edit looking failed and
/// a client discarding its own copy. (The atomic save reports the same outcome
/// through `conflicts_unsettled` instead; this covers the entry/group paths,
/// which can't carry a flag.)
#[test]
fn a_failed_post_commit_sweep_is_swallowed_and_leaves_the_conflict_settleable() {
    let mut f = fixture();
    set_username(&mut f, "u-local");
    // A peer parks a username-only conflict (local "u-local" vs peer "u-shared";
    // same title, so converging the username dissolves it entirely).
    f.engine
        .ingest_peer("a", &peer(&f, "seed", "u-shared"))
        .expect("ingest a");
    assert_eq!(
        f.engine.conflict_owners(f.seed).expect("owners"),
        vec!["a".to_owned()],
        "setup: the peer's differing username is parked",
    );

    // Converging local onto the shared value would dissolve the conflict in the
    // post-commit sweep — but force that sweep to fail. `set_username` goes
    // through `update_entry`, whose sweep is now best-effort; its `.expect`
    // would fire if the mutation returned Err instead of swallowing.
    crate::reconcile::arm_sweep_failure();
    set_username(&mut f, "u-shared");

    // The edit committed despite the failed sweep.
    assert_eq!(
        f.engine
            .entry(f.seed)
            .expect("read")
            .expect("present")
            .username,
        "u-shared",
        "the edit is saved even though its sweep failed",
    );
    // The conflict is still held — the failed sweep dissolved nothing, so it
    // wasn't silently dropped.
    assert_eq!(
        f.engine.conflict_owners(f.seed).expect("owners"),
        vec!["a".to_owned()],
        "a swallowed sweep failure must leave the conflict held, not lost",
    );

    // And it can still be settled: a clean sweep now dissolves it (the injection
    // armed only the one failed sweep, so this run is not injected).
    let abandoned = crate::reconcile::reconcile_conflict_rows(&mut f.engine, f.seed)
        .expect("a later sweep runs cleanly");
    assert!(
        !abandoned,
        "the later settle finished rather than abandoning"
    );
    assert!(
        f.engine
            .entries_with_parked_conflict()
            .expect("parked")
            .is_empty(),
        "the held conflict settled on the later pass",
    );
}

/// The username put back to what it was before `a`'s version was held,
/// though the sweep that would have settled that failed, and the copy `a`
/// sends again.
fn put_back_but_unsettled() -> (Fixture, Vault) {
    let mut f = fixture();
    let copy = peer(&f, "seed", "u-a");
    set_username(&mut f, "u-local");
    f.engine.ingest_peer("a", &copy).expect("ingest a");
    crate::reconcile::arm_sweep_failure();
    set_username(&mut f, "alice");
    assert_eq!(
        f.engine.conflict_owners(f.seed).expect("owners"),
        vec!["a".to_owned()],
        "setup: the sweep left the version held"
    );
    (f, copy)
}

fn assert_the_value_put_back_stands(f: &Fixture) {
    let entry = f.engine.entry(f.seed).expect("read").expect("present");
    assert_eq!(entry.username, "alice", "the value put back was replaced");
    assert!(
        f.engine
            .entries_with_parked_conflict()
            .expect("parked")
            .is_empty(),
        "putting it back settled the conflict"
    );
}

/// A merge settles what an edit's own sweep didn't, before it merges: to it,
/// a value put back looks never changed.
#[test]
fn a_value_put_back_stands_though_its_sweep_failed() {
    let (mut f, copy) = put_back_but_unsettled();
    let outcome = f.engine.ingest_peer("a", &copy).expect("a's next copy");
    assert_the_value_put_back_stands(&f);
    assert_eq!(outcome.landed_from_held, vec![f.seed], "reported as landed");
}

/// Hold a version of `entry` that can't be read, from an owner whose id sorts
/// after `a`.
fn hold_an_unreadable_version(f: &Fixture, entry: Uuid) {
    keyed_conn(&f.db_path)
        .execute(
            "INSERT INTO conflict_entry (owner, entry_uuid, entry_json) VALUES ('z', ?1, '{}')",
            [entry.to_string()],
        )
        .expect("hold it");
}

/// A held version that can't be read stops neither the merge nor the settling
/// of the rest, and doesn't hide that the mirror moved under that. (Entries
/// are settled in the order of their ids, so the one that fails has to come
/// first.)
#[test]
fn a_held_version_that_cant_be_read_stops_nothing_else() {
    for mirror_moves in [false, true] {
        let (mut f, copy) = std::iter::repeat_with(put_back_but_unsettled)
            .find(|(f, _)| f.other.to_string() < f.seed.to_string())
            .expect("one of any number");
        hold_an_unreadable_version(&f, f.other);
        if mirror_moves {
            f.hook.arm(
                SWEEP_REQUESTS_BEFORE_LANDING,
                edit_other(f.db_path.clone(), f.other, "meanwhile"),
            );
        }
        let outcome = f.engine.ingest_peer("a", &copy).expect("a's next copy");
        assert!(f.hook.fired(), "the second engine never wrote");
        assert_eq!(outcome.landed_from_held, vec![f.seed]);
        let entry = f.engine.entry(f.seed).expect("read").expect("present");
        assert_eq!(entry.username, "alice", "the value put back was replaced");
        assert_eq!(
            f.engine.entries_with_parked_conflict().expect("parked"),
            vec![f.other],
            "it stays held"
        );
    }
}

/// One owner's version landed is reported, though another's of the same entry
/// then can't be read.
#[test]
fn a_landing_is_reported_though_the_entry_then_fails_to_settle() {
    let (mut f, copy) = put_back_but_unsettled();
    hold_an_unreadable_version(&f, f.seed);
    let outcome = f.engine.ingest_peer("a", &copy).expect("a's next copy");
    assert_eq!(outcome.landed_from_held, vec![f.seed]);
    assert_eq!(
        f.engine.conflict_owners(f.seed).expect("owners"),
        vec!["z".to_owned()]
    );
}

/// Nor does it merge while that is still to settle because the mirror moved.
#[test]
fn a_value_put_back_stands_though_the_mirror_moves_as_a_merge_settles_it() {
    let (mut f, copy) = put_back_but_unsettled();
    f.hook.arm(
        SWEEP_REQUESTS_BEFORE_LANDING,
        edit_other(f.db_path.clone(), f.other, "meanwhile"),
    );
    f.engine.ingest_peer("a", &copy).expect("a's next copy");
    assert!(f.hook.fired(), "the second engine never wrote");
    assert_the_value_put_back_stands(&f);
}

/// Resolver open retries a settle the mirror's moving abandoned, so `None`
/// still means nothing is left: the dissolved row is settled, not left
/// parked behind a resolver that has nothing to show.
#[test]
fn resolver_open_retries_a_settle_the_mirror_moved() {
    let mut f = dissolved_but_parked();
    f.hook.arm(
        RESOLVER_OPEN_REQUESTS_BEFORE_LANDING,
        edit_other(f.db_path.clone(), f.other, "meanwhile again"),
    );
    let payload = f
        .engine
        .held_conflict_payload(&f.kdbx_path, &composite(), Some(f.seed))
        .expect("held payload");
    assert!(f.hook.fired(), "the second engine never wrote");
    assert!(payload.is_none(), "nothing clashes");
    assert_eq!(seed_title(&f), "seed-a", "the retry didn't land a's change");
    assert!(
        f.engine.entries_with_parked_conflict().unwrap().is_empty(),
        "resolver open reported nothing to resolve over a row still parked"
    );
}

/// If the mirror moves again during the retry, resolver open fails, to be
/// opened again, rather than report nothing to resolve over a parked row.
#[test]
fn resolver_open_fails_rather_than_report_nothing_over_a_parked_row() {
    let mut f = dissolved_but_parked();
    f.hook
        .arm(RESOLVER_OPEN_REQUESTS_BEFORE_LANDING, move_twice(&f));
    let opened = f
        .engine
        .held_conflict_payload(&f.kdbx_path, &composite(), Some(f.seed));
    assert!(f.hook.fired(), "the second engine never wrote twice");
    assert!(
        matches!(opened, Err(crate::EngineError::ResolutionMismatch { .. })),
        "{opened:?}"
    );
    assert_eq!(
        f.engine.conflict_owners(f.seed).unwrap(),
        vec!["a".to_owned()]
    );

    // Opened again with nothing writing meanwhile, it settles the row.
    assert!(
        f.engine
            .held_conflict_payload(&f.kdbx_path, &composite(), Some(f.seed))
            .expect("held payload")
            .is_none()
    );
    assert_eq!(seed_title(&f), "seed-a");
    assert_eq!(
        f.engine.entries_with_parked_conflict().unwrap(),
        Vec::<uuid::Uuid>::new()
    );
}

/// Owners that park the same peer value (peers that synced each other)
/// present one clash: a resolution answers it for all of them. An owner
/// parking a different value has a clash of its own, which stays.
#[test]
fn a_resolution_answers_every_owner_parking_the_same_value() {
    let mut f = fixture();
    set_username(&mut f, "u-local");
    let shared = peer(&f, "seed", "u-peer");
    for owner in ["b", "c"] {
        f.engine.ingest_peer(owner, &shared).expect("ingest");
    }
    f.engine
        .ingest_peer("d", &peer(&f, "seed", "u-other"))
        .expect("ingest d");

    let payload = f
        .engine
        .held_conflict_payload(&f.kdbx_path, &composite(), Some(f.seed))
        .expect("held payload")
        .expect("a clash to resolve");
    let resolution = choosing(&payload, ConflictSide::Local);
    f.engine
        .apply_conflict_resolution(payload.id, &resolution)
        .expect("resolve");
    assert_eq!(
        f.engine.conflict_owners(f.seed).expect("owners"),
        vec!["d".to_owned()],
        "the choice answered b and c alike, and nothing else"
    );
}

// --- A choice applied after the vault moved under the resolver ---

/// The clash on `seed`'s username, open in a resolver: `u-local` here,
/// `u-peer` held from `peer`.
fn open_clash(f: &mut Fixture) -> ConflictPayload {
    let held = peer(f, "seed", "u-peer");
    open_clash_with(f, &held)
}

/// [`open_clash`] with `held` as the peer's copy of the vault.
fn open_clash_with(f: &mut Fixture, held: &Vault) -> ConflictPayload {
    set_username(f, "u-local");
    f.engine.ingest_peer("peer", held).expect("ingest peer");
    f.engine
        .held_conflict_payload(&f.kdbx_path, &composite(), Some(f.seed))
        .expect("held payload")
        .expect("a clash to resolve")
}

fn notes_and_username(f: &Fixture, uuid: Uuid) -> (String, String) {
    let entry = f.engine.entry(uuid).expect("entry").expect("present");
    (entry.notes, entry.username)
}

/// Another entry changing just as a choice lands costs a second try, not the
/// choice or the change.
#[test]
fn a_choice_lands_over_another_entry_changed_as_it_lands() {
    let mut f = fixture();
    let payload = open_clash(&mut f);
    // Copying a value from the entry in conflict isn't a change to it.
    sidecar(&f.db_path).touch_entry(f.seed).expect("touch");
    f.hook
        .arm(0, edit_other(f.db_path.clone(), f.other, "meanwhile"));
    f.engine
        .apply_conflict_resolution(payload.id, &choosing(&payload, ConflictSide::Remote))
        .expect("the choice lands");
    assert!(f.hook.fired(), "the second engine never wrote");
    assert_eq!(notes_and_username(&f, f.seed).1, "u-peer");
    assert_eq!(notes_and_username(&f, f.other).0, "meanwhile");
    assert_eq!(
        f.engine.conflict_owners(f.seed).expect("owners"),
        Vec::<String>::new()
    );
}

/// A sync parks a version still held again, though it is the one already held.
/// That is no change to it, nor is the other app having shown it since.
#[test]
fn a_choice_lands_over_a_sync_that_brought_the_same_version_again() {
    let mut f = fixture();
    let mut held = peer(&f, "seed", "u-peer");
    let payload = open_clash_with(&mut f, &held);
    for entry in &mut held.root.entries {
        entry.times.last_access_time = Some(chrono::Utc::now());
        entry.times.usage_count += 1;
    }
    sidecar(&f.db_path)
        .ingest_peer("peer", &held)
        .expect("sync again");
    edit_other(f.db_path.clone(), f.other, "meanwhile")();
    f.engine
        .apply_conflict_resolution(payload.id, &choosing(&payload, ConflictSide::Remote))
        .expect("the choice lands");
    assert_eq!(notes_and_username(&f, f.seed).1, "u-peer");
    assert_eq!(notes_and_username(&f, f.other).0, "meanwhile");
    assert_eq!(
        f.engine.conflict_owners(f.seed).expect("owners"),
        Vec::<String>::new(),
        "the row parked again was left behind"
    );
}

/// Any owner's sync can store its row again, and with a later date once it has
/// synced with a peer that made the same edit. Neither moves the mirror.
#[test]
fn a_choice_answers_the_same_version_stored_again_by_any_owner() {
    for (synced_again, moves) in [("b", false), ("c", false), ("b", true), ("c", true)] {
        let mut f = fixture();
        let mut held = peer(&f, "seed", "u-peer");
        set_username(&mut f, "u-local");
        f.engine.ingest_peer("c", &held).expect("ingest c");
        f.engine.ingest_peer("b", &held).expect("ingest b");
        let payload = f
            .engine
            .held_conflict_payload(&f.kdbx_path, &composite(), Some(f.seed))
            .expect("held payload")
            .expect("a clash to resolve");
        let shown_at = f.engine.persistence_state().expect("state").mutation_seq;
        for entry in held.root.entries.iter_mut().filter(|e| e.id.0 == f.seed) {
            let edited = entry.times.last_modification_time.expect("dated");
            entry.times.last_modification_time = Some(edited + chrono::Duration::seconds(1));
        }
        sidecar(&f.db_path)
            .ingest_peer(synced_again, &held)
            .expect("sync again");
        if moves {
            edit_other(f.db_path.clone(), f.other, "meanwhile")();
        }
        let now_at = f.engine.persistence_state().expect("state").mutation_seq;
        assert_eq!(now_at != shown_at, moves, "whether the mirror moved");
        f.engine
            .apply_conflict_resolution(payload.id, &choosing(&payload, ConflictSide::Local))
            .expect("the choice lands");
        assert_eq!(notes_and_username(&f, f.seed).1, "u-local");
        assert_eq!(
            f.engine.conflict_owners(f.seed).expect("owners"),
            Vec::<String>::new(),
            "{synced_again}'s row was left behind (mirror moved: {moves})"
        );
    }
}

/// What the resolver doesn't ask about, such as the expiry, comes from the
/// side edited last. A later date on the same version, which the user was
/// never shown, mustn't change which side that is.
#[test]
fn a_choice_keeps_to_the_dates_shown_when_the_version_held_comes_back_later() {
    for moves in [false, true] {
        let mut f = fixture();
        let shown = chrono::Utc::now() - chrono::Duration::hours(1);
        let later = chrono::Utc::now() + chrono::Duration::hours(1);
        let mut held = peer(&f, "seed", "u-peer");
        let seed = f.seed;
        let held_on = |held: &mut Vault, date| {
            for entry in held.root.entries.iter_mut().filter(|e| e.id.0 == seed) {
                entry.times.last_modification_time = Some(date);
                entry.times.expires = true;
                entry.times.expiry_time = Some(shown);
            }
        };
        held_on(&mut held, shown);
        let payload = open_clash_with(&mut f, &held);
        held_on(&mut held, later);
        sidecar(&f.db_path)
            .ingest_peer("peer", &held)
            .expect("sync again");
        if moves {
            edit_other(f.db_path.clone(), f.other, "meanwhile")();
        }
        f.engine
            .apply_conflict_resolution(payload.id, &choosing(&payload, ConflictSide::Local))
            .expect("the choice lands");
        let entry = f.engine.entry(f.seed).expect("entry").expect("present");
        assert_eq!(entry.username, "u-local");
        assert_eq!(
            entry.expires_at, None,
            "the held version's expiry came with a choice of local (mirror moved: {moves})"
        );
        assert_eq!(
            f.engine.conflict_owners(f.seed).expect("owners"),
            Vec::<String>::new()
        );
    }
}

/// A choice gives up on a mirror that never settles, with nothing applied.
#[test]
fn a_choice_over_a_mirror_that_keeps_moving_is_refused() {
    let mut f = fixture();
    let payload = open_clash(&mut f);
    arm_each_mirror_move(&f.hook, f.db_path.clone(), f.other, 0);
    let refused = f
        .engine
        .apply_conflict_resolution(payload.id, &choosing(&payload, ConflictSide::Remote));
    // Break the Arc cycle the still-armed re-arm holds before anything reads.
    f.hook.disarm();
    assert!(
        matches!(refused, Err(crate::EngineError::ResolutionMismatch { .. })),
        "{refused:?}"
    );
    assert_eq!(notes_and_username(&f, f.seed).1, "u-local");
    assert_eq!(
        f.engine.conflict_owners(f.seed).expect("owners"),
        vec!["peer".to_owned()]
    );
}

/// The peer's version the user chose against was replaced by a newer one
/// before the choice was applied again: the newer one was never shown, so the
/// choice is refused.
#[test]
fn a_choice_is_refused_once_the_version_held_was_replaced() {
    let mut f = fixture();
    let payload = open_clash(&mut f);
    let newer = peer(&f, "seed", "u-peer-2");
    sidecar(&f.db_path)
        .ingest_peer("peer", &newer)
        .expect("park the newer version");
    edit_other(f.db_path.clone(), f.other, "meanwhile")();

    let refused = f
        .engine
        .apply_conflict_resolution(payload.id, &choosing(&payload, ConflictSide::Remote));
    assert!(
        matches!(refused, Err(crate::EngineError::ResolutionMismatch { .. })),
        "{refused:?}"
    );
    assert_eq!(notes_and_username(&f, f.seed).1, "u-local");
    assert_eq!(notes_and_username(&f, f.other).0, "meanwhile");
    let reopened = f
        .engine
        .held_conflict_payload(&f.kdbx_path, &composite(), Some(f.seed))
        .expect("held payload")
        .expect("the newer version still clashes");
    assert_eq!(reopened.entry_conflicts[0].remote.username, "u-peer-2");
}

/// Attachments are numbered across the vault, so one added to another entry
/// can renumber the entry in conflict's own. That is no change to it; replacing
/// its attachment is.
#[test]
fn a_choice_goes_by_an_attachments_bytes_not_its_number() {
    const NAME: &str = "doc.txt";
    for (changed, lands) in [(false, true), (true, false)] {
        let mut f = fixture();
        // They are numbered in the order the entries were added, so the clash
        // is on the later one.
        std::mem::swap(&mut f.seed, &mut f.other);
        f.engine
            .set_attachment(f.seed, NAME, b"shown")
            .expect("attach");
        let payload = open_clash(&mut f);
        let mut meanwhile = sidecar(&f.db_path);
        meanwhile
            .set_attachment(f.other, "new.txt", b"new")
            .expect("attach to an entry before it");
        if changed {
            meanwhile
                .set_attachment(f.seed, NAME, b"other")
                .expect("replace the attachment");
        }
        let applied = f
            .engine
            .apply_conflict_resolution(payload.id, &choosing(&payload, ConflictSide::Local));
        assert_eq!(applied.is_ok(), lands, "{applied:?}");
        assert_eq!(
            f.engine.attachment_bytes(f.seed, NAME).expect("bytes"),
            if changed { b"other" } else { b"shown" }
        );
    }
}

/// An entry deleted while the resolver was open stays deleted.
#[test]
fn a_choice_doesnt_bring_back_an_entry_deleted_meanwhile() {
    let mut f = fixture();
    let payload = open_clash(&mut f);
    sidecar(&f.db_path)
        .delete_entry(f.seed)
        .expect("delete meanwhile");
    let refused = f
        .engine
        .apply_conflict_resolution(payload.id, &choosing(&payload, ConflictSide::Remote));
    assert!(
        matches!(refused, Err(crate::EngineError::ResolutionMismatch { .. })),
        "{refused:?}"
    );
    assert!(f.engine.entry(f.seed).expect("entry").is_none());
}

// --- The merge retry loop, and the projection's single snapshot ---

/// Session-key requests one merge pass makes: one for the projection, one for
/// `ingest_peer`. A retry asks for another pass's worth, which is how these
/// tests tell a retry from a single pass (and why reading the sequence after
/// the projection, so the move is never seen, drops the count).
const KEY_FETCHES_PER_PASS: usize = 2;

/// A raw keyed connection to the mirror, as [`crate::projection::project`] is
/// handed one — no engine wrapper, so a test can drive the mirror directly.
fn keyed_conn(path: &std::path::Path) -> rusqlite::Connection {
    let conn = rusqlite::Connection::open(path).expect("open mirror conn");
    conn.execute_batch(&format!("PRAGMA key = \"x'{}'\"", hex(&DB_KEY_BYTES)))
        .expect("key the mirror conn");
    conn
}

/// Lower-case hex of `bytes`, for a `PRAGMA key = "x'…'"`.
fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// Arm a mirror-moving write on *every* session-key request: on firing it
/// writes a fresh value through a second engine (a repeat value is a no-op and
/// wouldn't move `mutation_seq`) and re-arms itself, so every attempt of a
/// retrying merge sees the mirror move. Owned args, not `&Fixture`, so the
/// re-arm can own what it captures.
fn arm_each_mirror_move(
    hook: &Arc<HookedProtector>,
    db_path: std::path::PathBuf,
    other: Uuid,
    nonce: u32,
) {
    let (next_hook, next_path) = (hook.clone(), db_path.clone());
    hook.arm(0, move || {
        sidecar(&db_path)
            .update_entry(
                other,
                EntryUpdate {
                    notes: Some(format!("move {nonce}")),
                    ..Default::default()
                },
            )
            .expect("write through the second engine");
        arm_each_mirror_move(&next_hook, next_path, other, nonce + 1);
    });
}

/// A merge whose mirror moves once re-projects and succeeds. The loop reads
/// `mutation_seq`, projects, and `ingest_peer` refuses under the lock when the
/// seq moved — so a write landing between the seq read and the lock costs one
/// re-projection, not a lost merge.
///
/// Swapping the loop's "read the seq" and "project" lines turns this red: with
/// the seq read *after* the projection, the move this test arms during the
/// projection is folded into that same seq, the guard sees nothing moved, the
/// merge lands on the first pass, and the key-request count drops to a single
/// pass.
#[test]
fn a_merge_whose_mirror_moves_once_re_projects_and_succeeds() {
    let mut f = fixture();
    let peer = peer(&f, "seed", "u-peer");
    // Fire on the first key request — the projection's — so the seq read just
    // before it (for this attempt) is already stale when `ingest_peer` checks.
    f.hook.arm(
        0,
        edit_other(f.db_path.clone(), f.other, "moved before the merge"),
    );
    let before = f.hook.calls();
    f.engine
        .ingest_peer("p", &peer)
        .expect("the merge succeeds after one re-projection");

    assert!(f.hook.fired(), "the mirror-moving write ran");
    assert!(
        f.hook.calls() - before > KEY_FETCHES_PER_PASS,
        "the merge re-projected after the mirror moved: it asked for the key \
         more than one pass's worth ({} since arming)",
        f.hook.calls() - before,
    );
    // The move stuck, and the re-projected merge adopted the peer's value.
    assert_eq!(
        f.engine
            .entry(f.other)
            .expect("other")
            .expect("present")
            .notes,
        "moved before the merge",
    );
    assert_eq!(
        f.engine
            .entry(f.seed)
            .expect("seed")
            .expect("present")
            .username,
        "u-peer",
    );
}

/// A merge whose mirror never settles gives up after the bounded retries and
/// writes nothing, rather than merging a stale projection.
#[test]
fn a_merge_whose_mirror_keeps_moving_gives_up() {
    let mut f = fixture();
    let peer = peer(&f, "seed", "u-peer");
    arm_each_mirror_move(&f.hook, f.db_path.clone(), f.other, 0);

    let err = f
        .engine
        .ingest_peer("p", &peer)
        .expect_err("a mirror that never settles can't be merged");
    // Break the Arc cycle the still-armed re-arm holds before anything reads.
    f.hook.disarm();

    assert!(
        matches!(err, crate::EngineError::MirrorChangedMeanwhile),
        "{err:?}",
    );
    // Nothing of the peer landed: seed keeps its original username.
    assert_eq!(
        f.engine
            .entry(f.seed)
            .expect("seed")
            .expect("present")
            .username,
        "alice",
        "the abandoned merge wrote nothing",
    );
}

/// The projection reads every table under one deferred transaction, so the
/// whole vault is a single snapshot even if another connection commits between
/// two of its reads — no torn vault (groups from before a write, entries from
/// after) reaches a save. This drives the transaction `project` opens, the same
/// way `project` opens it (`new_unchecked` / `Deferred`): a first read takes the
/// snapshot, a second connection then commits, and a later read in the same
/// transaction still sees the snapshot, not the commit. Without the deferred
/// transaction the two reads would land in different snapshots and disagree.
///
/// `mutation_seq` is the observable: it is what the read-then-write guard
/// [`crate::save::mirror_moved_since`] compares (and what the save path
/// watermarks before projecting), and the sidecar's write moves it. Its
/// companion [`project_reads_one_snapshot_though_the_mirror_moves_between_reads`]
/// drives the real `project` through a `#[cfg(test)]` interpose between its two
/// reads; this one exercises the identical `new_unchecked`/`Deferred`
/// transaction directly, pinning the snapshot semantics even if that seam moves.
#[test]
fn a_deferred_transaction_reads_one_snapshot_though_the_mirror_moves_between_reads() {
    let f = fixture();
    let pconn = keyed_conn(&f.db_path);

    let tx = rusqlite::Transaction::new_unchecked(&pconn, rusqlite::TransactionBehavior::Deferred)
        .expect("open the projection's deferred transaction");

    // First read: takes the snapshot, exactly as `project`'s first loader does.
    let seq_at_first_read = crate::save::PersistenceState::read(&tx)
        .expect("read sequence under the snapshot")
        .mutation_seq;

    // A second connection commits a change between the transaction's reads.
    sidecar(&f.db_path)
        .update_entry(
            f.other,
            EntryUpdate {
                notes: Some("moved between the reads".into()),
                ..Default::default()
            },
        )
        .expect("second engine writes between the reads");

    // A later read in the same transaction still sees the snapshot: the commit
    // that landed after the first read is invisible to it.
    assert!(
        !crate::save::mirror_moved_since(&tx, seq_at_first_read)
            .expect("re-read the sequence under the snapshot"),
        "the deferred transaction held one snapshot across the mid-read commit",
    );
    drop(tx);

    // The write really did move the mirror — a read outside the transaction
    // sees it — so the test exercised a genuine concurrent commit, not a no-op.
    assert!(
        crate::save::mirror_moved_since(&pconn, seq_at_first_read)
            .expect("re-read the sequence outside the transaction"),
        "the sidecar write moved the mirror's sequence",
    );
}

/// The value a second connection writes to `f.other` in the middle of a
/// projection, chosen not to collide with any seed value.
const MID_READ_NOTES: &str = "committed between the projection's reads";

/// Every entry's notes in a projected vault, depth-first.
fn all_notes(group: &Group, out: &mut Vec<String>) {
    for entry in &group.entries {
        out.push(entry.notes.clone());
    }
    for sub in &group.groups {
        all_notes(sub, out);
    }
}

/// Projects the mirror at `path` through [`crate::projection::project`] and
/// returns every entry's notes.
fn projected_notes(path: &std::path::Path) -> Vec<String> {
    let conn = keyed_conn(path);
    let vault = crate::projection::project(&conn, &FixedProtector).expect("project the mirror");
    let mut notes = Vec::new();
    all_notes(&vault.root, &mut notes);
    notes
}

/// `project` reads every table under one deferred snapshot, so a commit that
/// lands after its first read is invisible to its later reads: no torn vault
/// (groups from before a write, entries from after) can reach a save. The
/// companion test above drives that transaction by hand; this one drives it
/// through `project` itself. An armed interpose has a second connection commit
/// a change to `f.other` in the window between the group read (which pins the
/// snapshot) and the entry read. Drop the deferred transaction in `project`
/// and the entry read would land in its own later snapshot, so `during` would
/// carry the mid-read notes and this test would fail.
#[test]
fn project_reads_one_snapshot_though_the_mirror_moves_between_reads() {
    let f = fixture();

    // The mid-read value is absent to begin with.
    let before = projected_notes(&f.db_path);
    assert!(
        !before.iter().any(|n| n == MID_READ_NOTES),
        "the mid-read value is absent before the write: {before:?}",
    );

    // A second connection commits a change to f.other after project() takes
    // its snapshot (its first read) and before it reads the entry rows.
    crate::projection::arm_after_snapshot_interpose(edit_other(
        f.db_path.clone(),
        f.other,
        MID_READ_NOTES,
    ));
    let during = projected_notes(&f.db_path);
    assert!(
        !during.iter().any(|n| n == MID_READ_NOTES),
        "project held one snapshot across the mid-read commit: {during:?}",
    );

    // The write really did land: a later projection, nothing interposed, sees
    // it — so the test exercised a genuine concurrent commit, not a no-op.
    let after = projected_notes(&f.db_path);
    assert!(
        after.iter().any(|n| n == MID_READ_NOTES),
        "a later projection sees the committed write: {after:?}",
    );
}

/// A peer replica of the fixture's vault, carrying an extra entry and re-keyed
/// to a cheaper Argon2 cost (so it sits under [`KdfCeiling::STANDARD`]),
/// written to `peer_path`. Returns the KDF cost the user would approve.
fn peer_at_other_kdf(f: &Fixture, peer_path: &std::path::Path) -> KdfCost {
    let mut copy = reopen_kdbx(&f.kdbx_path);
    let root = copy.vault().root.id;
    copy.add_entry(root, NewEntry::new("from-peer"))
        .expect("peer entry");
    let mut params = copy.outer_header().decode_kdf_params().expect("kdf params");
    let KdfParams::Argon2 { memory_bytes, .. } = &mut params else {
        panic!("the fixture vault is Argon2");
    };
    // Halve the memory cost: a KDF different from the vault's, and cheaper, so
    // the adoption's own ceiling check passes.
    *memory_bytes /= 2;
    copy.rekey_with_kdf(&composite(), &params)
        .expect("re-key peer copy");
    std::fs::write(peer_path, copy.save_to_bytes().expect("peer bytes")).expect("write peer");
    KdfCost::of(&params)
}

/// An adoption re-keys and saves the vault's own file, then settles the mirror
/// against it. A change another engine commits to the mirror while that save
/// projects is in no file yet, so the adoption must leave the mirror owing it a
/// write — not mark it saved. The tail re-reads `mutation_seq` after refreshing
/// its header facts; without checking the mirror was clean first, a concurrent
/// write lifts that re-read and is over-claimed as saved (the tail had no
/// check at all before). The interpose fires inside the one save the adoption
/// makes — its merge writes the mirror, not a file, so takes none.
#[test]
fn an_adoption_whose_mirror_moved_during_the_save_still_owes_a_write() {
    let mut f = fixture();
    let peer_path = f.kdbx_path.with_file_name("peer.kdbx");
    let approved = peer_at_other_kdf(&f, &peer_path);
    crate::save::arm_post_projection_interpose(edit_other(
        f.db_path.clone(),
        f.other,
        "moved mid-adoption",
    ));
    f.engine
        .adopt_peer_kdf(
            &peer_path,
            &composite(),
            "peer",
            &approved,
            KdfCeiling::STANDARD,
            &f.kdbx_path,
            None,
        )
        .expect("adopt");
    assert!(
        f.engine.persistence_state().expect("state").is_dirty(),
        "the adoption marked the mirror saved though the written file lacks a concurrent change",
    );
}

/// Adopting a peer's KDF changes the vault's KDF COST. A written-but-unrecorded
/// adoption — the durable write lands, then the correspondence record fails —
/// must NOT be marked the mirror's merged file: the recorded KDF facts stay
/// old, so the file must read [`crate::FileStanding::Changed`] and heal through
/// the merge path (which re-derives and honours KDF approval), not the direct
/// `SaveDue` path (which opens under no approval and would spin on
/// `KdfApprovalRequired`).
///
/// What the user meets next, and why it is not a loop: the next save reads
/// `Changed` → merges → re-derives against the file's adopted KDF, honours the
/// approval, and records what landed; the next unlock opens the file under its
/// adopted KDF. A single heal, not a repeated prompt.
///
/// This is the real-path companion to save.rs's
/// `a_written_not_recorded_rekey_is_marked_merged_like_a_plain_save`: the
/// re-key (same cost) is marked merged; the adoption (new cost) is not.
#[test]
fn a_written_not_recorded_adoption_is_not_marked_merged() {
    let mut f = fixture();
    let peer_path = f.kdbx_path.with_file_name("peer.kdbx");
    let approved = peer_at_other_kdf(&f, &peer_path);
    // The adoption's durable write lands, then its correspondence record fails —
    // the one save the adoption makes runs under this armed one-shot seam.
    crate::save::arm_post_write_failure();
    let err = f
        .engine
        .adopt_peer_kdf(
            &peer_path,
            &composite(),
            "peer",
            &approved,
            KdfCeiling::STANDARD,
            &f.kdbx_path,
            None,
        )
        .expect_err("the post-write bookkeeping failure surfaces as an error");
    assert!(
        matches!(err, crate::EngineError::SaveWrittenNotRecorded(_)),
        "expected SaveWrittenNotRecorded, got {err:?}",
    );
    // The adoption changed the KDF cost, so it left NO merged-file mark: its
    // file reads Changed and heals through the merge path, which honours KDF
    // approval — never the direct SaveDue path that would spin on approval.
    assert_eq!(
        f.engine.file_standing(&f.kdbx_path).expect("file standing"),
        crate::FileStanding::Changed,
        "a written-not-recorded adoption is not marked merged",
    );
}

/// Adopting a peer's KDF, a SETTLE-TAIL failure — after `record_after_write`
/// has recorded the correspondence — is a different written-not-recorded from
/// the one above, and heals differently. Because the correspondence IS
/// recorded, this engine's signature already is the written file, so the file
/// reads [`crate::FileStanding::Absorbed`], NOT `Changed`: the merge path a
/// `Changed` file takes finds nothing to do. But the adopted KDF cost was not
/// settled, so the recorded cost stays old — a plain direct save would open at
/// that cost with no approval and be refused `KdfApprovalRequired`. The heal
/// is RE-ADOPTION: the failed settle leaves the sync head unrecorded, so the
/// peer copy is asked about again, and the adoption's template gate accepts a
/// file already at the approved cost. This test proves the typed error, that
/// the file is recorded (not `Changed`), that the cost is not yet adopted, and
/// that re-adopting against the same peer heals it end to end.
///
/// Companion to `a_written_not_recorded_adoption_is_not_marked_merged`, which
/// covers the EARLIER failure (inside the save, before the correspondence
/// record, where the file reads `Changed` and the merge path heals it).
#[test]
fn a_written_not_recorded_adoption_settle_tail_heals_by_re_adoption() {
    let mut f = fixture();
    let peer_path = f.kdbx_path.with_file_name("peer.kdbx");
    let approved = peer_at_other_kdf(&f, &peer_path);

    // Fault the settle tail (which runs after the correspondence record), not
    // the record itself: install the abort trigger at settle start. One-shot
    // interpose, but the trigger is a persistent schema object — drop it before
    // the heal below.
    let db_path = f.db_path.clone();
    crate::save::arm_pre_settle_interpose(move || {
        let conn = keyed_conn(&db_path);
        conn.execute_batch(
            "CREATE TRIGGER fail_adoption_settle BEFORE INSERT ON setting \
             WHEN NEW.key = 'kdbx_state_signature_mtime_ms' \
             BEGIN SELECT RAISE(ABORT, 'injected settle fault'); END;",
        )
        .expect("install the settle-fault trigger");
    });

    let err = f
        .engine
        .adopt_peer_kdf(
            &peer_path,
            &composite(),
            "peer",
            &approved,
            KdfCeiling::STANDARD,
            &f.kdbx_path,
            None,
        )
        .expect_err("a settle fault after the write surfaces an error");
    assert!(
        matches!(err, crate::EngineError::SaveWrittenNotRecorded(_)),
        "an adoption settle-tail failure must be typed written-not-recorded, got {err:?}",
    );
    // The correspondence was recorded before the settle faulted, so the file
    // reads Absorbed — not `Changed`. (Contrast the earlier-failure test
    // above, which reads Changed.) It is the Absorbed standing, not just
    // "anything but Changed", that routes the next direct save to the
    // no-approval path and so to KdfApprovalRequired.
    assert!(
        matches!(
            f.engine.file_standing(&f.kdbx_path).expect("file standing"),
            crate::FileStanding::Absorbed { .. },
        ),
        "a settle-tail failure leaves the file recorded (Absorbed), not Changed",
    );
    // The adopted cost was not settled: the mirror still records the old cost,
    // which is why a plain direct save would hit `KdfApprovalRequired`.
    assert_ne!(
        crate::reconcile::recorded_kdf_cost(&f.engine).expect("recorded cost"),
        Some(approved.clone()),
        "the adopted KDF cost is not recorded until the settle completes",
    );

    // Re-adoption heals it. Drop the persistent trigger first (the one-shot
    // interpose has already fired and cleared itself, so it won't re-arm).
    keyed_conn(&f.db_path)
        .execute_batch("DROP TRIGGER fail_adoption_settle;")
        .expect("drop the settle-fault trigger");
    f.engine
        .adopt_peer_kdf(
            &peer_path,
            &composite(),
            "peer",
            &approved,
            KdfCeiling::STANDARD,
            &f.kdbx_path,
            None,
        )
        .expect("re-adopting the same peer heals the written-not-recorded settle");
    assert_eq!(
        crate::reconcile::recorded_kdf_cost(&f.engine).expect("recorded cost"),
        Some(approved),
        "the heal records the adopted KDF cost",
    );
    assert!(
        !f.engine.persistence_state().expect("state").is_dirty(),
        "the heal leaves the mirror saved",
    );
}

/// A save-as that becomes the vault's file settles the mirror against it
/// through the same tail. A change another engine commits while that save
/// projects is in no file yet, so the mirror is left owing it a write.
#[test]
fn a_save_as_whose_mirror_moved_during_it_still_owes_a_write() {
    let mut f = fixture();
    assert!(
        !f.engine.persistence_state().expect("state").is_dirty(),
        "the fixture starts saved",
    );
    crate::save::arm_post_projection_interpose(edit_other(
        f.db_path.clone(),
        f.other,
        "moved mid save-as",
    ));
    let new_path = f.kdbx_path.with_file_name("vault-new.kdbx");
    // No field protector on the envelope: the save projects the mirror over it,
    // and `replace_vault` isn't supported on a protected handle.
    let mut envelope = new_envelope(&f);
    f.engine
        .save_to_new_kdbx(
            &new_path,
            &mut envelope,
            crate::save::NewFileRole::VaultFile,
            None,
        )
        .expect("save-as");
    assert!(
        f.engine.persistence_state().expect("state").is_dirty(),
        "the save-as marked the mirror saved though the written file lacks a concurrent change",
    );
}

/// A clean check on `mutation_seq == persisted_seq` is fooled when, in the
/// window between a save-as's own record and its settle, another process both
/// moves the mirror AND records its own save — that restores the equality while
/// the file this save wrote, projected earlier, stays short of the other
/// process's change. `settle_new_file` checks `mutation_seq == seq_at_start`
/// instead, so the mirror is left owing the write.
#[test]
fn a_save_as_is_not_fooled_by_another_writer_recording_its_own_save() {
    let mut f = fixture();
    let db_path = f.db_path.clone();
    let other = f.other;
    // Reproduce the state that interleaving leaves at the settle: a mirror
    // write (mutation_seq moves) plus the other process's own record of its
    // save (persisted_seq brought up to meet it — a blind write of what
    // `write_persisted_seq` records on a real save). Our save-as's file,
    // already written when this fires, lacks the mirror write.
    crate::save::arm_pre_settle_interpose(move || {
        let mut sc = sidecar(&db_path);
        sc.update_entry(
            other,
            EntryUpdate {
                notes: Some("another writer's change".into()),
                ..Default::default()
            },
        )
        .expect("the other writer mutates the mirror");
        let moved_to = sc.persistence_state().expect("state").mutation_seq;
        drop(sc);
        keyed_conn(&db_path)
            .execute(
                "UPDATE setting SET value = ?1 WHERE key = 'persistence.persisted_seq'",
                rusqlite::params![moved_to],
            )
            .expect("the other writer records its own save");
    });
    // Same cipher and KDF cost as the vault, so the fact refresh writes nothing
    // and cannot itself move the watermark: the mirror is left owing the write
    // purely on the sequence check.
    let new_path = f.kdbx_path.with_file_name("vault-relocated.kdbx");
    let mut envelope = new_envelope(&f);
    f.engine
        .save_to_new_kdbx(
            &new_path,
            &mut envelope,
            crate::save::NewFileRole::VaultFile,
            None,
        )
        .expect("save-as");
    assert!(
        f.engine.persistence_state().expect("state").is_dirty(),
        "the save-as was fooled: marked saved against a file that lacks \
         another writer's change",
    );
    // The owed write isn't lost: the next save projects the mirror (which does
    // hold the other writer's change) onto the new file, and reading that file
    // back shows the change arrived.
    let mut again = reopen_kdbx(&new_path);
    f.engine
        .save_to_kdbx(&new_path, &mut again, None)
        .expect("the next save");
    assert!(
        !f.engine.persistence_state().expect("state").is_dirty(),
        "the next save settled the owed write",
    );
    let note = reopen_kdbx(&new_path)
        .vault()
        .iter_entries()
        .find(|e| e.title == "other")
        .expect("the other entry on the new file")
        .notes
        .clone();
    assert_eq!(
        note, "another writer's change",
        "the next save carried the owed change through to the new file",
    );
}

fn new_key() -> CompositeKey {
    CompositeKey::from_password(b"the vault's new password")
}

/// Adopting a peer's KDF settings saves the vault's own file, so it can't take
/// an old copy of that file for it. The copy has the size and date the mirror
/// recorded, so nothing else tells it apart.
#[test]
fn an_adoption_never_saves_over_an_old_copy() {
    let mut f = fixture();
    let peer_path = f.kdbx_path.with_file_name("peer.kdbx");
    let approved = peer_at_other_kdf(&f, &peer_path);
    let old_copy = std::fs::read(&f.kdbx_path).expect("read the file");
    f.engine
        .rekey_to_kdbx(
            &f.kdbx_path,
            &mut reopen_kdbx(&f.kdbx_path),
            &new_key(),
            None,
        )
        .expect("change the password");
    std::fs::write(&f.kdbx_path, &old_copy).expect("put the old copy back");
    let stat = crate::KdbxStateSignature::from_path(&f.kdbx_path).expect("stat");
    f.engine
        .conn()
        .execute_batch(&format!(
            "UPDATE setting SET value = {} WHERE key = 'kdbx_state_signature_mtime_ms'; \
             UPDATE setting SET value = {} WHERE key = 'kdbx_state_signature_byte_count';",
            stat.mtime_ms, stat.byte_count
        ))
        .expect("match the stat");

    let adopted = f.engine.adopt_peer_kdf(
        &peer_path,
        &composite(),
        "peer",
        &approved,
        KdfCeiling::STANDARD,
        &f.kdbx_path,
        None,
    );
    assert!(
        matches!(adopted, Err(crate::EngineError::OtherKeyFactors)),
        "got {adopted:?}",
    );
    assert_eq!(std::fs::read(&f.kdbx_path).expect("read"), old_copy);
    assert!(
        !f.engine.persistence_state().expect("state").is_dirty(),
        "the peer's copy wasn't merged",
    );
}

/// Another process over the same mirror changes the password while a save
/// here is under way. Its file is one the mirror corresponds with, so only
/// the key factors say this save would undo the change.
#[test]
fn a_save_never_undoes_a_password_change_made_while_it_ran() {
    let mut f = fixture();
    let mut opened_before = reopen_kdbx(&f.kdbx_path);
    let (db_path, kdbx_path) = (f.db_path.clone(), f.kdbx_path.clone());
    crate::save::arm_post_projection_interpose(move || {
        let mut theirs = reopen_kdbx(&kdbx_path);
        sidecar(&db_path)
            .rekey_to_kdbx(&kdbx_path, &mut theirs, &new_key(), None)
            .expect("the other process changes the password");
    });

    let saved = f
        .engine
        .save_to_kdbx(&f.kdbx_path, &mut opened_before, None);
    assert!(
        matches!(saved, Err(crate::EngineError::OtherKeyFactors)),
        "got {saved:?}",
    );
    Kdbx::open(&f.kdbx_path)
        .expect("open")
        .read_header()
        .expect("header")
        .unlock(&new_key())
        .expect("the file still opens under the new password");
}

/// Another process merges the vault's old file, back at its path, just before
/// a save-as settles. The settle points the mirror at the new file again, so
/// the key it accepts has to be that file's, not the old one's.
#[test]
fn a_save_as_settles_on_its_own_files_key() {
    let mut f = fixture();
    let (db_path, old_path) = (f.db_path.clone(), f.kdbx_path.clone());
    crate::save::arm_pre_settle_interpose(move || {
        sidecar(&db_path)
            .reconcile_with_disk_park_conflicts(&old_path, &composite(), chrono::Utc::now())
            .expect("the other process merges the old file");
    });
    let new_path = f.kdbx_path.with_file_name("vault-relocated.kdbx");
    let mut envelope = new_envelope(&f);
    f.engine
        .save_to_new_kdbx(
            &new_path,
            &mut envelope,
            crate::save::NewFileRole::VaultFile,
            None,
        )
        .expect("save-as");

    f.engine
        .save_to_kdbx(&new_path, &mut reopen_kdbx(&new_path), None)
        .expect("the new file can be saved over");
}
