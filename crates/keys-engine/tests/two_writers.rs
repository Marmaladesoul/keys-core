//! Two-writer "database is locked" reproduction.
//!
//! The mirror opens in WAL mode (good for one writer + many readers), and a
//! `busy_timeout` *is* in effect — rusqlite sets `sqlite3_busy_timeout(db,
//! 5000)` on every connection at open. The trouble was that the timeout bought
//! nothing: the engine's write transactions used to be DEFERRED (`BEGIN`, then
//! read, then upgrade to a write on the first write statement). SQLite only
//! runs the busy handler while a connection is *not* already in a
//! transaction, so a lock contended during a mid-transaction upgrade failed at
//! once — the 5 s wait was never entered. A second writer therefore got
//! `SQLITE_BUSY` ("database is locked") immediately, not after waiting for the
//! lock to free. The real case: two processes share one mirror and a save in
//! each at once collides.
//!
//! The fix begins the engine's write transactions as IMMEDIATE, so they take
//! the write lock up front (at `BEGIN`, where the busy handler *does* run) and
//! wait for it; read-only transactions stay DEFERRED so a plain read never
//! takes the write lock. These tests stand the other writer up as a second
//! connection and prove the fixed behaviour: a contended write waits for the
//! held lock then succeeds, losing neither writer's change; a never-released
//! lock still bounds the wait and then errors (no hang); `entry_revision`
//! answers at once while a writer holds the lock (the DEFERRED exception); and
//! several processes opening the same existing mirror at once all succeed (the
//! real two-process shape). The migration applier re-reads its version inside
//! the write lock to avoid double-applying under a concurrent first-open, and
//! to refuse a schema newer than it knows; both are covered by deterministic
//! tests in `migrations.rs`.

use std::sync::Arc;
use std::time::Instant;

use keepass_core::CompositeKey;
use keepass_core::kdbx::Kdbx;
use keepass_core::model::NewEntry;
use keepass_core::protector::{FieldProtector, ProtectorError, SessionKey};
use keys_engine::{DbKey, Engine, EngineError, EntryUpdate, KeyProvider, KeyProviderError};
use rusqlite::Connection;
use uuid::Uuid;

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

const SESSION_KEY_BYTES: [u8; 32] = [0x4d; 32];
const DB_KEY_BYTES: [u8; 32] = [0x42; 32];

/// Upper bound (ms) for an operation that does NOT enter the busy wait (a
/// DEFERRED read, or the pre-fix instant failure). Comfortably below the 5 s
/// `busy_timeout` in effect, yet generous enough to absorb a slow CI host: a
/// non-waiting path lands in single-digit ms, a genuine busy wait takes ~5000.
const BUSY_WAIT_FLOOR_MS: u128 = 2000;

/// How long the stand-in "other writer" holds the write lock before
/// committing, in the waits-then-succeeds test.
const HELD_LOCK_MS: u64 = 200;

/// Lower bound (ms) proving the contended write actually waited for the held
/// lock rather than failing instantly (the pre-fix bug returned in ~0 ms). A
/// quarter of the hold — the write can't succeed until the blocker commits at
/// `HELD_LOCK_MS`, so the real wait is ~`HELD_LOCK_MS`; a generous margin below
/// that keeps the proof-it-waited assertion from flaking on a coarse clock or a
/// scheduler that wakes the waiter a touch early.
const HELD_LOCK_WAIT_FLOOR_MS: u128 = (HELD_LOCK_MS as u128) / 4;

/// The engine's busy timeout, mirrored here for the test's assertions (the
/// engine-side constant is private). Keep in step with
/// `engine::MIRROR_BUSY_TIMEOUT_MS`.
const EXPECTED_BUSY_TIMEOUT_MS: u128 = 5_000;

/// Lower bound (ms) proving a write against a never-released lock entered the
/// busy wait rather than failing instantly (the pre-fix bug returned in ~0 ms).
/// Well under the full timeout: SQLite's busy handler is not exact and a loaded
/// CI host can give up somewhat early, so we assert a substantial wait, not the
/// whole 5 s.
const BUSY_WAIT_ENTERED_FLOOR_MS: u128 = 2_000;

/// Upper bound (ms) proving that same never-released write did NOT hang: it
/// gave up and returned an error well within a small multiple of the timeout.
/// Generous, since the guarantee under test is "bounded, not forever", not a
/// tight deadline.
const NO_HANG_CEILING_MS: u128 = EXPECTED_BUSY_TIMEOUT_MS * 3;

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

fn is_busy(err: &EngineError) -> bool {
    matches!(
        err,
        EngineError::Sqlite(rusqlite::Error::SqliteFailure(f, _))
            if f.code == rusqlite::ErrorCode::DatabaseBusy
                || f.code == rusqlite::ErrorCode::DatabaseLocked
    )
}

/// A fresh keyed mirror at `path` with one seed entry, and an open engine on
/// it. Returns the engine and the seed entry's id.
fn seed_kdbx_and_engine(path: &std::path::Path) -> (Engine, Uuid) {
    let composite = CompositeKey::from_password(b"pw");
    let protector: Arc<dyn FieldProtector> = Arc::new(FixedProtector(SESSION_KEY_BYTES));
    let mut kdbx =
        Kdbx::create_empty_v4_with_protector(&composite, "test", Some(protector.clone()))
            .expect("create kdbx");
    let root = kdbx.vault().root.id;
    let id = kdbx
        .add_entry(root, NewEntry::new("seed"))
        .expect("seed entry");
    let mut engine =
        Engine::open(path, &FixedKey(DB_KEY_BYTES), protector, None).expect("open engine");
    engine.ingest_from_kdbx(&kdbx).expect("ingest");
    (engine, id.0)
}

/// A raw keyed connection to the mirror, standing in for the other process's
/// writer. `busy_timeout = 0` so the stand-in itself never waits.
fn keyed_blocker(path: &std::path::Path) -> Connection {
    let conn = Connection::open(path).expect("open blocker");
    conn.execute_batch(&format!("PRAGMA key = \"x'{}'\"", hex(&DB_KEY_BYTES)))
        .expect("key blocker");
    conn.execute_batch("PRAGMA busy_timeout = 0")
        .expect("blocker busy_timeout");
    conn
}

/// With the fix, a write that meets a held lock WAITS for it — the IMMEDIATE
/// `BEGIN` takes the write lock up front, where the busy handler runs — and
/// succeeds once the lock frees, instead of failing at once. And a second
/// writer that commits its own change while we wait doesn't cost us ours:
/// both survive. This is the race that used to surface as `SQLITE_BUSY` /
/// `SQLITE_BUSY_SNAPSHOT` under the old read-then-upgrade (DEFERRED) path.
#[test]
fn a_contended_write_waits_then_succeeds_without_losing_either_change() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("keys.db");
    let (mut engine, uuid) = seed_kdbx_and_engine(&path);

    // Another writer grabs the lock, makes its own change, holds it briefly,
    // then commits (releasing). The channel tells the main thread the lock is
    // held, so the engine's write starts squarely into the contention.
    let (tx, rx) = std::sync::mpsc::channel();
    let blocker_path = path.clone();
    let blocker = std::thread::spawn(move || {
        let conn = keyed_blocker(&blocker_path);
        conn.execute_batch(
            "BEGIN IMMEDIATE;\n\
             CREATE TABLE IF NOT EXISTS _probe (id INTEGER PRIMARY KEY);\n\
             INSERT INTO _probe (id) VALUES (1);",
        )
        .expect("blocker takes the lock and writes");
        tx.send(()).expect("signal lock held");
        std::thread::sleep(std::time::Duration::from_millis(HELD_LOCK_MS));
        conn.execute_batch("COMMIT").expect("blocker commits");
    });

    rx.recv().expect("wait for the blocker to hold the lock");
    let started = Instant::now();
    engine
        .update_entry(
            uuid,
            EntryUpdate {
                title: Some("changed".into()),
                ..Default::default()
            },
        )
        .expect("the contended write waits for the lock, then succeeds");
    let waited = started.elapsed();
    blocker.join().expect("blocker thread");

    // It waited for the lock rather than failing instantly (the pre-fix bug
    // returned in ~0 ms), and nowhere near the 5 s timeout.
    assert!(
        waited.as_millis() >= HELD_LOCK_WAIT_FLOOR_MS,
        "the write should have waited for the held lock; waited {} ms",
        waited.as_millis()
    );
    // Our change landed...
    let entry = engine
        .entry(uuid)
        .expect("read entry")
        .expect("entry present");
    assert_eq!(
        entry.title, "changed",
        "the contended write's own change is present"
    );
    // ...and the other writer's committed change survived too — no lost update.
    let check = keyed_blocker(&path);
    let probe: i64 = check
        .query_row("SELECT count(*) FROM _probe", [], |r| r.get(0))
        .expect("probe table readable");
    assert_eq!(probe, 1, "the other writer's committed change survived");
}

/// A lock that is never released still bounds the wait: the contended write
/// blocks for the busy timeout, then returns a database-locked error. It does
/// not hang forever, and — unlike the pre-fix bug — it does not fail instantly.
#[test]
fn a_never_released_lock_still_errors_after_the_busy_timeout() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("keys.db");
    let (mut engine, uuid) = seed_kdbx_and_engine(&path);

    let blocker = keyed_blocker(&path);
    blocker
        .execute_batch("BEGIN IMMEDIATE")
        .expect("blocker takes and holds the write lock");

    let started = Instant::now();
    let err = engine
        .update_entry(
            uuid,
            EntryUpdate {
                title: Some("changed".into()),
                ..Default::default()
            },
        )
        .expect_err("a write against a never-released lock must fail");
    let waited = started.elapsed();

    assert!(
        is_busy(&err),
        "expected a database-locked / SQLITE_BUSY error, got {err:?}"
    );
    // It entered the busy wait (unlike the pre-fix ~0 ms failure)...
    assert!(
        waited.as_millis() >= BUSY_WAIT_ENTERED_FLOOR_MS,
        "the write should have waited a substantial part of the \
         {EXPECTED_BUSY_TIMEOUT_MS} ms timeout; waited {} ms",
        waited.as_millis()
    );
    // ...and gave up rather than hanging forever.
    assert!(
        waited.as_millis() < NO_HANG_CEILING_MS,
        "the write should have given up within {NO_HANG_CEILING_MS} ms, not hung; \
         waited {} ms",
        waited.as_millis()
    );

    blocker.execute_batch("ROLLBACK").expect("release lock");
    engine
        .update_entry(
            uuid,
            EntryUpdate {
                title: Some("after".into()),
                ..Default::default()
            },
        )
        .expect("write succeeds once the lock is free");
}

/// The read-only exception: `entry_revision` stays DEFERRED, so it answers at
/// once even while another connection holds the write lock — a plain reader,
/// never waiting on (or blocking) a writer. Without the explicit DEFERRED it
/// would inherit the connection's IMMEDIATE default and take the write lock.
#[test]
fn entry_revision_answers_at_once_while_a_writer_holds_the_lock() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("keys.db");
    let (mut engine, uuid) = seed_kdbx_and_engine(&path);

    let blocker = keyed_blocker(&path);
    blocker
        .execute_batch("BEGIN IMMEDIATE")
        .expect("blocker holds the write lock");

    let started = Instant::now();
    let _revision = engine
        .entry_revision(uuid)
        .expect("entry_revision reads without the write lock");
    let elapsed = started.elapsed();

    assert!(
        elapsed.as_millis() < BUSY_WAIT_FLOOR_MS,
        "a DEFERRED read must not wait on the writer; took {} ms",
        elapsed.as_millis()
    );

    blocker.execute_batch("ROLLBACK").expect("release lock");
}

/// Several processes opening the SAME existing mirror at once all succeed —
/// the real two-process shape: the main app creates the mirror, then it and
/// the `AutoFill` extension open it concurrently. The mirror is created first so
/// WAL and the schema are already in place; the IMMEDIATE default plus the
/// busy timeout keep any open-time read or write from failing on contention.
///
/// Concurrent CREATION of a brand-new mirror is deliberately not tested here:
/// that races in SQLite's WAL-mode switch on a fresh file (an opener can get
/// `SQLITE_BUSY` from `PRAGMA journal_mode = WAL`), which is a separate,
/// lower-level concern — the mirror is created once in practice, not by two
/// processes at the same instant. The migration applier's guard against
/// double-applying a migration (re-reading the schema version inside the
/// write-locked transaction) has its own deterministic tests in
/// `migrations.rs`, which signal off the lock-contention event itself rather
/// than relying on that fresh-creation race.
#[test]
fn concurrent_opens_of_an_existing_mirror_all_succeed() {
    const OPENERS: usize = 4;

    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("keys.db");

    // Create the mirror first (WAL set, schema migrated, fingerprint key
    // minted), and keep this engine open so the concurrent opens below join a
    // live, existing mirror.
    let (_keep, _uuid) = seed_kdbx_and_engine(&path);

    let handles: Vec<_> = (0..OPENERS)
        .map(|_| {
            let p = path.clone();
            std::thread::spawn(move || {
                let protector: Arc<dyn FieldProtector> =
                    Arc::new(FixedProtector(SESSION_KEY_BYTES));
                Engine::open(&p, &FixedKey(DB_KEY_BYTES), protector, None).map(|_| ())
            })
        })
        .collect();
    for h in handles {
        h.join()
            .expect("opener thread")
            .expect("every concurrent open of the existing mirror succeeds");
    }
}
