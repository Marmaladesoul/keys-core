//! [`Engine`] — `SQLCipher`-backed `SQLite` handle.
//!
//! Holds an open [`rusqlite::Connection`] keyed via `PRAGMA key` using a
//! raw 32-byte key supplied by a [`KeyProvider`]. The engine never
//! derives a key from a passphrase — the input is already random bytes
//! sourced from the platform Keychain, so the raw-hex BLOB-literal
//! form (`PRAGMA key = "x'<hex>'"`) is used, bypassing `SQLCipher`'s
//! built-in PBKDF2 key derivation.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use keepass_core::CompositeKey;
use keepass_core::kdbx::{Kdbx, Unlocked};
use keepass_core::model::{Clock, SystemClock};
use keepass_core::protector::FieldProtector;
use rusqlite::{Connection, OpenFlags, TransactionBehavior};
use zeroize::Zeroizing;

use crate::error::EngineError;
use crate::events::{ChangeEvent, ConflictPayload, DataChangeObserver};
use crate::file_watcher::{FileWatcher, FileWatcherEvent, FileWatcherObserver};
use crate::fingerprint;
use crate::ingest;
use crate::kdf_cost::{KdfCost, KdfPolicy};
use crate::key_provider::{DbKey, KeyProvider};
use crate::migrations;
use crate::projection;
use crate::reconcile::{self, ParkConflictsResult};
use crate::save::{self, SelfWriteSignature};
use crate::strength::{self, Strength};
use crate::uuid_source::{RandomUuids, UuidSource};

/// How long a contended write waits for the mirror's single write lock
/// before giving up with "database is locked". Two processes share one App
/// Group mirror (the `AutoFill` extension and the main app), so a save in each
/// at once is expected; the loser should wait out the winner's short write,
/// not fail. Set explicitly at open so the window is our deliberate choice,
/// not whatever default the SQLite binding happens to install.
const MIRROR_BUSY_TIMEOUT_MS: u64 = 5_000;

// `impl Engine { ... }` blocks split across files by concern; each
// submodule contributes its slice of the engine's public method
// surface. The struct definition, lifecycle methods (`open` /
// `close` / `state` / observer + file-watcher wiring), persistence
// (`ingest_from_kdbx`, `save_to_kdbx`, signatures), and the small
// utility methods (`fingerprint`, `strength`, `emit`) stay here in
// `mod.rs` alongside the struct itself.
mod conflict;
mod mutations;
mod queries;
mod reveal;

pub(crate) use conflict::MERGE_REPROJECT_ATTEMPTS;

/// Lifecycle / health classification for an [`Engine`].
///
/// Surfaced via [`Engine::state`]. The variants form a small state
/// machine intended to cover both the local-file world (Phase 4
/// file-watcher integration) and the future cloud-storage world
/// (vaults backed by a remote provider that can be offline).
///
/// Variants are deliberately `#[non_exhaustive]` because the set
/// will grow — e.g. a future `Syncing` state for in-flight cloud
/// replication. Callers should treat unknown variants as
/// "non-Active": writes are not safe, reads are best-effort.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum VaultState {
    /// Engine fully operational. `SQLite` is open, and the underlying
    /// KDBX file (or remote backing store) is reachable. Writes are
    /// allowed.
    Active,
    /// `SQLite` is readable but the underlying KDBX file is missing or
    /// unreachable. Reads work; writes are gated. The exact reason
    /// is carried so UI can surface a useful message.
    Disconnected {
        /// Why the engine is disconnected — file missing, IO error,
        /// network unavailable for a cloud-backed vault, etc.
        reason: DisconnectReason,
    },
    /// Engine encountered an unrecoverable error. Caller must close
    /// and reopen.
    Error,
}

/// Why an [`Engine`] is in the [`VaultState::Disconnected`] state.
///
/// Variants are deliberately `#[non_exhaustive]` so cloud-storage
/// providers can add more without breaking matches.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum DisconnectReason {
    /// The KDBX file is missing from its expected on-disk path.
    FileMissing,
    /// The KDBX file is present but the engine couldn't read it
    /// (permissions, IO error, etc.). The payload is the diagnostic
    /// message.
    FileUnreadable(String),
    /// A cloud / remote backing store is currently unreachable.
    /// Reserved for the future cloud-storage work; not used by the
    /// local-file path.
    NetworkUnavailable,
    /// Anything else, with a diagnostic.
    Other(String),
}

/// How the mirror stands against the vault file at a path
/// ([`Engine::file_standing`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileStanding {
    /// The mirror holds no vault, so there is nothing to lose with the file.
    NothingHeld,
    /// There is no file at the path.
    Missing,
    /// The file isn't one the mirror has taken in: reconcile before saving.
    Changed,
    /// The mirror wrote, ingested or reconciled this file.
    Absorbed {
        /// Whether the mirror holds something the file lacks, so a save is due.
        owes_write: bool,
    },
}

/// A vault file reconciled into the mirror without a correspondence recorded.
#[derive(Debug, Clone)]
struct MergedFile {
    signature: crate::KdbxStateSignature,
    /// The correspondence recorded when it was merged. Another process on
    /// this mirror records a later one with its save, and what this file was
    /// found to hold then says nothing of the mirror since.
    recorded: Option<crate::KdbxStateSignature>,
}

/// `SQLCipher`-backed `SQLite` engine handle.
///
/// Construct via [`Engine::open`]. Drop via [`Engine::close`] (or just
/// let it fall out of scope — `Drop` on the inner [`Connection`] does
/// the same finalisation, but `close` lets callers observe any
/// finalisation error).
#[derive(Debug)]
pub struct Engine {
    conn: Connection,
    /// Per-vault HMAC key used to derive
    /// [`entry.password_fingerprint`](crate::fingerprint::fingerprint)
    /// values for duplicate-password detection. Generated on first
    /// open, persisted (encrypted at rest by `SQLCipher`) in the
    /// `setting` table under the `fingerprint_key` row, and reloaded
    /// on every subsequent open. Zeroed on drop.
    fingerprint_key: Zeroizing<[u8; 32]>,
    /// Session-key provider used by ingest (and the future reveal /
    /// mutation paths) to AES-GCM-wrap protected field plaintexts
    /// before they land in `entry_protected.wrapped_blob`.
    ///
    /// Same trait that `keepass-core::Kdbx::open` takes, so a single
    /// frontend-side implementation can drive both the in-memory
    /// kdbx wrap layer and the engine's persisted wrap. Stored as
    /// `Arc<dyn FieldProtector>` because the trait is also held by
    /// the unlocked Kdbx and by future per-thread reveal paths.
    field_protector: Arc<dyn FieldProtector>,
    /// Source of "now" for every timestamp this engine stamps
    /// (`modified_at`, `location_changed_at`, tombstone `deleted_at`,
    /// created/accessed times). Defaults to [`SystemClock`] via
    /// [`Engine::open`]; [`Engine::open_with_clock`] injects a fixed or
    /// scripted clock so tests and the keyhole fuzzer can drive LWW
    /// reconciliation deterministically (force same-second ties, pin an
    /// exact winner) instead of leaning on `sleep` between mutations.
    /// Resolved once per mutation via [`Engine::now_ms`] and threaded as
    /// an explicit `now` into the `mutations` layer — peer-adopted
    /// stamps still come verbatim from the peer, never re-derived here.
    clock: Arc<dyn Clock>,
    /// Source of fresh entity ids for entry / group / recycle-bin
    /// creation. Defaults to [`RandomUuids`] via [`Engine::open`];
    /// [`Engine::open_with_clock`] injects it alongside the clock so the
    /// keyhole fuzzer can mint *deterministic* ids ([`SeededUuids`]) and
    /// thereby replay a failing run rather than merely preserve it.
    /// Resolved via [`Engine::next_uuid`] and threaded as an explicit
    /// `new_uuid` into the `mutations` layer — peer-adopted ids still
    /// come verbatim from the peer.
    uuid_src: Arc<dyn UuidSource>,
    /// Shared lifecycle / signature state that the optional
    /// [`FileWatcher`] observer needs read/write access to from another
    /// thread. The engine reads through this on every call; the file-
    /// watcher internal observer (when one is wired) takes the lock to
    /// flip `state` between `Active` and `Disconnected` and to consume
    /// the self-write signature.
    shared: Arc<Mutex<EngineShared>>,
    /// Optional change observer. Phase 4.2/4.3 — set via
    /// [`Engine::set_observer`], cleared via [`Engine::clear_observer`].
    /// When `Some`, mutation methods invoke
    /// [`DataChangeObserver::on_event`] **synchronously on the mutation
    /// thread** after the transaction commits. Observers must be cheap
    /// (e.g. push to a channel) — a frontend that wants async dispatch
    /// adapts inside its impl.
    observer: Option<Arc<dyn DataChangeObserver>>,
    /// Where every file the mirror comes to correspond with is reported
    /// ([`Engine::set_persistence_tap`]); `None` until one is set.
    persistence_tap: Option<crate::save::PersistenceTap>,
    /// The vault file this engine last reconciled into its mirror, until it
    /// next records a correspondence (a save, an ingest,
    /// a settling reconcile). A reconcile that keeps local changes or holds a
    /// conflict absorbs the file without corresponding with it, so it records
    /// no signature; this is what lets a save replace that file anyway (the
    /// save precondition, `save::ensure_replaceable`). In memory only: a new
    /// process reconciles again before it saves over such a file.
    merged_file: Option<MergedFile>,
    /// What the last file reconciled holds less of than the mirror, though no
    /// write is owed for it. Nothing once this engine writes or ingests the
    /// file.
    file_shortfall: crate::FileShortfall,
    /// The vault file, where [`Engine::file_is_short`]. In memory only: the
    /// next process reconciles that file again, as no signature is recorded
    /// for it.
    short_file: Option<crate::VouchedFile>,
    /// Optional file watcher. When `Some`, the engine registers an
    /// internal [`FileWatcherObserver`] on it during
    /// [`Engine::open`] that translates [`FileWatcherEvent`]s into
    /// state transitions and into a trigger to call
    /// `reconcile_with_disk_park_conflicts`. Kept on the struct so its
    /// lifetime is tied to the engine's — dropping the engine drops
    /// the watcher.
    file_watcher: Option<Arc<dyn FileWatcher>>,
    /// Active conflict payloads, keyed by [`ConflictPayload::id`].
    /// Stashed by `held_conflict_payload` when the resolver opens
    /// and consumed by `apply_conflict_resolution`.
    /// Held behind an [`Arc<Mutex<_>>`] so the trigger
    /// path (and future async resolution flows) can mutate it
    /// without taking the whole engine lock.
    pending_conflicts: Arc<Mutex<HashMap<i64, ConflictPayload>>>,
    /// Sibling stash of [`PendingConflictContext`] entries keyed by
    /// the same id. Holds the merge outcome, both pre-merge vaults,
    /// the already-unlocked disk [`Kdbx`], and the disk bytes —
    /// everything `apply_conflict_resolution` (task 4.7) needs to
    /// drive `keepass_merge::apply_merge` and re-ingest without
    /// re-running the merge or re-asking the caller for the
    /// composite key. Kept on a separate stash from
    /// [`Self::pending_conflicts`] because the context contains
    /// non-`Clone` types ([`Kdbx<Unlocked>`]) that the public payload
    /// (cloneable, FFI-friendly) deliberately doesn't.
    pending_conflict_contexts:
        Arc<Mutex<HashMap<i64, crate::conflict_resolution::PendingConflictContext>>>,
}

/// Optional callback the frontend installs so the engine's
/// file-watcher observer can drive a `reconcile_with_disk_park_conflicts`
/// call without holding the composite key or vault path itself.
///
/// The watcher calls [`ReconcileTrigger::trigger`] on every
/// post-self-write-filter `ContentChanged` event. The implementation
/// dispatches to whatever long-running flow the frontend uses to
/// supply the composite key (typically a queued task on the UI
/// thread that hits the session store). Implementations must be
/// cheap — they're called from the watcher's internal thread.
///
/// Per the 2026-05-16 standing orders, the file-watcher path is
/// **silent on failure**: if the frontend's trigger returns an
/// error it should transition the engine state to
/// [`VaultState::Disconnected`] with
/// [`DisconnectReason::Other`] carrying the diagnostic, rather than
/// emitting a dedicated change event.
pub trait ReconcileTrigger: Send + Sync + std::fmt::Debug {
    /// Fire whatever flow the frontend uses to call
    /// [`Engine::reconcile_with_disk_park_conflicts`].
    fn trigger(&self);
}

/// Shared engine state that's also written from a non-engine thread
/// (the file watcher's observer callback). Held inside an
/// `Arc<Mutex<…>>`, with the engine taking the lock for every read /
/// write. The lock scope is intentionally narrow — no SQL runs under
/// the lock, only field shuffling — so contention with the file
/// watcher's brief writes is negligible.
#[derive(Debug)]
struct EngineShared {
    /// Current lifecycle / health state. See [`VaultState`].
    state: VaultState,
    /// `(mtime, size)` of the most recent KDBX file written by
    /// [`Engine::save_to_kdbx`], or `None` if this engine has never
    /// written one. Consumed by [`Engine::consume_self_write_signature`]
    /// and by the internal file-watcher observer to distinguish our own
    /// writes from foreign edits.
    last_self_write: Option<SelfWriteSignature>,
    /// Number of `ContentChanged` events that survived the self-
    /// write filter. Bumped on every external change the watcher
    /// reports, regardless of whether a [`ReconcileTrigger`] is
    /// registered. Test-visible via
    /// [`Engine::pending_reconcile_calls_for_test`].
    pending_reconcile_calls: u64,
    /// Optional reconcile trigger installed via
    /// [`Engine::set_reconcile_trigger`]. The internal file-watcher
    /// observer fires it on every post-self-write-filter
    /// `ContentChanged` event.
    reconcile_trigger: Option<Arc<dyn ReconcileTrigger>>,
}

/// Internal [`FileWatcherObserver`] installed by [`Engine::open`] when a
/// `FileWatcher` is supplied. Translates file-watcher events into engine
/// state transitions and reconcile calls.
///
/// Self-write filtering happens here (engine-side filter, per the
/// 2026-05-16 decision): on `ContentChanged`, we stat the file and
/// compare against the engine's stored
/// [`SelfWriteSignature`](crate::SelfWriteSignature). If it matches, the
/// event is suppressed.
#[derive(Debug)]
struct EngineFileWatcherObserver {
    shared: Arc<Mutex<EngineShared>>,
}

impl FileWatcherObserver for EngineFileWatcherObserver {
    fn on_event(&self, event: FileWatcherEvent) {
        match event {
            FileWatcherEvent::ContentChanged { mtime, size } => {
                // Engine-side self-write filter. If the watcher reported
                // the post-event (mtime, size) and it matches our last
                // self-write signature, this `ContentChanged` is our
                // own atomic rename — suppress and consume the
                // signature. Cloud-provider watchers that can't observe
                // filesystem metadata pass `None`/`None`; in that case
                // we always proceed (no self-write can have happened on
                // a cloud-managed file from our process anyway).
                let mut guard = self.shared.lock().unwrap();
                if let (Some(mt), Some(sz), Some(sig)) = (mtime, size, guard.last_self_write)
                    && mt == sig.mtime
                    && sz == sig.size
                {
                    guard.last_self_write = None;
                    return;
                }
                guard.pending_reconcile_calls += 1;
                // Fire the frontend-registered reconcile trigger, if
                // any. The trigger is responsible for gathering the
                // composite key + vault path and calling
                // `Engine::reconcile_with_disk_park_conflicts`. We clone the
                // Arc and drop the guard before invocation so the
                // trigger can re-enter the engine without deadlocking.
                let trigger = guard.reconcile_trigger.clone();
                drop(guard);
                if let Some(t) = trigger {
                    t.trigger();
                }
            }
            FileWatcherEvent::Unavailable { reason } => {
                let mut guard = self.shared.lock().unwrap();
                guard.state = VaultState::Disconnected {
                    reason: DisconnectReason::FileUnreadable(reason),
                };
            }
            FileWatcherEvent::Available => {
                let mut guard = self.shared.lock().unwrap();
                guard.state = VaultState::Active;
            }
            FileWatcherEvent::ConflictMarker { .. } => {
                // Reserved for future cloud-provider impls. No-op for
                // now — the reconcile path will surface this via a
                // dedicated ChangeEvent variant.
            }
        }
    }
}

/// How many sealed blobs [`Engine::session_key_status`] opens before it
/// concludes the sidecar and the live session key correspond. More than
/// one so a sidecar left *mixed* by a mid-session key rotation is caught
/// rather than sampled around; small enough that the probe stays a
/// constant-time addition to open.
const SESSION_KEY_PROBE_SAMPLE: i64 = 8;

/// Whether the sidecar's sealed protected fields still open under the
/// session key the [`FieldProtector`] hands out *right now*.
///
/// The sidecar's protected columns (`entry_protected.wrapped_blob`) are
/// AES-GCM-sealed under a key the platform supplies out-of-band — on a
/// desktop client, one wrapped by a hardware keystore. That key can be
/// rotated out from under a populated sidecar (a keystore reset, a
/// re-provisioned enclave key), and until now the mismatch was **not
/// observable at open**: the `SQLCipher` mirror opened fine and the
/// first failure landed much later, on a reveal, a merge or a save.
///
/// [`Engine::session_key_status`] makes it observable, and — critically
/// — makes the three outcomes *distinguishable*, so a consumer can
/// never answer an ambiguous signal with a destructive action:
///
/// * [`Matches`](SessionKeyStatus::Matches) — a sealed blob opened; the
///   sidecar and the live key correspond.
/// * [`Rotated`](SessionKeyStatus::Rotated) — a sealed blob failed to
///   open under a key the protector *did* successfully produce. The
///   sidecar's protected half is unreadable and only a rebuild from the
///   KDBX can restore it.
/// * [`NoProtectedData`](SessionKeyStatus::NoProtectedData) — the
///   sidecar holds no sealed blob to test against, so there is nothing
///   that could be stale.
///
/// A protector that cannot produce a key at all is NOT a variant here:
/// it is an `Err`. "The keystore was momentarily unavailable" and "the
/// key changed" are different facts, and collapsing them is what lets a
/// transient failure masquerade as a rotation.
/// Deliberately NOT `#[non_exhaustive]`: this enum gates a destructive
/// remedy, so a new variant must break every consumer that acts on it
/// rather than falling into someone's catch-all arm.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionKeyStatus {
    /// A sealed blob opened under the current session key.
    Matches,
    /// A sealed blob would not open under the current session key.
    Rotated,
    /// The sidecar has no sealed protected fields to test.
    NoProtectedData,
}

impl Engine {
    /// Open (or create) a `SQLCipher`-encrypted `SQLite` database at `path`.
    ///
    /// Asks `key_provider` for the 32-byte raw key once, applies it via
    /// `PRAGMA key`, then runs a sanity query against `sqlite_master`
    /// to validate the key. A wrong key surfaces as
    /// [`EngineError::WrongKey`].
    ///
    /// If `path` does not exist the file is created. Parent directories
    /// must already exist — the engine does not `mkdir -p`.
    ///
    /// # Errors
    ///
    /// - [`EngineError::KeyProvider`] if the provider can't produce a key.
    /// - [`EngineError::WrongKey`] if the supplied key doesn't decrypt
    ///   the existing database.
    /// - [`EngineError::Sqlite`] for any other rusqlite-level failure.
    /// - [`EngineError::Io`] currently unused on this path but reserved.
    pub fn open(
        path: &Path,
        key_provider: &dyn KeyProvider,
        field_protector: Arc<dyn FieldProtector>,
        file_watcher: Option<Arc<dyn FileWatcher>>,
    ) -> Result<Self, EngineError> {
        Self::open_with_clock(
            path,
            key_provider,
            field_protector,
            file_watcher,
            Arc::new(SystemClock),
            Arc::new(RandomUuids),
        )
    }

    /// Like [`Engine::open`] but with an injected [`Clock`] and
    /// [`UuidSource`].
    ///
    /// Production callers use [`Engine::open`] (which supplies
    /// [`SystemClock`] + [`RandomUuids`]). Tests and the keyhole fuzzer
    /// pass a fixed/scripted clock so the timestamps that drive LWW
    /// reconciliation (`modified_at`, `location_changed_at`, tombstone
    /// `deleted_at`) are deterministic, and a [`SeededUuids`] source so
    /// entity ids replay too — together that makes a fuzz run
    /// byte-reproducible (replay, not just preserve-on-failure).
    ///
    /// [`SeededUuids`]: crate::uuid_source::SeededUuids
    ///
    /// The clock and id source apply only to *local* mutations through
    /// this engine; peer stamps and ids adopted during `ingest_peer`
    /// come verbatim from the peer and are never re-derived here.
    ///
    /// # Errors
    ///
    /// Same as [`Engine::open`].
    pub fn open_with_clock(
        path: &Path,
        key_provider: &dyn KeyProvider,
        field_protector: Arc<dyn FieldProtector>,
        file_watcher: Option<Arc<dyn FileWatcher>>,
        clock: Arc<dyn Clock>,
        uuid_src: Arc<dyn UuidSource>,
    ) -> Result<Self, EngineError> {
        let key = key_provider.acquire_db_key()?;
        Self::open_with_key(path, &key, field_protector, file_watcher, clock, uuid_src)
    }

    /// [`Engine::open_with_clock`] under a key already acquired.
    fn open_with_key(
        path: &Path,
        key: &DbKey,
        field_protector: Arc<dyn FieldProtector>,
        file_watcher: Option<Arc<dyn FileWatcher>>,
        clock: Arc<dyn Clock>,
        uuid_src: Arc<dyn UuidSource>,
    ) -> Result<Self, EngineError> {
        let mut conn = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_CREATE,
        )?;

        apply_key(&conn, key)?;

        // Sanity-query `sqlite_master`. On an existing file with a
        // wrong key, `SQLCipher` returns `SQLITE_NOTADB` the moment it
        // tries to decrypt the first page. On a brand-new file the
        // master table is empty but legible — no error — and the run
        // through `apply_pending` below performs the first page write
        // that binds the chosen key to the file's encrypted header.
        match conn.query_row("SELECT count(*) FROM sqlite_master", [], |row| {
            row.get::<_, i64>(0)
        }) {
            Ok(_) => {}
            Err(err) if is_wrong_key(&err) => return Err(EngineError::WrongKey),
            Err(err) => return Err(EngineError::Sqlite(err)),
        }

        // Enforce declared foreign-key constraints. SQLite ships with
        // FK enforcement OFF by default for legacy reasons; the engine
        // unconditionally opts in.
        conn.execute_batch("PRAGMA foreign_keys = ON")?;

        // Switch to write-ahead-log journalling. WAL is materially
        // better for concurrent reader+writer workloads — the AutoFill
        // case (extension reads the App Group SQLite while the main
        // app writes) is exactly the shape WAL is designed for.
        //
        // `journal_mode = WAL` is a persistent file-level setting: once
        // applied, the database stays in WAL mode until something flips
        // it back. Re-running this on every open is a no-op when the
        // file is already WAL, so the call is idempotent and cheap.
        //
        // Side-effect to be aware of when debugging: WAL mode creates
        // two sidecar files next to the main database
        // (`<base>.sqlite-wal` and `<base>.sqlite-shm`) — these appear
        // in the App Group container alongside `<sha256>.keys.sqlite`
        // and are part of the on-disk state. A pre-WAL rollback-journal
        // file (`<base>.sqlite-journal`) is dropped automatically on
        // the first WAL-mode write.
        conn.execute_batch("PRAGMA journal_mode = WAL")?;

        // WAL still allows only one writer at a time. Begin every write
        // transaction as IMMEDIATE so it takes the write lock at BEGIN —
        // where SQLite's busy handler runs and will wait up to the busy
        // timeout — instead of as a DEFERRED read that upgrades to a write
        // mid-transaction, which fails at once because the handler is never
        // entered on an in-transaction lock upgrade. Read-only transactions
        // opt back to DEFERRED individually (see `mutations::entry_revision`)
        // so a plain read never takes the write lock. Set before
        // `apply_pending` so two processes opening the same fresh mirror
        // serialise their *migrations* through the write lock, and the
        // applier re-reads the schema version under it rather than applying a
        // migration twice. (The later `ensure_fingerprint_key` read-then-
        // insert is not yet serialised the same way: two fresh opens can race
        // it, one failing its open with a constraint error that works on
        // retry — tracked as a follow-up, nothing is overwritten.)
        conn.set_transaction_behavior(TransactionBehavior::Immediate);
        conn.busy_timeout(Duration::from_millis(MIRROR_BUSY_TIMEOUT_MS))?;

        migrations::apply_pending(&mut conn)?;

        let fingerprint_key = ensure_fingerprint_key(&mut conn)?;

        let shared = Arc::new(Mutex::new(EngineShared {
            state: VaultState::Active,
            last_self_write: None,
            pending_reconcile_calls: 0,
            reconcile_trigger: None,
        }));

        // If a file watcher was supplied, register the engine's internal
        // observer on it now. The observer carries an `Arc` clone of
        // `shared`, so subsequent state transitions land on this engine's
        // state machine.
        if let Some(watcher) = file_watcher.as_ref() {
            let observer = Arc::new(EngineFileWatcherObserver {
                shared: Arc::clone(&shared),
            });
            watcher.set_observer(Some(observer));
        }

        let engine = Self {
            conn,
            fingerprint_key,
            field_protector,
            clock,
            uuid_src,
            shared,
            observer: None,
            persistence_tap: None,
            merged_file: None,
            file_shortfall: crate::FileShortfall::default(),
            short_file: None,
            file_watcher,
            pending_conflicts: Arc::new(Mutex::new(HashMap::new())),
            pending_conflict_contexts: Arc::new(Mutex::new(HashMap::new())),
        };
        // Note: `VaultUnlocked` is *not* emitted here — no observer is
        // wired yet. Callers that want the event should set an observer
        // first and then emit it themselves, or we could fire after a
        // subsequent `set_observer`. The trait predates the open call,
        // so this is by design.
        Ok(engine)
    }

    /// Replace this engine's vault tables with the contents of `kdbx`.
    ///
    /// Walks groups → entries → history → attachments, `INSERTing` rows
    /// in a single transaction. Computes the strength bucket, entropy
    /// estimate, and HMAC fingerprint of every entry's password.
    /// AES-GCM-wraps every protected field plaintext under a session
    /// key fetched from this engine's [`FieldProtector`] and writes the
    /// blob to `entry_protected`. Splits the entry's tag list into
    /// distinct rows in `tag` / `entry_tag`. Content-addresses
    /// attachment bytes via SHA-256 into `attachment_blob`.
    ///
    /// Replaces the mirror: the pre-walk step `DELETE`s every vault row,
    /// so re-ingesting the same vault yields the same final state. That
    /// is only lossless while the mirror owes the file nothing, so an
    /// ingest over a dirty mirror is refused (see Errors).
    ///
    /// `kdbx` must be the content of the vault file the mirror tracks:
    /// the ingest is a correspondence point, settling the persistence
    /// watermark ([`Engine::persistence_state`]) in its own transaction.
    /// Recording the file's signature is separate — call
    /// [`Engine::record_ingested_kdbx_signature`] afterwards so a later
    /// open can skip the ingest. Schema (tables, indices, triggers, settings)
    /// is preserved.
    ///
    /// A file whose root group has no UUID is given its stamped
    /// identity ([`crate::identity::file_identity`]); the watermark is
    /// then left owing a write, so the caller's next flush records that
    /// identity in the file.
    ///
    /// Phase 2.4 / 2.5 will land the reverse direction (projection +
    /// serialise). Mutation semantics — adding / editing / deleting a
    /// single entry without rewriting the whole table — are Phase 4.
    ///
    /// # Errors
    ///
    /// - [`EngineError::Ingest`] wrapping an
    ///   [`crate::IngestError::Kdbx`] if the kdbx side refuses to
    ///   expose plaintext-protected vault contents.
    /// - [`EngineError::Ingest`] wrapping an
    ///   [`crate::IngestError::Wrap`] /
    ///   [`crate::IngestError::SessionKey`] if the wrap pass fails.
    /// - [`EngineError::Sqlite`] for transaction / INSERT failures.
    /// - [`EngineError::MirrorOwesWrite`] if the mirror's persistence
    ///   watermark is dirty. An ingest *replaces* the mirror, which is
    ///   lossless only when the mirror owes the file nothing; over a
    ///   dirty mirror it would silently discard content the file has
    ///   never seen. Nothing is touched when this is returned.
    ///
    /// A held conflict owes the file nothing, so it doesn't refuse this. If
    /// the file no longer has its entry, the version held goes with it: merge
    /// instead ([`Self::reconcile_with_disk_park_conflicts`]) where one may be
    /// held.
    ///
    /// - [`EngineError::OtherKeyFactors`] if the mirror recorded key factors
    ///   and `kdbx` wasn't opened under them, at the salt it recorded. A file
    ///   another app saved under a new one goes through
    ///   [`Self::ingest_vault_file`], which has the key to tell with.
    pub fn ingest_from_kdbx(&mut self, kdbx: &Kdbx<Unlocked>) -> Result<(), EngineError> {
        self.ensure_accepts(&crate::save::KeyFactorRecord::of(kdbx)?)?;
        self.replace_mirror(kdbx)
    }

    /// Replace the mirror with `kdbx`, the vault's file as `file` read it and
    /// `key` opened it, and record both: [`Self::ingest_from_kdbx`] for a file
    /// on disk.
    ///
    /// # Errors
    ///
    /// [`EngineError::OtherKeyFactors`] if `key` isn't the one the mirror
    /// recorded, before anything else is judged. Otherwise as
    /// [`Self::ingest_from_kdbx`].
    pub fn ingest_vault_file(
        &mut self,
        kdbx: &Kdbx<Unlocked>,
        file: crate::save::VouchedFile,
        key: &CompositeKey,
    ) -> Result<(), EngineError> {
        self.check_factors(kdbx, key, None)?;
        self.replace_mirror(kdbx)?;
        self.record_ingested_kdbx_signature(file, kdbx)
    }

    fn replace_mirror(&mut self, kdbx: &Kdbx<Unlocked>) -> Result<(), EngineError> {
        let outcome = ingest::ingest(
            &mut self.conn,
            &self.fingerprint_key,
            &*self.field_protector,
            kdbx,
        )?;
        // Bulk events — one per kind. Frontends rebuilding from scratch
        // react once per kind rather than per row.
        if !outcome.group_uuids.is_empty() {
            self.emit(ChangeEvent::GroupsAdded(outcome.group_uuids));
        }
        if !outcome.entry_uuids.is_empty() {
            self.emit(ChangeEvent::EntriesAdded(outcome.entry_uuids));
        }
        Ok(())
    }

    /// Project this engine's `SQLite` mirror back into a
    /// [`keepass_core::model::Vault`].
    ///
    /// Inverse of [`Engine::ingest_from_kdbx`]. Reads every group,
    /// entry, protected-field blob, attachment, tag, and history
    /// snapshot row inside a single read transaction; AES-GCM-unwraps
    /// protected blobs under this engine's
    /// [`keepass_core::protector::FieldProtector`] so the returned
    /// [`keepass_core::model::Vault`] carries plaintext on
    /// [`Entry::password`](keepass_core::model::Entry::password) and on
    /// each protected
    /// [`CustomField::value`](keepass_core::model::CustomField::value).
    /// That's the shape the upcoming serialise path (task 2.5)
    /// consumes, and the shape round-trip property tests (task 2.7)
    /// compare against.
    ///
    /// The projected vault carries the full `Meta` block (every
    /// scalar, `custom_icons`, `custom_data`, `memory_protection`,
    /// `unknown_xml`) and `deleted_objects` — all reconstituted from
    /// the migration-0003 persistence layer. The save path can install
    /// the projection on a fresh `Kdbx<Unlocked>` handle without losing
    /// any metadata.
    ///
    /// # Errors
    ///
    /// - [`EngineError::Projection`] wrapping
    ///   [`crate::ProjectionError::Unwrap`] if a protected blob fails
    ///   AES-GCM open under the session key.
    /// - [`EngineError::Projection`] wrapping
    ///   [`crate::ProjectionError::SessionKey`] if the protector
    ///   refuses to release a session key.
    /// - [`EngineError::Projection`] wrapping
    ///   [`crate::ProjectionError::SchemaInvariant`] if the persisted
    ///   shape violates an invariant the projection relies on (e.g.
    ///   no root group).
    /// - [`EngineError::Sqlite`] for `SELECT` failures.
    pub fn project_to_vault(&self) -> Result<keepass_core::model::Vault, EngineError> {
        projection::project(&self.conn, &*self.field_protector)
    }

    /// SHA-256 digest of the vault's user-visible content over the
    /// projected vault: [`keepass_merge::vault_content_digest`] plus each
    /// group's and entry's content facets (colours, auto-type, unknown
    /// XML, ...), which the engine converges through its facet bundle.
    /// Two replicas that have genuinely converged produce equal digests;
    /// any user-visible divergence (fields, location, icons, group tree,
    /// recycle-bin state, content facets, a group's expiry) produces
    /// different ones.
    /// History, timestamps (but for a group's expiry), tombstones and
    /// usage/view state are excluded —
    /// see the keepass-merge module docs for the rest of the contract.
    ///
    /// Deterministic per `keepass-merge` build, **not** stable across
    /// releases: compare digests from the same build, never persist
    /// them. Driving consumer is keyhole's sync-convergence assertions.
    ///
    /// # Errors
    ///
    /// Propagates [`Self::project_to_vault`]'s errors — projection
    /// invariant violations and `SELECT` failures.
    pub fn content_digest(&self) -> Result<[u8; 32], EngineError> {
        crate::facets::vault_digest(&self.project_to_vault()?)
    }

    /// Project the engine's `SQLite` mirror into a fresh
    /// [`keepass_core::model::Vault`], splice it into `kdbx`,
    /// re-encrypt under `kdbx`'s existing crypto envelope, and
    /// atomically write the resulting bytes to `path`.
    ///
    /// Records the post-write `(mtime, size)` on `self` as a
    /// [`SelfWriteSignature`], readable via
    /// [`Engine::last_self_write`]. Task 2.6 lands the consumer that
    /// matches an observed change against this signature so the
    /// watcher can suppress fires from our own writes.
    ///
    /// ## Meta preservation
    ///
    /// Since migration 0003, every
    /// [`keepass_core::model::Meta`] field is persisted in `SQLite`, so
    /// the projection reconstitutes the meta block in full. The live
    /// `kdbx` handle's vault contents (entries, groups, meta) are
    /// replaced wholesale by the projection — no splice required.
    ///
    /// ## Atomic write
    ///
    /// Bytes are written to a tempfile, flushed and `sync_all`'d, then
    /// `rename(2)`'d over `path`. The tempfile lives in `temp_dir` when
    /// supplied, otherwise in `path`'s parent directory. The parent
    /// directory is then `sync_all`'d on a best-effort basis to make
    /// the directory entry durable.
    ///
    /// Pass `Some(temp_dir)` when the caller can write the destination
    /// file but not arbitrary siblings of it — e.g. sandboxed macOS
    /// frontends saving to iCloud Drive, where the security-scoped
    /// bookmark grants write to the kdbx file only. The override must
    /// live on the same filesystem volume as `path` (rename is not
    /// cross-volume atomic). Pass `None` for non-sandboxed callers to
    /// keep the historical sibling-tempfile behaviour.
    ///
    /// ## Vault identity
    ///
    /// `kdbx` is only an envelope (its contents are replaced wholesale), so
    /// this method can't tell which vault `path` holds. A caller that opened
    /// the file at `path` as the template — i.e. is about to overwrite it —
    /// must first gate on [`Self::ensure_same_replica`] with that file's
    /// [`crate::identity::file_identity`] and Meta custom data, or it may
    /// overwrite a different vault, or the other kind of vault (keys-ffi's
    /// save and re-key do).
    ///
    /// ## The file must be one the mirror has absorbed
    ///
    /// The save never replaces a vault file whose changes the mirror hasn't
    /// taken in: that would silently drop what another writer put there. So
    /// what is at `path`, as stat'd just before the rename, must be one of:
    ///
    /// - the file this mirror last corresponded with
    ///   ([`Self::kdbx_state_signature`]): the one it last ingested, saved,
    ///   or settled with;
    /// - the file this engine last reconciled into its mirror
    ///   ([`Self::reconcile_with_disk_park_conflicts`]), which absorbs a file
    ///   even when it keeps local changes or holds a conflict and so records
    ///   no correspondence;
    /// - any file, when the mirror is unsigned: it has never corresponded
    ///   with a vault file, so this is its first save, the one that makes
    ///   the file its own;
    /// - no file at all: the save replaces nothing.
    ///
    /// Otherwise it refuses with [`EngineError::VaultFileChanged`], having
    /// written nothing; reconcile with the file and save again.
    ///
    /// # Errors
    ///
    /// - [`EngineError::MirrorNeedsRebuild`] if the mirror predates facet
    ///   capture ([`Self::ensure_facets_captured`]); nothing is written.
    /// - [`EngineError::VaultFileChanged`] if the file at `path` is not one
    ///   the mirror has absorbed (above).
    /// - [`EngineError::OtherKeyFactors`] if `kdbx` was opened under other key
    ///   factors than the mirror recorded; nothing is written.
    /// - [`EngineError::Projection`] if projection fails.
    /// - [`EngineError::Serialise`] if `keepass-core`'s `save_to_bytes`
    ///   rejects the spliced vault.
    /// - [`EngineError::Io`] for tempfile creation / write / rename /
    ///   stat failures.
    /// - [`EngineError::SaveWrittenNotRecorded`] if the bytes DID reach `path`
    ///   but a post-write bookkeeping step then failed: the save landed, only
    ///   its recording did not. Do not treat it as "nothing
    ///   written" (see the variant's own note).
    pub fn save_to_kdbx(
        &mut self,
        path: &Path,
        kdbx: &mut Kdbx<Unlocked>,
        temp_dir: Option<&Path>,
    ) -> Result<(), EngineError> {
        save::save(self, path, kdbx, temp_dir)?;
        self.emit(ChangeEvent::SaveCompleted);
        Ok(())
    }

    /// Rotate the vault's key material and re-encrypt the KDBX so it
    /// opens **only** under `new_key`, with contents byte-preserved.
    ///
    /// This is the engine half of the vault re-key primitive that
    /// underpins the revoke / lost-device / share-revoke paths: given an
    /// unlocked vault, it rotates the on-disk file's crypto envelope so
    /// the key material `kdbx` was unlocked with no longer decrypts the
    /// result.
    ///
    /// `kdbx` must be a handle opened under the vault's **current** key
    /// (callers obtain it exactly as for [`Self::save_to_kdbx`] — open
    /// the on-disk file under the current password/keyfile). Requiring a
    /// current-key handle is what makes re-key *fail closed*: you cannot
    /// rotate a vault you can't already open, so a wrong current key
    /// surfaces as an open failure upstream rather than a silent re-key
    /// to the wrong material.
    ///
    /// `new_key` is the rotated [`CompositeKey`] the file is re-encrypted
    /// under. The primitive is deliberately **key-material-agnostic** at
    /// this seam: it accepts a composite key, not a password or keyfile,
    /// so the same path serves a password-only rotation today and a
    /// password-plus-keyfile rotation once mandated keyfiles land —
    /// neither requires changing this method.
    ///
    /// Mechanics (delegated to
    /// [`Kdbx::rekey`](keepass_core::kdbx::Kdbx::rekey) on the save
    /// path): a fresh master seed, a fresh encryption IV, and a fresh
    /// KDF salt (KDBX4) / transform seed (KDBX3) are generated from the
    /// OS CSPRNG, and the transformed key is re-derived against
    /// `new_key`. Because the master seed and KDF salt both change, an
    /// attacker holding the *old* file learns nothing reusable even if
    /// they later recover `new_key`.
    ///
    /// The mirror is the source of truth for content: the projected
    /// `SQLite` state is what gets serialised, so entries / groups /
    /// protected fields are preserved exactly as [`Self::save_to_kdbx`]
    /// preserves them. Records the same post-write signatures as a plain
    /// save; emits [`ChangeEvent::SaveCompleted`].
    ///
    /// As for [`Self::save_to_kdbx`], a caller re-keying the file at `path`
    /// in place gates on [`Self::ensure_same_replica`] first, and the file
    /// must be one the mirror has absorbed.
    ///
    /// # Errors
    ///
    /// - [`EngineError::MirrorNeedsRebuild`],
    ///   [`EngineError::VaultFileChanged`] and
    ///   [`EngineError::OtherKeyFactors`] as for [`Self::save_to_kdbx`].
    /// - [`EngineError::Projection`] if projecting the mirror fails.
    /// - [`EngineError::Serialise`] if the re-key KDF step or
    ///   `keepass-core`'s `save_to_bytes` rejects the vault.
    /// - [`EngineError::Io`] for tempfile / write / rename / stat
    ///   failures (the original file is left intact on a write failure,
    ///   exactly as for [`Self::save_to_kdbx`]).
    /// - [`EngineError::SaveWrittenNotRecorded`] as for [`Self::save_to_kdbx`].
    pub fn rekey_to_kdbx(
        &mut self,
        path: &Path,
        kdbx: &mut Kdbx<Unlocked>,
        new_key: &CompositeKey,
        temp_dir: Option<&Path>,
    ) -> Result<(), EngineError> {
        let opened = crate::save::KeyFactorRecord::of(kdbx)?;
        save::save_rekeyed(self, path, kdbx, &opened, new_key, temp_dir)?;
        self.emit(ChangeEvent::SaveCompleted);
        Ok(())
    }

    /// Re-key the vault's file back to `recorded_key`, the key this mirror
    /// recorded, whatever `kdbx` was opened under: the end of
    /// [`Self::reconcile_after_key_change`] on
    /// [`EndOn::Recorded`](crate::save::EndOn::Recorded), which merges that
    /// file first.
    ///
    /// # Errors
    ///
    /// [`EngineError::OtherKeyFactors`] if `recorded_key` isn't the one the
    /// mirror recorded. Otherwise as [`Self::rekey_to_kdbx`].
    pub fn restore_recorded_key(
        &mut self,
        path: &Path,
        kdbx: &mut Kdbx<Unlocked>,
        recorded_key: &CompositeKey,
        temp_dir: Option<&Path>,
    ) -> Result<(), EngineError> {
        let held =
            crate::save::KeyFactorRecord::opened_by(recorded_key, &read_key_factors(&self.conn)?)?
                .ok_or(EngineError::OtherKeyFactors)?;
        save::save_rekeyed(self, path, kdbx, &held, recorded_key, temp_dir)?;
        self.emit(ChangeEvent::SaveCompleted);
        Ok(())
    }

    /// The settings to mint a new envelope for this vault with, for
    /// [`Self::save_to_new_kdbx`]: the KDF settings this mirror recorded for
    /// its vault file ([`Self::recorded_kdf_cost`]), so the new file costs
    /// the same to open and the vault's peers still accept it.
    ///
    /// # Errors
    ///
    /// [`EngineError::MirrorKdfUnknown`] if the mirror recorded none, and
    /// [`EngineError::MirrorNeedsRebuild`] as for [`Self::save_to_kdbx`],
    /// so neither costs a derivation.
    pub fn new_envelope_settings(&self) -> Result<crate::save::NewEnvelopeSettings, EngineError> {
        self.ensure_facets_captured()?;
        Ok(crate::save::NewEnvelopeSettings {
            kdf: crate::meta::read_kdf_params(&self.conn)?,
            accepted: read_key_factors(&self.conn)?,
        })
    }

    /// Write this mirror to a **new** KDBX file at `path` in `envelope`
    /// ([`crate::save::NewEnvelopeSettings::mint`]): the save for a vault
    /// whose file is gone, which [`Self::save_to_kdbx`] can't serve because
    /// its envelope comes from an existing file.
    ///
    /// The new file is the same vault: the projection carries the root
    /// group's UUID, the Meta block, history and tombstones. `role` says
    /// whether it is the vault's file from now on or a copy.
    ///
    /// A file already at `path` is never opened or replaced, whatever it is.
    ///
    /// The envelope must be keyed by the vault's own key, whichever `role`,
    /// or [`EngineError::OtherKeyFactors`]. Only a mirror that recorded none
    /// can't tell, and then a mistyped password produces a vault only that
    /// typo opens.
    ///
    /// # Errors
    ///
    /// [`EngineError::Io`] with [`std::io::ErrorKind::AlreadyExists`] if a
    /// file is at `path`; nothing is written. Otherwise as
    /// [`Self::save_to_kdbx`].
    pub fn save_to_new_kdbx(
        &mut self,
        path: &Path,
        envelope: &mut crate::save::NewEnvelope,
        role: crate::save::NewFileRole,
        temp_dir: Option<&Path>,
    ) -> Result<(), EngineError> {
        save::save_new(self, path, envelope, role, temp_dir)?;
        if role == crate::save::NewFileRole::VaultFile {
            self.emit(ChangeEvent::SaveCompleted);
        }
        Ok(())
    }

    /// The `(mtime, size)` of the most recent KDBX file this engine
    /// wrote, or `None` if no save has happened yet on this handle.
    ///
    /// # Panics
    ///
    /// Panics if the engine's internal shared-state `Mutex` is poisoned
    /// — i.e. another thread (the file-watcher observer callback)
    /// previously panicked while holding the lock. In normal use this
    /// cannot happen.
    #[must_use]
    pub fn last_self_write(&self) -> Option<SelfWriteSignature> {
        self.shared.lock().unwrap().last_self_write
    }

    /// Current lifecycle / health state of this engine.
    ///
    /// A freshly [`opened`](Engine::open) engine starts [`Active`]. If a
    /// [`FileWatcher`] was supplied, the installed observer then drives
    /// the live transitions: a `FileWatcherEvent::Unavailable` moves the
    /// engine to [`Disconnected`] (the KDBX file became unreadable), and
    /// a subsequent `FileWatcherEvent::Available` moves it back to
    /// [`Active`]. [`Error`] is reserved for an unrecoverable condition
    /// that forces a close-and-reopen; it is not driven from within the
    /// engine today.
    ///
    /// [`Active`]: VaultState::Active
    /// [`Disconnected`]: VaultState::Disconnected
    /// [`Error`]: VaultState::Error
    ///
    /// # Panics
    ///
    /// Panics if the engine's internal shared-state `Mutex` is poisoned
    /// — see [`Engine::last_self_write`] for the same caveat.
    #[must_use]
    pub fn state(&self) -> VaultState {
        self.shared.lock().unwrap().state.clone()
    }

    /// Borrow the [`FileWatcher`] this engine was opened with, if any.
    /// Test-only accessor; useful for asserting observer wiring and for
    /// driving synthetic events from a test-side watcher implementation.
    #[doc(hidden)]
    #[must_use]
    pub fn file_watcher(&self) -> Option<&Arc<dyn FileWatcher>> {
        self.file_watcher.as_ref()
    }

    /// Test-only: snapshot of how many `ContentChanged` events made it
    /// past self-write filtering. The production path acts on these
    /// via the frontend-registered [`ReconcileTrigger`]; this counter
    /// exists so tests can assert the filter without wiring a trigger.
    #[doc(hidden)]
    #[must_use]
    pub fn pending_reconcile_calls_for_test(&self) -> u64 {
        self.shared.lock().unwrap().pending_reconcile_calls
    }

    /// Crate-internal setter used by [`crate::save::save`] to record
    /// the signature after a successful atomic write.
    pub(crate) fn set_last_self_write(&mut self, signature: SelfWriteSignature) {
        self.shared.lock().unwrap().last_self_write = Some(signature);
    }

    /// The stat signature of the vault file this engine last reconciled into
    /// its mirror without recording a correspondence since (see the field).
    pub(crate) fn merged_file(&self) -> Option<crate::KdbxStateSignature> {
        self.merged_file.as_ref().map(|merged| merged.signature)
    }

    /// Mark `signature` the mirror's merged file, paired with the
    /// correspondence `recorded` at the time — the RAM-only twin of what a
    /// reconcile sets internally (the field's other writer).
    ///
    /// Used by [`crate::save`] on the post-write path: the file the save just
    /// wrote IS the mirror's own projection, so it is accurate to mark it
    /// merged. If the correspondence record then fails after the durable
    /// write, this is what lets the file the save left on disk still read as
    /// [`FileStanding::Absorbed`] (via [`crate::save::ensure_absorbed`] /
    /// [`Engine::file_standing`]) rather than as an outside change — an
    /// OUTSIDE write with a different signature still fails those checks.
    /// Cleared again by `record_kdbx_correspondence` on success.
    pub(crate) fn set_merged_file(
        &mut self,
        signature: crate::KdbxStateSignature,
        recorded: Option<crate::KdbxStateSignature>,
    ) {
        self.merged_file = Some(MergedFile {
            signature,
            recorded,
        });
    }

    /// What this engine's last reconcile found that the vault file and the
    /// mirror each hold and a write can't settle, until the file is next
    /// saved or taken in.
    #[must_use]
    pub fn file_shortfall(&self) -> &crate::FileShortfall {
        &self.file_shortfall
    }

    /// Whether the vault file this engine last merged holds less than the
    /// mirror though the mirror is owed no write
    /// ([`crate::PersistenceState::is_dirty`] is false): it was left with a conflict,
    /// and writing it for that alone would lose the file's version. So a clean mirror doesn't by itself mean
    /// that the file holds everything. False again once the file is saved,
    /// taken in or settled against.
    #[must_use]
    pub fn file_is_short(&self) -> bool {
        self.short_file.is_some()
    }

    /// How the mirror stands against the vault file at `path`: whether a
    /// merge or a save is due before the file holds all the mirror does. A
    /// stat and two reads of the mirror's settings; the file isn't opened.
    ///
    /// # Errors
    ///
    /// [`EngineError::Io`] if the file is there but can't be stat'd,
    /// [`EngineError::Sqlite`] if the mirror can't be read.
    pub fn file_standing(&self, path: &Path) -> Result<FileStanding, EngineError> {
        let recorded = self.kdbx_state_signature()?;
        let dirty = self.persistence_state()?.is_dirty();
        if recorded.is_none() && !dirty && !self.holds_a_vault()? {
            return Ok(FileStanding::NothingHeld);
        }
        let on_disk = match crate::KdbxStateSignature::from_path(path) {
            Ok(signature) => signature,
            Err(EngineError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => {
                return Ok(FileStanding::Missing);
            }
            Err(e) => return Err(e),
        };
        if recorded == Some(on_disk) {
            return Ok(FileStanding::Absorbed { owes_write: dirty });
        }
        Ok(match &self.merged_file {
            Some(merged) if merged.signature == on_disk && merged.recorded == recorded => {
                FileStanding::Absorbed { owes_write: dirty }
            }
            _ => FileStanding::Changed,
        })
    }

    /// Whether the mirror holds a vault at all: every one has a root group.
    fn holds_a_vault(&self) -> Result<bool, EngineError> {
        Ok(self.conn.query_row(
            "SELECT EXISTS (SELECT 1 FROM \"group\" WHERE parent_uuid IS NULL)",
            [],
            |row| row.get(0),
        )?)
    }

    /// The `(mtime, size)` of the KDBX file whose contents this engine's
    /// `SQLite` mirror currently corresponds to, or `None` if neither
    /// [`Engine::ingest_from_kdbx`] nor [`Engine::save_to_kdbx`] has
    /// been paired with a [`Engine::record_ingested_kdbx_signature`] call
    /// on this database yet.
    ///
    /// Used by Keys-Mac on unlock: stat the KDBX file and compare; if
    /// the signature matches, skip `ingest_from_kdbx` (the 1–4s
    /// wall-clock dominator on big vaults) because `SQLite` is already
    /// in sync with disk.
    ///
    /// Persisted in the `setting` table (keys
    /// `kdbx_state_signature_mtime_ms`, `kdbx_state_signature_byte_count`)
    /// so the value survives engine close + reopen. Distinct from
    /// [`Engine::last_self_write`]: that one is consumed by the
    /// file-watcher self-write suppression and would lose its meaning
    /// if shared with the ingest path.
    ///
    /// # Errors
    ///
    /// Returns [`EngineError::Sqlite`] on query failure.
    pub fn kdbx_state_signature(&self) -> Result<Option<crate::KdbxStateSignature>, EngineError> {
        let mtime_ms: Option<i64> = match self.conn.query_row(
            "SELECT value FROM setting WHERE key = 'kdbx_state_signature_mtime_ms'",
            [],
            |row| row.get::<_, i64>(0),
        ) {
            Ok(v) => Some(v),
            Err(rusqlite::Error::QueryReturnedNoRows) => None,
            Err(err) => return Err(EngineError::Sqlite(err)),
        };
        let byte_count: Option<i64> = match self.conn.query_row(
            "SELECT value FROM setting WHERE key = 'kdbx_state_signature_byte_count'",
            [],
            |row| row.get::<_, i64>(0),
        ) {
            Ok(v) => Some(v),
            Err(rusqlite::Error::QueryReturnedNoRows) => None,
            Err(err) => return Err(EngineError::Sqlite(err)),
        };
        match (mtime_ms, byte_count) {
            (Some(mtime_ms), Some(byte_count)) => Ok(Some(crate::KdbxStateSignature {
                mtime_ms,
                // SQLite stores INTEGER as i64; size always fits but
                // we coerce defensively.
                byte_count: u64::try_from(byte_count).unwrap_or(0),
            })),
            _ => Ok(None),
        }
    }

    /// Record `file` as the KDBX file corresponding to the engine's current
    /// `SQLite` state, written under `factors`, and set the persistence
    /// watermark ([`Engine::persistence_state`]) to `persisted_seq_value` in
    /// one transaction. The persistence tap hears of it
    /// ([`Engine::set_persistence_tap`]).
    ///
    /// The save path passes the `mutation_seq` it snapshotted *before*
    /// projecting, so content mutated mid-save (should the engine ever
    /// admit that) stays strictly newer than the persist and flushes
    /// next round.
    pub(crate) fn record_kdbx_correspondence(
        &mut self,
        file: crate::save::VouchedFile,
        persisted_seq_value: i64,
        factors: &crate::save::KeyFactorRecord,
    ) -> Result<(), EngineError> {
        let tx = self.conn.transaction()?;
        write_kdbx_correspondence(&tx, &file, Some(factors))?;
        write_persisted_seq(&tx, persisted_seq_value)?;
        tx.commit()?;
        self.merged_file = None;
        self.short_file = None;
        self.file_shortfall = crate::FileShortfall::default();
        self.vouch(&file, crate::save::MirrorHeld::UpTo(persisted_seq_value));
        Ok(())
    }

    /// Record `file`, just reconciled into a clean mirror and found to hold
    /// all the mirror does, unless another connection has written to the
    /// mirror since `seen` ([`data_version`]). What that wrote may be in no
    /// file, and settling the watermark over it would mark it saved; the
    /// mirror is left owing a write instead.
    fn settle_reconciled(
        &mut self,
        file: &crate::save::VouchedFile,
        seen: i64,
    ) -> Result<(), EngineError> {
        // IMMEDIATE, so nothing is written between the check and the record.
        let tx = self
            .conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        if data_version(&tx)? != seen {
            return Ok(());
        }
        let seq = crate::PersistenceState::read(&tx)?.mutation_seq;
        // The key factors were recorded as the file was merged.
        write_kdbx_correspondence(&tx, file, None)?;
        write_persisted_seq(&tx, seq)?;
        tx.commit()?;
        self.merged_file = None;
        self.vouch(file, crate::save::MirrorHeld::UpTo(seq));
        Ok(())
    }

    /// The tail of a save that writes a NEW file for this vault — a save-as to
    /// the vault's own file ([`Engine::save_to_new_kdbx`]) or a KDF re-key on
    /// adoption — after `save_inner` has written `file`, projected at
    /// `seq_at_start`, and recorded the mirror as corresponding to it there.
    /// Refreshes the recorded outer-header facts (cipher, KDF settings) from
    /// `header`, which the new file carries, and settles the watermark against
    /// the file.
    ///
    /// The fact rows live under `meta.%` keys, so writing them bumps
    /// `mutation_seq`; the new file holds those facts, so the watermark must
    /// move past them or the mirror would wrongly owe the file a rewrite (the
    /// normal case when the KDF cost changed). But a change ANOTHER connection
    /// committed while the save ran is in no file yet, and settling over it
    /// would mark it saved. One IMMEDIATE transaction tells the two apart: the
    /// save's file still holds the whole mirror only if nothing has moved it
    /// since the projection, i.e. `mutation_seq == seq_at_start`. (Not
    /// `mutation_seq == persisted_seq`: another writer that also records its
    /// own save restores that equality while leaving the file short.) When it
    /// still holds: the sole thing that moved
    /// `mutation_seq` under the lock is this transaction's own fact write, so
    /// re-reading it settles past exactly the facts. When another writer moved
    /// the mirror first: settle at `seq_at_start`, what the file holds, so the
    /// mirror owes the rest — set explicitly, because the correspondence write
    /// below re-points the mirror at this file and another writer's save may
    /// have left `persisted_seq` reading equal to `mutation_seq`.
    pub(crate) fn settle_new_file(
        &mut self,
        file: &crate::save::VouchedFile,
        header: &keepass_core::format::OuterHeader,
        seq_at_start: i64,
        factors: &crate::save::KeyFactorRecord,
    ) -> Result<(), EngineError> {
        // Test seam: let a test fully save from another connection here, in the
        // window between `save_inner`'s record and this settle's lock.
        #[cfg(test)]
        crate::save::run_pre_settle_interpose();
        // IMMEDIATE, so no other connection can write between the check and the
        // settle.
        let tx = self
            .conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let still_holds = crate::PersistenceState::read(&tx)?.mutation_seq == seq_at_start;
        crate::meta::refresh_kdbx_outer_header_facts(&tx, header)?;
        write_kdbx_correspondence(&tx, file, Some(factors))?;
        let settled = if still_holds {
            // The only write since the projection is this transaction's own
            // facts; settle past exactly them.
            crate::PersistenceState::read(&tx)?.mutation_seq
        } else {
            // Another writer moved the mirror; the file holds only up to the
            // projection. Leave the rest owed.
            seq_at_start
        };
        write_persisted_seq(&tx, settled)?;
        tx.commit()?;
        self.merged_file = None;
        self.file_shortfall = crate::FileShortfall::default();
        Ok(())
    }

    /// Mark the mirror as owing its file a write, for content the file turned
    /// out to lack though the mirror had been saved. In the watermark, so that
    /// it outlives this engine, and an ingest refuses to replace the mirror
    /// meanwhile.
    fn owe_a_write(&self) -> Result<(), EngineError> {
        self.conn.execute(
            "UPDATE setting SET value = value + 1 WHERE key = 'persistence.mutation_seq'",
            [],
        )?;
        Ok(())
    }

    /// Refuse a vault file unless the key that opened it is this vault's: "an
    /// old copy can't bring back the old password". `key` opened `unlocked`;
    /// the question is whether it's also what the mirror recorded, or one the
    /// vault has moved on from.
    ///
    /// A mirror that recorded none (new, rebuilt, or from before they were
    /// recorded) has nothing to compare with, and takes any.
    ///
    /// Only for reading a file in, which is when its salt may be one the
    /// mirror hasn't seen: another app's save picks a new one. That costs a
    /// KDF run under the recorded salt. Everything after works from the
    /// record ([`Self::ensure_accepts`]).
    ///
    /// # Errors
    ///
    /// [`EngineError::OtherKeyFactors`] if it isn't, unless `change` gives the
    /// recorded one: the user then holds both. A change that keeps the
    /// recorded key is refused without it even if the file's is accepted, as
    /// there is nothing else to check it against. As
    /// [`Self::ensure_same_replica`] instead if the file is another vault.
    pub(crate) fn check_factors(
        &self,
        unlocked: &Kdbx<Unlocked>,
        key: &CompositeKey,
        change: Option<crate::save::KeyChange<'_>>,
    ) -> Result<Admitted, EngineError> {
        use crate::save::{EndOn, KeyFactorRecord};
        let accepted = read_key_factors(&self.conn)?;
        let opens_with_one_of = |records: &[KeyFactorRecord]| -> Result<bool, EngineError> {
            Ok(KeyFactorRecord::of(unlocked)?.is_one_of(records)
                || KeyFactorRecord::opened_by(key, records)?.is_some())
        };
        let key_changed = match change {
            Some(change) if change.end_on == EndOn::Recorded => {
                match KeyFactorRecord::opened_by(change.previous, &accepted)? {
                    Some(kept) => Some(!opens_with_one_of(&[kept])?),
                    None => None,
                }
            }
            _ if accepted.is_empty() || opens_with_one_of(&accepted)? => Some(false),
            Some(change) => {
                KeyFactorRecord::opened_by(change.previous, &accepted)?.map(|_recorded| true)
            }
            None => None,
        };
        let Some(key_changed) = key_changed else {
            // Another vault's key is no change of this one's: say so instead.
            self.ensure_same_replica(
                crate::identity::file_identity(unlocked),
                &unlocked.vault().meta.custom_data,
            )?;
            return Err(EngineError::OtherKeyFactors);
        };
        Ok(Admitted {
            accepted,
            key_changed,
        })
    }

    /// Refuse unless `held` is a set of key factors this mirror accepts, or it
    /// recorded none.
    pub(crate) fn ensure_accepts(
        &self,
        held: &crate::save::KeyFactorRecord,
    ) -> Result<(), EngineError> {
        let accepted = read_key_factors(&self.conn)?;
        if accepted.is_empty() || held.is_one_of(&accepted) {
            Ok(())
        } else {
            Err(EngineError::OtherKeyFactors)
        }
    }

    /// [`Self::ensure_accepts`] for a save about to be written, and accept
    /// what it will be written under too, `next`, until one of them is
    /// recorded: cut short on either side of the write, it then leaves a file
    /// this mirror opens. `next` is `None` for a file that isn't the vault's.
    pub(crate) fn admit_save(
        &mut self,
        held: &crate::save::KeyFactorRecord,
        next: Option<&crate::save::KeyFactorRecord>,
    ) -> Result<(), EngineError> {
        let tx = self
            .conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let accepted = read_key_factors(&tx)?;
        if accepted.is_empty() {
            return Ok(());
        }
        if !held.is_one_of(&accepted) {
            return Err(EngineError::OtherKeyFactors);
        }
        if let Some(next) = next.filter(|next| !next.is_one_of(&accepted)) {
            write_key_factors(&tx, held)?;
            tx.execute(
                "INSERT INTO setting(key, value) VALUES (?1, ?2)",
                rusqlite::params![KDBX_NEXT_KEY_FACTORS, next.to_row()],
            )?;
            tx.commit()?;
        }
        Ok(())
    }

    /// Record `factors` as the vault's, as its file was just merged under
    /// them. Not if the record has moved from `seen`, what they were checked
    /// against: another process changed the vault's key meanwhile, and the
    /// file merged is no longer the vault's.
    pub(crate) fn record_merged_key_factors(
        &mut self,
        factors: &crate::save::KeyFactorRecord,
        seen: &[crate::save::KeyFactorRecord],
    ) -> Result<(), EngineError> {
        let tx = self
            .conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        if read_key_factors(&tx)? == seen {
            write_key_factors(&tx, factors)?;
            tx.commit()?;
        }
        Ok(())
    }

    /// Record `file`, the KDBX file just ingested by
    /// [`Engine::ingest_from_kdbx`], as the one that arms the open-time fast
    /// path — leaving the persistence watermark as the ingest left it. That
    /// is settled, except when the ingest stamped an identity the file lacks
    /// and so still owes it a write.
    ///
    /// It comes from the read of the ingested bytes
    /// ([`crate::VouchedFile::read`]): a stat taken now would describe
    /// whatever is at the path now, marking any change that landed since the
    /// read as seen. `kdbx` is the file
    /// as it was opened for the ingest: its key is recorded too.
    ///
    /// # Errors
    ///
    /// [`EngineError::Sqlite`] on persistence failure.
    pub fn record_ingested_kdbx_signature(
        &mut self,
        file: crate::save::VouchedFile,
        kdbx: &Kdbx<Unlocked>,
    ) -> Result<(), EngineError> {
        let factors = crate::save::KeyFactorRecord::of(kdbx)?;
        let tx = self.conn.transaction()?;
        write_kdbx_correspondence(&tx, &file, Some(&factors))?;
        tx.commit()?;
        self.merged_file = None;
        self.short_file = None;
        self.file_shortfall = crate::FileShortfall::default();
        self.vouch(&file, crate::save::MirrorHeld::Replaced);
        Ok(())
    }

    /// Where the engine reports each file its mirror comes to correspond
    /// with: every save, every ingest of the vault's file and every
    /// reconcile that settles against it, each with the BLAKE3 hash of the
    /// exact bytes written or read ([`crate::VouchedFile`]) and how much of
    /// the mirror the file holds ([`crate::MirrorHeld`]). It is called
    /// after the correspondence is recorded, on the recording thread, so
    /// it must be cheap and must not call back into the engine. `None`
    /// removes it.
    ///
    /// A reconcile that leaves the file short ([`Self::file_is_short`])
    /// records no correspondence, and is reported as
    /// [`crate::MirrorHeld::Short`]: what earlier files held of the mirror,
    /// this one may not.
    pub fn set_persistence_tap(&mut self, tap: Option<crate::save::PersistenceTap>) {
        self.persistence_tap = tap;
    }

    /// Reports the vault file at `path` through the persistence tap if it
    /// is still exactly the file the mirror last came to correspond with:
    /// its bytes hash to the content hash recorded then. For a tap set on a
    /// mirror already current with its file, which no save, ingest or
    /// reconcile would report again. Failing that, reports the file a
    /// reconcile before the tap was set found short ([`Self::file_is_short`]).
    /// Returns whether it reported; a mirror that recorded no content hash yet
    /// otherwise reports nothing until its next save, ingest or settling
    /// reconcile.
    ///
    /// # Errors
    ///
    /// [`EngineError::Sqlite`] if the record can't be read, or the read's
    /// error if the file can't be.
    pub fn vouch_current_file(&self, path: &std::path::Path) -> Result<bool, EngineError> {
        let recorded: Option<Vec<u8>> = match self.conn.query_row(
            "SELECT value FROM setting WHERE key = ?1",
            [KDBX_VOUCHED_CONTENT_HASH],
            |row| row.get(0),
        ) {
            Ok(v) => Some(v),
            Err(rusqlite::Error::QueryReturnedNoRows) => None,
            Err(err) => return Err(EngineError::Sqlite(err)),
        };
        let current = match recorded {
            Some(recorded) => {
                let (_, file) = crate::save::VouchedFile::read(path)?;
                (recorded == file.content_hash).then_some(file)
            }
            None => None,
        };
        let Some(file) = current else {
            if let Some(short) = &self.short_file {
                self.vouch(short, crate::save::MirrorHeld::Short);
            }
            return Ok(self.short_file.is_some());
        };
        // Only what was already saved: the mirror may have changed since.
        let saved = self.persistence_state()?.persisted_seq;
        self.vouch(&file, crate::save::MirrorHeld::UpTo(saved));
        Ok(true)
    }

    fn vouch(&self, file: &crate::save::VouchedFile, held: crate::save::MirrorHeld) {
        if let Some(tap) = &self.persistence_tap {
            tap.report(file, held);
        }
    }

    /// Whether this mirror's facet bundle was captured from its vault file
    /// (see [`crate::FacetCapture`]).
    ///
    /// # Errors
    ///
    /// Propagates the `SELECT`'s failure.
    pub fn facet_capture(&self) -> Result<crate::FacetCapture, EngineError> {
        crate::facets::capture_state(&self.conn)
    }

    /// Refuse with [`EngineError::MirrorNeedsRebuild`] unless this mirror's
    /// facets were captured from its vault file. The one check made before
    /// anything leaves the mirror: every write of the vault file (a save, a
    /// re-key, a reconcile's write-back) and attaching the vault to sync,
    /// which offers its file to peers.
    ///
    /// # Errors
    ///
    /// [`EngineError::MirrorNeedsRebuild`] for a mirror predating the
    /// bundle; [`Self::facet_capture`]'s errors.
    pub fn ensure_facets_captured(&self) -> Result<(), EngineError> {
        match self.facet_capture()? {
            crate::FacetCapture::Captured => Ok(()),
            crate::FacetCapture::PredatesBundle => Err(EngineError::MirrorNeedsRebuild),
        }
    }

    /// Test scaffolding (feature `test-hooks`): forget that this mirror
    /// captured its file's facets, so it reads as one built before the
    /// bundle existed. Client builds don't carry it.
    ///
    /// # Errors
    ///
    /// Propagates the `DELETE`'s failure.
    #[cfg(feature = "test-hooks")]
    pub fn forget_facet_capture(&mut self) -> Result<(), EngineError> {
        crate::facets::forget_captured(&self.conn)
    }

    /// The persistence watermark pair — "does the KDBX still owe a
    /// write?", answered by the engine instead of per-call-site
    /// frontend convention. See [`crate::PersistenceState`] for the
    /// semantics; maintained by the migration-0012 triggers
    /// (`mutation_seq`) and the correspondence points — save / ingest /
    /// rebuild (`persisted_seq`).
    ///
    /// # Errors
    ///
    /// Returns [`EngineError::Sqlite`] on query failure.
    pub fn persistence_state(&self) -> Result<crate::PersistenceState, EngineError> {
        crate::PersistenceState::read(&self.conn)
    }

    /// Probe whether this sidecar's sealed protected fields still open
    /// under the session key the field protector hands out right now.
    ///
    /// Samples a small fixed number of rows from `entry_protected` and
    /// attempts an AES-GCM open on each. All must
    /// open for the answer to be [`SessionKeyStatus::Matches`]; a single
    /// open failure is [`SessionKeyStatus::Rotated`], which also catches
    /// the *mixed* sidecar a key rotated mid-session leaves behind (some
    /// blobs under the old key, some under the new). An empty
    /// `entry_protected` is [`SessionKeyStatus::NoProtectedData`] — no
    /// witness, nothing to be stale.
    ///
    /// Costs exactly one `acquire_session_key` call, and only when there
    /// is a witness to test, so a sidecar with no protected fields never
    /// wakes the platform keystore.
    ///
    /// # Errors
    ///
    /// - [`EngineError::Sqlite`] on query failure.
    /// - [`EngineError::SessionKey`] if the protector cannot produce a
    ///   key. This is the transient case and is deliberately an error
    ///   rather than a status — and a deliberately *non*-recoverable one
    ///   ([`EngineError::is_recoverable_sidecar_failure`] excludes it):
    ///   a caller must not be able to reach a destructive remedy without
    ///   first proving the key was available and the blob still failed.
    pub fn session_key_status(&self) -> Result<SessionKeyStatus, EngineError> {
        let mut stmt = self
            .conn
            .prepare("SELECT wrapped_blob FROM entry_protected LIMIT ?1")?;
        let witnesses: Vec<Vec<u8>> = stmt
            .query_map(rusqlite::params![SESSION_KEY_PROBE_SAMPLE], |row| {
                row.get::<_, Vec<u8>>(0)
            })?
            .collect::<Result<_, _>>()?;

        if witnesses.is_empty() {
            return Ok(SessionKeyStatus::NoProtectedData);
        }

        // Acquire once, use inside this scope, let the `SessionKey` drop
        // (and zero) on the way out — the same discipline every other
        // protected-field site follows.
        let session_key = self
            .field_protector
            .acquire_session_key()
            .map_err(|e| EngineError::SessionKey(e.to_string()))?;

        for wrapped in &witnesses {
            if keepass_core::protector::open_with_key(&session_key, wrapped).is_err() {
                return Ok(SessionKeyStatus::Rotated);
            }
        }
        Ok(SessionKeyStatus::Matches)
    }

    /// Reconcile the engine's `SQLite` state against the current
    /// on-disk KDBX file at `kdbx_path` — the disk-watcher ingest path.
    ///
    /// Reads and parses the disk bytes via
    /// [`keepass_core::kdbx::Kdbx::open_from_bytes`] under
    /// `composite_key` and this engine's field protector, then ingests
    /// the disk vault as an owner-tagged replica
    /// ([`keepass_merge::apply_merge_park_conflicts`]): the
    /// non-conflicting parts are applied as usual, and each genuinely
    /// conflicting facet is **held** as `conflict_*` owner rows rather
    /// than blocking the ingest. Sync never blocks. The user reviews
    /// via the client's resolver UI at their leisure.
    ///
    /// `now` stamps the marker (`FieldConflictMarker::at`). Inject
    /// it so the call stays a pure function — frontends typically
    /// pass `chrono::Utc::now()`.
    ///
    /// The file must still be **this** vault: a file whose root-group UUID
    /// differs from the mirror's (a different vault swapped or relinked in
    /// at the path) is refused with [`EngineError::VaultIdentityMismatch`]
    /// before anything is written — no merge, no signature recorded.
    ///
    /// # Errors
    ///
    /// [`EngineError::VaultIdentityMismatch`] for a different vault (mirror
    /// untouched). IO, KDBX open/parse, merge, ingest. Per the upstream
    /// `apply_merge_park_conflicts` contract the synthesised
    /// resolution is valid by construction, so no resolution-class
    /// `MergeError` reaches the engine path.
    pub fn reconcile_with_disk_park_conflicts(
        &mut self,
        kdbx_path: &Path,
        composite_key: &CompositeKey,
        now: chrono::DateTime<chrono::Utc>,
    ) -> Result<ParkConflictsResult, EngineError> {
        self.reconcile_with_disk_kdf_policy(kdbx_path, composite_key, now, KdfPolicy::STANDARD)
    }

    /// [`Self::reconcile_with_disk_park_conflicts`] under an explicit KDF
    /// policy: the file is derived only if [`crate::kdf_cost::check_vault_file`]
    /// passes it — its KDF cost equals the one this mirror recorded, or is
    /// `kdf.approved`, or (nothing recorded) is within `kdf.ceiling`. The
    /// reconcile then records the file's cost as this vault's.
    ///
    /// # Errors
    ///
    /// [`EngineError::KdfApprovalRequired`] when the gate refuses, from the
    /// file's outer header alone — nothing derived or written. Otherwise as
    /// [`Self::reconcile_with_disk_park_conflicts`].
    pub fn reconcile_with_disk_kdf_policy(
        &mut self,
        kdbx_path: &Path,
        composite_key: &CompositeKey,
        now: chrono::DateTime<chrono::Utc>,
        kdf: KdfPolicy<'_>,
    ) -> Result<ParkConflictsResult, EngineError> {
        self.reconcile_vault_file(kdbx_path, composite_key, now, kdf, None)
            .map(|(result, _)| result)
    }

    /// [`Self::reconcile_with_disk_kdf_policy`] for a file whose password or
    /// keyfile isn't the vault's any more, or was changed in another app:
    /// `composite_key` opens the file, `change.previous` is what the vault
    /// had, and `change.end_on` says which of them the vault is to keep.
    ///
    /// Returns whether the key was in fact another one. If it was, on
    /// [`EndOn::Opened`](crate::save::EndOn::Opened) it's now the vault's. On
    /// [`EndOn::Recorded`](crate::save::EndOn::Recorded) the vault's is
    /// unchanged and the mirror owes the file a write under it
    /// ([`Self::restore_recorded_key`]).
    ///
    /// # Errors
    ///
    /// [`EngineError::OtherKeyFactors`] if `change.previous` isn't what the
    /// vault had either, or, to keep it, isn't the one the mirror now has.
    /// Nothing is merged. Otherwise as
    /// [`Self::reconcile_with_disk_kdf_policy`].
    pub fn reconcile_after_key_change(
        &mut self,
        kdbx_path: &Path,
        composite_key: &CompositeKey,
        now: chrono::DateTime<chrono::Utc>,
        kdf: KdfPolicy<'_>,
        change: crate::save::KeyChange<'_>,
    ) -> Result<(ParkConflictsResult, bool), EngineError> {
        self.reconcile_vault_file(kdbx_path, composite_key, now, kdf, Some(change))
    }

    fn reconcile_vault_file(
        &mut self,
        kdbx_path: &Path,
        composite_key: &CompositeKey,
        now: chrono::DateTime<chrono::Utc>,
        kdf: KdfPolicy<'_>,
        change: Option<crate::save::KeyChange<'_>>,
    ) -> Result<(ParkConflictsResult, bool), EngineError> {
        let seen = data_version(&self.conn)?;
        let was_dirty = self.persistence_state()?.is_dirty();
        let reconcile::DiskReconcile {
            result,
            read,
            settled,
            shortfall,
            key_changed,
            key_owed,
        } = reconcile::reconcile_with_disk_park_conflicts(
            self,
            kdbx_path,
            composite_key,
            now,
            kdf,
            change,
        )?;
        // Dirty already if anything came in; not if an older copy was put
        // back under a clean mirror, nor if only the file's key is wrong.
        if (key_owed
            || matches!(
                result,
                ParkConflictsResult::Applied {
                    needs_write_back: true,
                    ..
                }
            ))
            && !self.persistence_state()?.is_dirty()
        {
            self.owe_a_write()?;
        }
        // Whatever it adopted or held, the mirror has now absorbed this file:
        // a save may replace it, even where nothing below records it. Only
        // once what the file is owed is stored: had that failed, the file must
        // still read as changed, or the next look would find nothing due.
        self.merged_file = Some(MergedFile {
            signature: read.signature,
            recorded: self.kdbx_state_signature()?,
        });
        self.file_shortfall = shortfall;
        self.short_file = None;

        // Digest-proven convergence is a mirror↔disk correspondence
        // point — but only when the mirror was CLEAN going in. Then
        // every watermark bump in this window is the reconcile's own
        // adoption writes, and adopted content trivially exists in the
        // file it came from, so recording the signature (skips the
        // redundant re-reconcile next open) and settling the watermark
        // is sound — a flush here would rewrite identical bytes and
        // churn the file's mtime, the reconcile ping-pong class.
        //
        // A mirror that was dirty going in must STAY dirty: the digest
        // deliberately excludes history/timestamps (see
        // `keepass_merge::digest`), so digest-equality cannot prove a
        // pending digest-invisible local change (e.g. a history-only
        // snapshot) reached the file — settling over it would silently
        // drop that change at the next mirror rebuild. The eventual
        // flush is genuinely needed there, not churn. `NoChange` never
        // settles for the same reason: it only proves nothing was
        // adopted. Disk-path only: the peer-transport twin
        // ([`Self::ingest_peer_from_kdbx`]) digests against a fetched
        // peer blob, which says nothing about the vault file this
        // engine corresponds to.
        //
        // The bumps are the reconcile's own only if no other process wrote
        // to the mirror meanwhile, which settling checks.
        if !was_dirty
            && !key_owed
            && matches!(
                result,
                ParkConflictsResult::Applied {
                    needs_write_back: false,
                    ..
                }
            )
        {
            self.settle_reconciled(&read, seen)?;
        } else if !settled && !self.persistence_state()?.is_dirty() {
            self.short_file = Some(read);
            self.vouch(&read, crate::save::MirrorHeld::Short);
        }
        Ok((result, key_changed))
    }

    /// Per-device-key sync transport: ingest a fetched peer KDBX blob under the
    /// peer's `owner` device id (vs the vault file's own owner, which
    /// [`Self::reconcile_with_disk_park_conflicts`] uses for the disk-watcher
    /// path). Distinct owners → distinct conflict rows → multi-peer `N`-way
    /// resolution. Same park-conflicts owner-rows engine underneath.
    ///
    /// The exact bytes last merged from `owner` are answered
    /// [`ParkConflictsResult::NoChange`] before anything below runs, with no
    /// key derivation: the mirror records them (per owner, by SHA-256) once
    /// a merge takes all they hold, parking no conflict, and loses the
    /// record when rebuilt or re-ingested from its vault file, which must
    /// merge each peer again. Whether a merge took all they hold is the
    /// answer's [`PeerCopyIngest::settled`](crate::PeerCopyIngest::settled):
    /// a merge that only held a conflict answers `NoChange` with its copy
    /// unsettled.
    ///
    /// # Errors
    ///
    /// [`EngineError::KdfParametersMismatch`] if the blob's outer header
    /// demands a different KDF cost from this mirror's vault file, checked
    /// before any key derivation (see [`crate::kdf_cost`]), and
    /// [`EngineError::MirrorKdfUnknown`] if the mirror has no recorded cost
    /// to check it against, and [`EngineError::ReservedOwner`] if `owner` is
    /// the id kept for the vault's own file (`"file"`) — in each case nothing
    /// is derived or written.
    /// Otherwise the same shape as
    /// [`Self::reconcile_with_disk_park_conflicts`]: a different vault's blob
    /// is refused with [`EngineError::VaultIdentityMismatch`] (mirror
    /// untouched); IO, KDBX open/parse/unlock, and ingest errors.
    pub fn ingest_peer_from_kdbx(
        &mut self,
        kdbx_path: &Path,
        composite_key: &CompositeKey,
        owner: &str,
    ) -> Result<crate::reconcile::PeerCopyIngest, EngineError> {
        reconcile::ingest_peer_from_kdbx(self, kdbx_path, composite_key, owner, false)
    }

    /// [`Self::ingest_peer_from_kdbx`], but the bytes last merged from
    /// `owner` are opened and merged like any others: an `Ok` shows the copy
    /// opens under `composite_key`, whatever key it was merged under before.
    ///
    /// # Errors
    ///
    /// As [`Self::ingest_peer_from_kdbx`].
    pub fn open_and_ingest_peer_from_kdbx(
        &mut self,
        kdbx_path: &Path,
        composite_key: &CompositeKey,
        owner: &str,
    ) -> Result<crate::reconcile::PeerCopyIngest, EngineError> {
        reconcile::ingest_peer_from_kdbx(self, kdbx_path, composite_key, owner, true)
    }

    /// Adopt a peer replica whose KDF settings differ from this vault's,
    /// after the user approved exactly them: the deliberate path past the
    /// [`EngineError::KdfParametersMismatch`] refusal of
    /// [`Self::ingest_peer_from_kdbx`].
    ///
    /// The blob at `kdbx_path` is derived only if its outer header demands
    /// exactly the `approved` cost, so an approval covers the settings the
    /// user saw and nothing else — a peer that has moved on since is refused
    /// like any unapproved one. It then merges under `owner` as a peer
    /// replica does (the identity and kind gates included), and the merged
    /// mirror is saved to the vault file at `vault_path` in that file's own
    /// envelope with only its KDF settings replaced by the approved ones
    /// (fresh seeds). This vault's file and the replicas it publishes then
    /// carry the adopted settings, and the mirror records them as its own.
    /// Nothing else of the peer's envelope comes with them — the approval
    /// covers the KDF settings the user saw, so the vault keeps its own KDBX
    /// version, outer cipher, compression and inner-stream cipher. The
    /// vault's file is derived too, as the save template, before anything
    /// merges — gated on its recorded cost (or the approved one) under
    /// `ceiling`, the process's bound for a file with nothing recorded.
    ///
    /// Bring the mirror current with `vault_path` first — the save writes
    /// the mirror over the file, as [`Self::save_to_kdbx`] does, and only
    /// while the file is still the one the mirror corresponds with.
    ///
    /// # Errors
    ///
    /// [`EngineError::KdfParametersMismatch`] when the blob's cost isn't the
    /// approved one (checked before deriving; nothing written);
    /// [`EngineError::MirrorKdfUnknown`] if, in that case, the mirror records
    /// no cost to report; [`EngineError::VaultFileChanged`] if the file at
    /// `vault_path` isn't one the mirror has absorbed (as for
    /// [`Self::save_to_kdbx`]), before
    /// or after the derive (nothing merged or written);
    /// [`EngineError::KdfApprovalRequired`] if the vault's own file no longer
    /// demands its recorded settings (or the approved ones);
    /// [`EngineError::KdfUnsupportedByFormat`] if the vault's file can't
    /// carry the approved KDF (Argon2 in a KDBX3 file) — refused from the
    /// headers, before any derive, nothing merged or written. Otherwise as
    /// [`Self::ingest_peer_from_kdbx`], plus the save's IO errors.
    #[allow(clippy::too_many_arguments)] // the adoption's inputs are each distinct
    pub fn adopt_peer_kdf(
        &mut self,
        kdbx_path: &Path,
        composite_key: &CompositeKey,
        owner: &str,
        approved: &KdfCost,
        ceiling: crate::kdf_cost::KdfCeiling,
        vault_path: &Path,
        temp_dir: Option<&Path>,
    ) -> Result<crate::reconcile::PeerCopyIngest, EngineError> {
        reconcile::adopt_peer_kdf(
            self,
            kdbx_path,
            composite_key,
            owner,
            approved,
            ceiling,
            vault_path,
            temp_dir,
        )
    }

    /// The KDF cost this mirror recorded for its vault file — the cost
    /// [`crate::kdf_cost::check_vault_file`] holds the file to — or `None`
    /// when it recorded none (a mirror not yet ingested from its file).
    ///
    /// # Errors
    ///
    /// [`EngineError::Sqlite`] / [`EngineError::Projection`] if the rows
    /// can't be read.
    pub fn recorded_kdf_cost(&self) -> Result<Option<KdfCost>, EngineError> {
        reconcile::recorded_kdf_cost(self)
    }

    /// Build the rich conflict payload for the currently **held** (parked)
    /// conflicts and stash a context so they can be resolved through the
    /// [`Self::apply_conflict_resolution`] entry point.
    ///
    /// This is the resolver-open companion to the badge query
    /// [`Self::entries_with_parked_conflict`]. "Theirs" is reconstructed from
    /// the owner (`conflict_*`) rows the park reconcile wrote — not from the
    /// disk file — so it works even when the peer blob has been discarded (the
    /// iroh case) or the disk bytes have become the baseline. It merges
    /// local-vs-(reconstructed-theirs) to rebuild the rich payload and stash
    /// it, mutating no `SQLite` state.
    ///
    /// Returns `None` when no entry carries a parked owner row, or the merge
    /// surfaces no conflict (e.g. a peer resolved it and the values have since
    /// converged). `kdbx_path` / `composite_key` are unused — retained for
    /// FFI-signature stability.
    ///
    /// # Errors
    ///
    /// - [`EngineError::Projection`] / [`EngineError::Sqlite`] on read failure;
    ///   [`EngineError::Serialise`] on a merge failure.
    /// - [`EngineError::ResolutionMismatch`] if other writers to the mirror
    ///   kept it moving while the held rows were being settled, so `None`
    ///   can't be told from rows still to settle. Nothing was lost: open
    ///   the resolver again.
    pub fn held_conflict_payload(
        &mut self,
        kdbx_path: &Path,
        composite_key: &CompositeKey,
        entry_filter: Option<uuid::Uuid>,
    ) -> Result<Option<ConflictPayload>, EngineError> {
        reconcile::held_conflict_payload(self, kdbx_path, composite_key, entry_filter)
    }

    /// Return the UUIDs of every entry that currently carries at least one
    /// stored peer conflict (`conflict_*`) row — the owner-rows badge query.
    ///
    /// Drives the vault-tile warning triangle in Keys-Mac: any
    /// non-empty result means the vault has entries awaiting user
    /// review via the conflict resolver. Returned UUIDs sort
    /// ascending for stable rendering.
    ///
    /// # Errors
    ///
    /// - [`EngineError::Sqlite`] on storage failure.
    pub fn entries_with_parked_conflict(&self) -> Result<Vec<uuid::Uuid>, EngineError> {
        reconcile::entries_with_parked_conflict(self)
    }

    /// How many of [`Self::entries_with_parked_conflict`] have a version held
    /// from the vault's own file. That version may be nowhere else, so
    /// discarding the mirror can lose it; another device's comes back when
    /// the two next sync.
    ///
    /// # Errors
    ///
    /// - [`EngineError::Sqlite`] on storage failure.
    pub fn entries_with_file_conflict(&self) -> Result<usize, EngineError> {
        crate::conflict_rows::count_held_from_file(&self.conn)
    }

    /// The distinct peer owner ids currently holding a parked conflict row
    /// for `entry_uuid`, sorted ascending — empty if the entry carries no
    /// parked conflict.
    ///
    /// The per-owner companion to [`Self::entries_with_parked_conflict`],
    /// which only answers "is this entry badged?". This answers "which peers
    /// does it still diverge from?", so a caller can tell apart two states
    /// that share one badge count: e.g. that the post-ingest dissolve sweep
    /// (`reconcile_all_conflict_rows`) dropped exactly the now-converged
    /// owner's row while leaving a genuinely-divergent peer parked.
    /// Read-only; the trivial badge `SELECT` is unaffected.
    ///
    /// # Errors
    ///
    /// - [`EngineError::Sqlite`] on storage failure.
    pub fn conflict_owners(&self, entry_uuid: uuid::Uuid) -> Result<Vec<String>, EngineError> {
        crate::conflict_rows::conflict_owners_for(self.conn(), entry_uuid)
    }

    /// Dismiss the held-conflict badge on `entry_uuid` by dropping its owner
    /// (`conflict_*`) rows across every peer. A version held from the vault's
    /// own file stays, and the badge with it, as it may be nowhere else: only
    /// [`Self::apply_conflict_resolution`] ends that one. Cross-peer
    /// convergence is driven separately by the `keys.conflict_resolutions.v1`
    /// record that [`Self::apply_conflict_resolution`] writes.
    ///
    /// Idempotent: a no-op (returns 0) on entries with no stored conflict
    /// rows. `now` is unused — retained for FFI-signature stability.
    ///
    /// Returns the number of `conflict_entry` rows removed.
    ///
    /// # Errors
    ///
    /// - [`EngineError::Sqlite`] on storage failure.
    pub fn clear_parked_conflict_marker(
        &mut self,
        entry_uuid: uuid::Uuid,
        now: chrono::DateTime<chrono::Utc>,
    ) -> Result<u32, EngineError> {
        reconcile::clear_parked_conflict_marker(self, entry_uuid, now)
    }

    /// Install a [`ReconcileTrigger`] so the file-watcher path can
    /// drive [`Engine::reconcile_with_disk_park_conflicts`] indirectly when an
    /// external KDBX change is detected. Replaces any previously
    /// installed trigger; pass `None` (via [`Engine::clear_reconcile_trigger`])
    /// to disable the auto-trigger path.
    ///
    /// # Panics
    ///
    /// Panics if the engine's internal shared-state `Mutex` is
    /// poisoned — see [`Engine::last_self_write`] for the same caveat.
    pub fn set_reconcile_trigger(&mut self, trigger: Arc<dyn ReconcileTrigger>) {
        self.shared.lock().unwrap().reconcile_trigger = Some(trigger);
    }

    /// Remove any installed [`ReconcileTrigger`]. Subsequent file-
    /// watcher events still bump the internal counter but do not fan
    /// out to a frontend callback.
    ///
    /// # Panics
    ///
    /// Panics if the engine's internal shared-state `Mutex` is
    /// poisoned — see [`Engine::last_self_write`] for the same caveat.
    pub fn clear_reconcile_trigger(&mut self) {
        self.shared.lock().unwrap().reconcile_trigger = None;
    }

    /// HMAC-SHA-256 a plaintext under this vault's persistent
    /// fingerprint key. `plaintext` is a password's bytes, which are UTF-8:
    /// entry revisions use the same key over input opening with `0xFF`,
    /// which UTF-8 never contains, so the two can't coincide.
    ///
    /// The returned 32 bytes are deterministic for a given (vault,
    /// plaintext) pair across reopens, but differ across vaults
    /// because each vault has its own random fingerprint key. Intended
    /// for populating the `entry.password_fingerprint` column and for
    /// duplicate-password queries.
    #[must_use]
    pub fn fingerprint(&self, plaintext: &[u8]) -> [u8; 32] {
        fingerprint::fingerprint(&self.fingerprint_key, plaintext)
    }

    /// Estimate the strength of a password.
    ///
    /// Pure function — no engine state is touched. Exposed as a method
    /// for API symmetry with [`Engine::fingerprint`] so callers can
    /// drive both off a single handle. See [`crate::strength()`] for the
    /// algorithm.
    #[must_use]
    pub fn strength(&self, password: &str) -> Strength {
        strength::strength(password)
    }

    /// Resolve "now" in epoch-milliseconds from this engine's injected
    /// [`Clock`]. Called once at the top of each mutation method and
    /// threaded as an explicit `now` into the `mutations` layer, so a
    /// single logical operation stamps one consistent instant and tests
    /// / the fuzzer can pin it deterministically.
    pub(crate) fn now_ms(&self) -> i64 {
        self.clock.now().timestamp_millis()
    }

    /// "Now" as a [`DateTime<Utc>`](chrono::DateTime) from this engine's
    /// injected [`Clock`] — the [`Self::now_ms`] companion for the
    /// resolution path, whose `resolved_at` is a `DateTime`. Routing it
    /// through the clock (not `chrono::Utc::now()`) is what lets
    /// `--at` / a `FixedClock` pin the resolution timestamp, so the
    /// resolved-since gate in `ingest_peer` is deterministic.
    pub(crate) fn now(&self) -> chrono::DateTime<chrono::Utc> {
        self.clock.now()
    }

    /// A fresh entity id from this engine's injected [`UuidSource`].
    /// Called once at the top of each creating mutation and threaded as
    /// an explicit `new_uuid` into the `mutations` layer, so a seeded
    /// source makes entity ids replay deterministically.
    pub(crate) fn next_uuid(&self) -> uuid::Uuid {
        self.uuid_src.next_uuid()
    }

    /// Close the underlying connection, finalising any pending work.
    ///
    /// Consumes `self`. On success the connection is gone. On failure
    /// the rusqlite-returned `(Connection, Error)` pair is collapsed
    /// into a plain [`EngineError::Sqlite`] — the half-closed
    /// connection is dropped.
    ///
    /// # Errors
    ///
    /// Returns [`EngineError::Sqlite`] if `SQLite` can't finalise the
    /// connection cleanly.
    pub fn close(self) -> Result<(), EngineError> {
        self.conn
            .close()
            .map_err(|(_, err)| EngineError::Sqlite(err))
    }

    /// Destroy a vault's local-device data: the database key that
    /// decrypts the `SQLCipher` `SQLite` mirror **and** the mirror
    /// sidecar files at `db_path`.
    ///
    /// The teardown counterpart to [`Engine::open`] — the engine-owned
    /// operation a client drives when a vault is *removed* from the
    /// device, so its encrypted local copy and key don't linger
    /// recoverable. It destroys only the **local mirror**; the canonical
    /// KDBX the mirror was ingested from is never touched (removing a
    /// vault from a device is not the same as deleting the vault).
    ///
    /// `db_path` is the same path an [`Engine::open`] was (or would be)
    /// pointed at. Deliberately an associated function, **not** a method
    /// on an open engine: teardown happens once the vault is closed, so a
    /// client (and keyhole) reaches it with no live handle.
    ///
    /// ## Orchestration (the engine owns the *sequence*)
    ///
    /// 1. ask `key_provider` to destroy the database key (the platform
    ///    owns the *mechanism* — Keychain / Keystore / DPAPI). This runs
    ///    **first**: the key is the irrecoverable secret, so destroying
    ///    it before the files means an interrupted purge (crash / IO
    ///    error between the two steps) leaves *inert ciphertext whose key
    ///    is already gone* — a completed crypto-shred — rather than a live
    ///    key beside a deleted file.
    /// 2. delete the mirror's on-disk sidecar files — `db_path` plus its
    ///    `-wal` / `-shm` / `-journal` siblings, and the same for a new
    ///    mirror an interrupted rebuild left beside it (the engine knows this
    ///    layout; only these files are removed, never the containing
    ///    directory, which on a real client holds *other* vaults'
    ///    sidecars).
    ///
    /// Returns the number of sidecar files actually unlinked. A
    /// **zero** count means `db_path` resolved to nothing on disk —
    /// already-purged, or (the hazard) a wrong / stale / typo path. It is
    /// NOT an error (absent-tolerance is deliberate; see below), but the
    /// caller SHOULD surface a zero count rather than treat it as a
    /// completed purge. A non-zero count is **not** proof the path was
    /// correct — only that some file at that prefix existed and was
    /// removed.
    ///
    /// ## Caller contract — quiescence and correspondence
    ///
    /// The caller MUST ensure, for the duration of the purge:
    /// 1. no engine handle is open over `db_path`; **and**
    /// 2. nothing can *re-open* `db_path` — the vault is removed from
    ///    every consumer's registry first, including any auxiliary
    ///    consumer (e.g. an extension sharing the container). Because
    ///    [`Engine::open`] opens with `SQLITE_OPEN_CREATE` and re-ingests
    ///    from the untouched KDBX, anything that opens the path during or
    ///    after purge silently re-materialises the mirror — defeating the
    ///    teardown.
    ///
    /// The engine cannot validate that `db_path` is *this* vault's mirror
    /// (it has no mirror-filename convention) nor that `key_provider`
    /// targets the same vault (the provider is opaque). So the caller
    /// MUST derive `db_path` and construct `key_provider` from the **same
    /// vault identity, at a single call site** — a right-path / wrong-key
    /// mis-pairing is a caller-construction bug this seam cannot detect.
    ///
    /// ## Durability — why unlink, not overwrite
    ///
    /// Purge is **crypto-shredding**: the sidecar is unlinked, not
    /// byte-scrubbed, so confidentiality rests on the DB key becoming
    /// unrecoverable (the [`KeyProvider::delete_db_key`] contract), not on
    /// the ciphertext bytes being erased. Overwrite-before-unlink is
    /// deliberately NOT done — on flash / copy-on-write filesystems an
    /// in-place overwrite does not reliably rewrite the physical blocks
    /// that held the old pages, and `PRAGMA secure_delete` only zeroes
    /// within-DB free pages (and there is no live connection here to run
    /// it) — so byte-scrubbing would buy false assurance, not durability.
    /// The unlinked mirror is unrecoverable **iff** the key is genuinely
    /// destroyed and not regenerated (see [`KeyProvider::acquire_db_key`])
    /// and, for *total* vault destruction, the canonical KDBX is also
    /// gone. That boundary is only as strong as the foreign
    /// `delete_db_key` the engine cannot verify.
    ///
    /// ## Resilience
    ///
    /// Best-effort: every step is attempted even if an earlier one fails
    /// (a failed key deletion does not skip the file deletion, nor vice
    /// versa), missing sidecar files are not an error, and the *first*
    /// error encountered is returned. Re-running a partially-failed purge
    /// converges: file removal is absent-tolerant and
    /// `key_provider.delete_db_key` is required to be idempotent. A
    /// mid-purge state of "files present, key already gone" is the
    /// *intended* crypto-shred end-state, not a half-failure — a re-run
    /// simply unlinks the now-inert ciphertext.
    ///
    /// # Errors
    ///
    /// - [`EngineError::KeyProvider`] if the platform refused to delete
    ///   the database key (including the fail-closed default of a provider
    ///   that doesn't implement `delete_db_key`).
    /// - [`EngineError::Io`] if a sidecar file existed but could not be
    ///   removed.
    pub fn purge_local_data(
        db_path: &Path,
        key_provider: &dyn KeyProvider,
    ) -> Result<u32, EngineError> {
        let mut first_err: Option<EngineError> = None;

        // Destroy the irrecoverable secret FIRST (see the orchestration
        // note above): an interrupted purge then leaves inert ciphertext
        // whose key is already gone, not a live key beside a deleted file.
        if let Err(err) = key_provider.delete_db_key() {
            first_err.get_or_insert(EngineError::KeyProvider(err));
        }

        // The mirror's on-disk footprint: the DB file plus the WAL-mode
        // sidecars SQLite maintains beside it (and a legacy rollback
        // journal, present only if WAL was never engaged). Count the files
        // actually unlinked so the caller can detect a `db_path` that
        // resolved to nothing (a zero count — see the return doc).
        let (sidecars_removed, io_err) = unlink_sidecar_files(db_path);
        if let Some(err) = io_err {
            first_err.get_or_insert(EngineError::Io(err));
        }

        match first_err {
            Some(err) => Err(err),
            None => Ok(sidecars_removed),
        }
    }

    /// Replace this vault's stale local sidecar with one rebuilt from the
    /// canonical KDBX — the recovery path the self-heal drives when an open
    /// fails because the sidecar's cached key material is missing/invalid
    /// (see [`EngineError::is_recoverable_sidecar_failure`]).
    ///
    /// The new mirror is built beside the old one, sealed under the
    /// *current* database and session keys, and takes its place only once
    /// the whole vault is in it. So a rebuild that fails before then (a full
    /// disk, a KDBX that won't ingest, no database or session key) leaves the
    /// old mirror as it was, with anything only it holds. The old one is on
    /// disk until the swap, and the new one takes up to twice its own size
    /// while it is written (its WAL, then the database). A swap that is cut
    /// short leaves the old mirror whole or no database at all, never an old
    /// one missing its newest changes, and the next open starts from the KDBX.
    ///
    /// The keystore DB key is **kept**, unlike in
    /// [`Engine::purge_local_data`]: the new mirror is sealed under it, and
    /// [`KeyProvider::acquire_db_key`] does not provision on a miss, so
    /// deleting it would turn a stale sidecar into a vault that can't open.
    /// The engine stays password-free: the caller unlocks the KDBX and
    /// hands in the already-[`Unlocked`] vault, exactly as
    /// [`Engine::ingest_from_kdbx`] takes it. Re-gating on
    /// the master password is therefore the caller's unlock step, so this
    /// is never an auth bypass.
    ///
    /// **At-most-once by construction:** a single build and swap, no
    /// internal retry. If any step fails, that error is surfaced — the
    /// caller must not feed it back into another rebuild.
    ///
    /// **Caller contract:** as for [`Engine::purge_local_data`], no engine
    /// handle is open over `db_path` and nothing can open it, or start
    /// another rebuild of it, until this returns.
    ///
    /// Returns the rebuilt engine and the count of the old mirror's files
    /// that were replaced (the latter lets a caller confirm a populated
    /// sidecar was actually torn down, not a no-op on a mis-targeted path).
    ///
    /// # Errors
    ///
    /// - Any error from [`Engine::open`] or [`Engine::ingest_from_kdbx`] on
    ///   the new mirror, or from writing it out in full: the old one is
    ///   untouched.
    /// - [`EngineError::Io`] if a file couldn't be removed or renamed. If
    ///   that was during the swap, the old mirror may be gone.
    /// - Any error from opening the new mirror once it is in place.
    pub fn rebuild_local_data(
        db_path: &Path,
        key_provider: &dyn KeyProvider,
        field_protector: Arc<dyn FieldProtector>,
        file_watcher: Option<Arc<dyn FileWatcher>>,
        kdbx: &Kdbx<Unlocked>,
    ) -> Result<(Self, u32), EngineError> {
        let staged = sidecar_path(db_path, STAGED_MIRROR_SUFFIX);
        // An interrupted rebuild may have left one, which is never something
        // to build on.
        if let (_, Some(err)) = unlink_database_files(&staged) {
            return Err(err.into());
        }
        // One key for both opens: the mirror must open under the key it was
        // built with, and a provider may ask the user for it.
        let key = key_provider.acquire_db_key()?;
        let swapped = Self::build_mirror(&staged, &key, &field_protector, kdbx)
            .and_then(|()| Ok(swap_in_mirror(&staged, db_path)?));
        let replaced = match swapped {
            Ok(replaced) => replaced,
            Err(err) => {
                // The failure to report is the rebuild's. Files left here
                // go with the next rebuild or purge.
                let _ = unlink_database_files(&staged);
                return Err(err);
            }
        };
        let engine = Self::open_with_key(
            db_path,
            &key,
            field_protector,
            file_watcher,
            Arc::new(SystemClock),
            Arc::new(RandomUuids),
        )?;
        Ok((engine, replaced))
    }

    /// Build a mirror of `kdbx` at `path` and close it, all of it in the one
    /// file. It gets no file watcher: only the mirror in use has one.
    fn build_mirror(
        path: &Path,
        key: &DbKey,
        field_protector: &Arc<dyn FieldProtector>,
        kdbx: &Kdbx<Unlocked>,
    ) -> Result<(), EngineError> {
        let mut engine = Self::open_with_key(
            path,
            key,
            Arc::clone(field_protector),
            None,
            Arc::new(SystemClock),
            Arc::new(RandomUuids),
        )?;
        engine.ingest_from_kdbx(kdbx)?;
        // Closing folds the WAL into the database too, but says nothing if
        // it couldn't. A checkpoint something blocked reports that in its
        // first column, not as an error.
        let blocked: bool =
            engine
                .conn
                .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| row.get(0))?;
        if blocked {
            return Err(EngineError::Sqlite(rusqlite::Error::SqliteFailure(
                rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_BUSY),
                None,
            )));
        }
        engine.close()
    }

    /// Install a [`DataChangeObserver`]. Replaces any previously
    /// installed observer. Subsequent successful mutations will invoke
    /// [`DataChangeObserver::on_event`] synchronously on the mutation
    /// thread.
    pub fn set_observer(&mut self, observer: Arc<dyn DataChangeObserver>) {
        self.observer = Some(observer);
    }

    /// Remove any installed observer. Subsequent mutations will not
    /// fire events until another observer is installed.
    pub fn clear_observer(&mut self) {
        self.observer = None;
    }

    /// Fire a [`ChangeEvent`] if an observer is installed; no-op
    /// otherwise. Always called after a successful commit by the
    /// mutation methods — never inside a transaction.
    pub(crate) fn emit(&self, event: ChangeEvent) {
        if let Some(observer) = &self.observer {
            observer.on_event(event);
        }
    }
}

/// Apply the raw 32-byte key via `PRAGMA key = "x'<hex>'"`.
///
/// The BLOB-literal form bypasses `SQLCipher`'s PBKDF2 derivation: the
/// supplied bytes are used directly as the raw 256-bit cipher key,
/// which is what we want — the input is already a random 32-byte key
/// from the platform Keychain.
///
/// rusqlite's [`Connection::pragma_update`] always quotes its argument
/// with single quotes, which would turn `x'…'` into `'x''…'''` — not
/// what `SQLCipher` wants. So we build the statement by hand. The hex
/// payload is constrained to `[0-9a-f]` by [`hex_encode`], so there's
/// no injection surface; even so, the hex string lives in a
/// [`Zeroizing`] buffer and is wiped as soon as the PRAGMA returns.
fn apply_key(conn: &Connection, key: &DbKey) -> Result<(), rusqlite::Error> {
    let hex = hex_encode(key.as_bytes());
    let mut stmt = Zeroizing::new(String::with_capacity(hex.len() + 18));
    stmt.push_str("PRAGMA key = \"x'");
    stmt.push_str(&hex);
    stmt.push_str("'\"");
    conn.execute_batch(&stmt)
}

/// Lowercase hex-encode 32 bytes. Wrapped in [`Zeroizing`] so the
/// formatted key string is wiped from memory after the PRAGMA runs.
fn hex_encode(bytes: &[u8; 32]) -> Zeroizing<String> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = Zeroizing::new(String::with_capacity(bytes.len() * 2));
    for b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Load the per-vault fingerprint key from `setting`, generating and
/// persisting a fresh 32-byte random key if no row exists.
///
/// The key is stored in `setting.value` as a 32-byte BLOB. Encryption
/// at rest is provided by `SQLCipher`'s page-level encryption — no
/// extra layer is applied to the row itself.
///
/// # Errors
///
/// - [`EngineError::Random`] if the OS RNG fails on a first-open path.
/// - [`EngineError::Sqlite`] for read/write failures, or if a row
///   exists but its value isn't 32 bytes (indicates corruption).
fn ensure_fingerprint_key(conn: &mut Connection) -> Result<Zeroizing<[u8; 32]>, EngineError> {
    let existing: Option<Vec<u8>> = conn
        .query_row(
            "SELECT value FROM setting WHERE key = 'fingerprint_key'",
            [],
            |row| row.get::<_, Vec<u8>>(0),
        )
        .map(Some)
        .or_else(|err| match err {
            rusqlite::Error::QueryReturnedNoRows => Ok(None),
            other => Err(other),
        })?;

    if let Some(bytes) = existing {
        let mut buf = Zeroizing::new([0u8; 32]);
        if bytes.len() != 32 {
            // Corrupt / wrong-shape row. Surface as a SQLite-flavoured
            // error rather than panicking. A dedicated variant could
            // land later once we have a story for recovery.
            return Err(EngineError::Sqlite(
                rusqlite::Error::IntegralValueOutOfRange(
                    0,
                    i64::try_from(bytes.len()).unwrap_or(i64::MAX),
                ),
            ));
        }
        buf.copy_from_slice(&bytes);
        // Best-effort wipe of the rusqlite-allocated buffer.
        let mut bytes = bytes;
        bytes.fill(0);
        return Ok(buf);
    }

    let mut buf = Zeroizing::new([0u8; 32]);
    getrandom::getrandom(buf.as_mut_slice())?;

    conn.execute(
        "INSERT INTO setting(key, value) VALUES ('fingerprint_key', ?1)",
        rusqlite::params![&buf[..]],
    )?;

    Ok(buf)
}

/// Recognise `SQLCipher`'s wrong-key signal.
///
/// `SQLCipher` returns extended error code 26 (`SQLITE_NOTADB`) with the
/// message "file is not a database" the first time an encrypted page
/// is read with an incorrect key. We match on the primary error code
/// since the extended-code mapping isn't stable across versions.
fn is_wrong_key(err: &rusqlite::Error) -> bool {
    matches!(
        err,
        rusqlite::Error::SqliteFailure(e, _) if e.code == rusqlite::ErrorCode::NotADatabase
    )
}

/// The sidecar file beside the mirror DB at `base` for a given `SQLite`
/// suffix. An empty suffix is `base` itself; otherwise the suffix is
/// appended to the filename verbatim (`SQLite` names WAL-mode sidecars
/// `<db>-wal` / `<db>-shm` and a rollback journal `<db>-journal`, with
/// no separating dot). Built by extending the `OsStr` so it is correct
/// regardless of the path's extension.
fn sidecar_path(base: &Path, suffix: &str) -> PathBuf {
    if suffix.is_empty() {
        return base.to_path_buf();
    }
    let mut os = base.as_os_str().to_owned();
    os.push(suffix);
    PathBuf::from(os)
}

/// Remove `path`, treating "already absent" as success. Returns whether
/// a file was actually removed (`true`) or was already absent (`false`).
/// Used by [`Engine::purge_local_data`]: a WAL/SHM sidecar may have been
/// checkpointed away before teardown, and a re-run of a partial purge
/// must converge — neither case is an error, and the distinction lets
/// purge count what it actually unlinked (a crypto-shred unlinks the
/// ciphertext; it does not scrub the freed blocks — confidentiality
/// rests on the destroyed key, per `Engine::purge_local_data`).
fn remove_file_if_present(path: &Path) -> std::io::Result<bool> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(true),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(err),
    }
}

/// What `SQLite` may keep beside a database: the WAL-mode `-wal` / `-shm`
/// siblings and a legacy rollback `-journal`.
const DATABASE_COMPANION_SUFFIXES: [&str; 3] = ["-wal", "-shm", "-journal"];

/// Names the mirror [`Engine::rebuild_local_data`] builds, beside the one it
/// is to replace.
const STAGED_MIRROR_SUFFIX: &str = "-rebuild";

/// Unlink the files `base` plus each of `suffixes` names. Returns the count
/// of files actually unlinked and the first IO error (if any) — every suffix
/// is attempted regardless, and absent files are not errors.
fn unlink_suffixed(base: &Path, suffixes: &[&str]) -> (u32, Option<std::io::Error>) {
    let mut removed: u32 = 0;
    let mut first_err: Option<std::io::Error> = None;
    for suffix in suffixes {
        match remove_file_if_present(&sidecar_path(base, suffix)) {
            Ok(true) => removed += 1,
            Ok(false) => {}
            Err(err) => {
                first_err.get_or_insert(err);
            }
        }
    }
    (removed, first_err)
}

/// [`unlink_suffixed`] for the whole database at `base`: its companions, then
/// the file itself.
fn unlink_database_files(base: &Path) -> (u32, Option<std::io::Error>) {
    let (companions, companions_err) = unlink_suffixed(base, &DATABASE_COMPANION_SUFFIXES);
    let (file, file_err) = unlink_suffixed(base, &[""]);
    (companions + file, companions_err.or(file_err))
}

/// Unlink the mirror's full on-disk footprint: the database at `base`, and a
/// new one an interrupted rebuild left beside it.
fn unlink_sidecar_files(base: &Path) -> (u32, Option<std::io::Error>) {
    let (mirror, mirror_err) = unlink_database_files(base);
    let (staged, staged_err) = unlink_database_files(&sidecar_path(base, STAGED_MIRROR_SUFFIX));
    (mirror + staged, mirror_err.or(staged_err))
}

/// Put the closed, single-file mirror at `staged` in the place of the one at
/// `db_path`. Returns the count of the old mirror's files that went.
///
/// The order is what makes a swap cut short safe. The old database goes
/// first: without its WAL it would still open, short of its newest changes.
/// Its companions go before the new file arrives, which would otherwise read
/// the old WAL as its own. `SQLite` deletes a WAL that has no database.
fn swap_in_mirror(staged: &Path, db_path: &Path) -> Result<u32, std::io::Error> {
    let old_file = u32::from(remove_file_if_present(db_path)?);
    let (companions, err) = unlink_suffixed(db_path, &DATABASE_COMPANION_SUFFIXES);
    if let Some(err) = err {
        return Err(err);
    }
    crate::save::sync_parent_dir(db_path);
    std::fs::rename(staged, db_path)?;
    crate::save::sync_parent_dir(db_path);
    Ok(companions + old_file)
}

/// The setting row holding the content hash of the file the mirror last
/// came to correspond with ([`Engine::vouch_current_file`]). Written with
/// the signature, so the two always describe the same file.
const KDBX_VOUCHED_CONTENT_HASH: &str = "kdbx_vouched_content_hash";

/// The setting row holding the key factors (password + keyfile) the vault was
/// last opened or saved under ([`crate::save::KeyFactorRecord`]). Not a
/// `meta.%` key, so it survives a meta wipe (a rebuild from memory) exactly as
/// the signature and hash do.
const KDBX_KEY_FACTORS: &str = "kdbx_key_factors";

/// A second set the mirror accepts, there only from just before a save under
/// other factors than [`KDBX_KEY_FACTORS`] until factors are next recorded
/// ([`write_key_factors`]), which happens at the end of that save or, if it was
/// cut short, at the next one or when the file is next merged.
const KDBX_NEXT_KEY_FACTORS: &str = "kdbx_next_key_factors";

/// Move the watermark: the vault file holds the mirror up to `seq`.
fn write_persisted_seq(tx: &rusqlite::Transaction<'_>, seq: i64) -> Result<(), EngineError> {
    tx.execute(
        "UPDATE setting SET value = ?1 WHERE key = 'persistence.persisted_seq'",
        rusqlite::params![seq],
    )?;
    Ok(())
}

/// A number that changes, as this connection reads it, only when another
/// connection commits to the mirror.
fn data_version(conn: &Connection) -> Result<i64, EngineError> {
    Ok(conn.query_row("PRAGMA data_version", [], |row| row.get(0))?)
}

/// Records `file` as the one the mirror corresponds with: its signature and
/// its content hash, and the key `factors` that opened or wrote it. `None`
/// leaves the recorded factors as they are.
fn write_kdbx_correspondence(
    tx: &rusqlite::Transaction<'_>,
    file: &crate::save::VouchedFile,
    factors: Option<&crate::save::KeyFactorRecord>,
) -> Result<(), EngineError> {
    write_kdbx_state_signature(tx, &file.signature)?;
    tx.execute(
        "INSERT OR REPLACE INTO setting(key, value) VALUES (?1, ?2)",
        rusqlite::params![KDBX_VOUCHED_CONTENT_HASH, &file.content_hash[..]],
    )?;
    if let Some(factors) = factors {
        write_key_factors(tx, factors)?;
    }
    Ok(())
}

/// Make `factors` the only ones the mirror accepts.
fn write_key_factors(
    tx: &rusqlite::Transaction<'_>,
    factors: &crate::save::KeyFactorRecord,
) -> Result<(), EngineError> {
    tx.execute(
        "INSERT OR REPLACE INTO setting(key, value) VALUES (?1, ?2)",
        rusqlite::params![KDBX_KEY_FACTORS, factors.to_row()],
    )?;
    tx.execute(
        "DELETE FROM setting WHERE key = ?1",
        rusqlite::params![KDBX_NEXT_KEY_FACTORS],
    )?;
    Ok(())
}

/// The key factors the mirror accepts: one set, two while a save under new
/// ones is unrecorded, or none if it never recorded any.
fn read_key_factors(conn: &Connection) -> Result<Vec<crate::save::KeyFactorRecord>, EngineError> {
    conn.prepare("SELECT value FROM setting WHERE key IN (?1, ?2) ORDER BY key")?
        .query_map(
            rusqlite::params![KDBX_KEY_FACTORS, KDBX_NEXT_KEY_FACTORS],
            |row| row.get::<_, Vec<u8>>(0),
        )?
        .map(|row| crate::save::KeyFactorRecord::from_row(&row?))
        .collect()
}

/// [`Engine::check_factors`]'s yes.
pub(crate) struct Admitted {
    /// The factors the file's were judged against.
    pub(crate) accepted: Vec<crate::save::KeyFactorRecord>,
    /// The file's aren't among them: the previous ones vouched for it.
    pub(crate) key_changed: bool,
}

/// Persist `sig` as the mirror's recorded KDBX state signature.
fn write_kdbx_state_signature(
    tx: &rusqlite::Transaction<'_>,
    sig: &crate::KdbxStateSignature,
) -> Result<(), EngineError> {
    tx.execute(
        "INSERT OR REPLACE INTO setting(key, value) VALUES ('kdbx_state_signature_mtime_ms', ?1)",
        rusqlite::params![sig.mtime_ms],
    )?;
    // Store as i64 — SQLite has no native u64. Sizes up to
    // i64::MAX (8 exabytes) fit; KDBX files in practice are <100MB.
    let byte_count_i64 = i64::try_from(sig.byte_count).unwrap_or(i64::MAX);
    tx.execute(
        "INSERT OR REPLACE INTO setting(key, value) VALUES ('kdbx_state_signature_byte_count', ?1)",
        rusqlite::params![byte_count_i64],
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_encode_lowercases_all_bytes() {
        let bytes = [0xab; 32];
        let s = hex_encode(&bytes);
        assert_eq!(&*s, &"ab".repeat(32));
    }

    #[test]
    fn hex_encode_handles_zero_and_ff() {
        let mut bytes = [0u8; 32];
        bytes[0] = 0x00;
        bytes[1] = 0xff;
        bytes[2] = 0x10;
        bytes[3] = 0x0f;
        let s = hex_encode(&bytes);
        assert!(s.starts_with("00ff100f"));
        assert_eq!(s.len(), 64);
    }

    /// The old database without its WAL would open as an older vault, so a
    /// swap that can't finish must not leave it.
    #[test]
    fn a_swap_that_fails_at_the_rename_leaves_no_old_database() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db_path = dir.path().join("keys.db");
        for name in ["keys.db", "keys.db-wal", "keys.db-shm"] {
            std::fs::write(dir.path().join(name), "old").expect("write");
        }

        // Nothing is staged, so the rename fails once the old files are gone.
        swap_in_mirror(&dir.path().join("keys.db-rebuild"), &db_path)
            .expect_err("nothing to rename");

        assert_eq!(std::fs::read_dir(dir.path()).expect("read dir").count(), 0);
    }

    #[test]
    fn a_swap_that_cannot_remove_the_old_database_leaves_its_wal() {
        let dir = tempfile::tempdir().expect("tempdir");
        let db_path = dir.path().join("keys.db");
        let wal = dir.path().join("keys.db-wal");
        // A directory can't be unlinked as a file.
        std::fs::create_dir(&db_path).expect("create dir");
        std::fs::write(&wal, "old").expect("write");

        swap_in_mirror(&dir.path().join("keys.db-rebuild"), &db_path)
            .expect_err("the old database is still there");

        assert!(wal.exists(), "the old database keeps its WAL");
    }
}
