//! `SQLite` → KDBX serialise — task 2.5.
//!
//! Projects the engine's `SQLite` mirror back into a fresh
//! [`Vault`](keepass_core::model::Vault), installs it on the supplied
//! [`Kdbx<Unlocked>`] handle, calls
//! [`Kdbx::save_to_bytes`](keepass_core::kdbx::Kdbx::save_to_bytes) to
//! re-encrypt under the existing crypto envelope, and atomically writes
//! the resulting bytes to disk.
//!
//! ## Meta preservation
//!
//! Since migration 0003 the projection reconstitutes the full
//! [`Meta`](keepass_core::model::Meta) block (every scalar field, the
//! custom-icons pool, custom-data items, memory-protection flags,
//! unknown-xml fragments) *and* `Vault::deleted_objects` from `SQLite`.
//! The save path no longer needs the live `Kdbx` handle to carry any
//! of these forward — `replace_vault(projected)` overwrites the
//! handle's vault wholesale and is sufficient.
//!
//! ## Atomic write
//!
//! Bytes go to a tempfile (`tempfile::NamedTempFile::new_in`) and are
//! flushed + `sync_all`'d before
//! [`NamedTempFile::persist`](tempfile::NamedTempFile::persist) renames
//! over the destination. The tempfile is created in the destination's
//! parent directory by default; callers that need to override this
//! (e.g. sandboxed macOS frontends saving to iCloud Drive, where the
//! security-scoped bookmark grants write access to the kdbx *file* but
//! not its surrounding folder) can pass an explicit `temp_dir` through
//! [`Engine::save_to_kdbx`]. Same-volume rename is still required for
//! atomicity; on darwin both iCloud Drive and `NSTemporaryDirectory()`
//! live on the user's home volume. The parent directory is then opened
//! and `sync_all`'d so the rename survives a power loss between the
//! file sync and a hypothetical follow-up crash. After the rename the
//! save records the written file's mtime + size as its signatures
//! (`written_signature`): from a stat of the destination when that is
//! still the file it wrote, and from the written file's own handle when
//! another file has been renamed over it, so that file is never recorded
//! as the save's own.

use std::fs::{File, Metadata};
use std::io::{Read, Write};
use std::path::Path;
use std::sync::Arc;
use std::time::SystemTime;

use keepass_core::CompositeKey;
use keepass_core::crypto::compression::DEFAULT_LIMIT_BYTES;
use keepass_core::kdbx::{Kdbx, Unlocked};
use rusqlite::Connection;

use crate::engine::Engine;
use crate::error::EngineError;

/// `(mtime, size)` of the last KDBX file this engine wrote.
///
/// Recorded by [`Engine::save_to_kdbx`] after the atomic rename, and
/// (in task 2.6) consumed by the file watcher integration to suppress
/// spurious external-change fires from our own writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SelfWriteSignature {
    /// `modified` timestamp of the written file, as returned by the
    /// filesystem immediately after the rename.
    pub mtime: SystemTime,
    /// Byte length of the written file.
    pub size: u64,
}

/// `(mtime, size)` of the KDBX file whose contents the engine's
/// `SQLite` mirror currently corresponds to.
///
/// Recorded after a successful
/// [`Engine::ingest_from_kdbx`](crate::engine::Engine::ingest_from_kdbx)
/// (via [`Engine::record_kdbx_state_signature`](crate::engine::Engine::record_kdbx_state_signature))
/// and after a successful [`Engine::save_to_kdbx`](crate::engine::Engine::save_to_kdbx)
/// (automatic — the save path already has the path on hand). Persisted
/// in the `setting` table so the value survives engine close + reopen.
///
/// Distinct from [`SelfWriteSignature`]: that one is consumed by the
/// file-watcher self-write suppression on a single match (consume-on-match)
/// and would lose its meaning if shared with the ingest path. This
/// signature is a stable "what does my `SQLite` state correspond to on
/// disk?" indicator that Keys-Mac uses to skip re-ingest on unlock when
/// the on-disk KDBX hasn't changed since the last sync.
///
/// Shape mirrors `SelfWriteSignature` semantically but uses
/// `mtime_ms: i64` (milliseconds since Unix epoch) for cross-FFI
/// compatibility — Swift consumers compute the same value from
/// `FileManager`'s `modificationDate.timeIntervalSince1970 * 1000`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdbxStateSignature {
    /// `modified` timestamp of the KDBX file at the moment the signature
    /// was recorded, in milliseconds since the Unix epoch.
    pub mtime_ms: i64,
    /// Byte length of the KDBX file.
    pub byte_count: u64,
}

/// A vault file the engine has accepted as the vault's own: one it wrote,
/// ingested or settled against. `content_hash` is the BLAKE3 hash of the
/// exact bytes it wrote or read, so it names those bytes and nothing else;
/// `signature` is the file's stat, a hint for "maybe changed since".
///
/// The engine reports one through its persistence tap
/// ([`Engine::set_persistence_tap`](crate::engine::Engine::set_persistence_tap))
/// at every point where the mirror and its file come to correspond, and
/// records the signature as it always has. The one file it reports without
/// having accepted it is a [`MirrorHeld::Short`] one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VouchedFile {
    pub signature: KdbxStateSignature,
    pub content_hash: [u8; 32],
}

impl VouchedFile {
    /// The file whose bytes are `bytes` and whose stat is `signature`.
    #[must_use]
    pub fn of(bytes: &[u8], signature: KdbxStateSignature) -> Self {
        Self {
            signature,
            content_hash: *blake3::hash(bytes).as_bytes(),
        }
    }

    /// Reads the file at `path` once: its bytes, and the file they make,
    /// with the stat taken as [`KdbxStateSignature::read_file`] takes it.
    ///
    /// # Errors
    ///
    /// [`EngineError::Io`] if the file can't be opened, stat'd or read.
    pub fn read(path: &Path) -> Result<(Vec<u8>, Self), EngineError> {
        let (bytes, signature) = KdbxStateSignature::read_file(path)?;
        let file = Self::of(&bytes, signature);
        Ok((bytes, file))
    }
}

/// How much of the mirror a [`VouchedFile`] holds, as reported with it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MirrorHeld {
    /// Every change up to this [`PersistenceState::mutation_seq`]. One made
    /// while a save ran is past it.
    UpTo(i64),
    /// The file was ingested, replacing the mirror: no change made to the
    /// mirror before then is in it.
    Replaced,
    /// The file was merged and lacks something the mirror holds, though the
    /// mirror owes it no write ([`Engine::file_is_short`]): nothing the mirror
    /// holds is known to be in it.
    ///
    /// [`Engine::file_is_short`]: crate::engine::Engine::file_is_short
    Short,
}

/// What a [`PersistenceTap`] calls with each file and how much of the mirror
/// it holds.
pub type PersistenceReport = dyn Fn(&VouchedFile, MirrorHeld) + Send + Sync;

/// Where an engine reports each [`VouchedFile`]. Called synchronously on
/// the thread that recorded the correspondence, after its transaction
/// commits, so it must be cheap and must not call back into the engine.
#[derive(Clone)]
pub struct PersistenceTap(Arc<PersistenceReport>);

impl PersistenceTap {
    /// A tap that reports through `report`.
    #[must_use]
    pub fn new(report: Arc<PersistenceReport>) -> Self {
        Self(report)
    }

    pub(crate) fn report(&self, file: &VouchedFile, held: MirrorHeld) {
        (self.0)(file, held);
    }
}

impl std::fmt::Debug for PersistenceTap {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PersistenceTap")
    }
}

/// The engine's persistence watermark pair — the "does the KDBX still
/// owe a write?" truth, owned below the seam (migration 0012).
///
/// `mutation_seq` advances (via `AFTER`-triggers, inside the mutating
/// transaction) whenever any projected vault content changes.
/// `persisted_seq` is the `mutation_seq` captured at the *start* of
/// the last successful persist or mirror↔disk correspondence point
/// (save, ingest, rebuild). A mutation landing while a persist is in
/// flight therefore stays strictly greater than `persisted_seq` and
/// can never be masked by that persist's completion.
///
/// Both values live in the `setting` table, so the answer survives
/// close + reopen: a process that crashed after a mutation but before
/// a save reopens visibly dirty, and the frontend's orchestrator
/// flushes instead of the KDBX silently lagging.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PersistenceState {
    /// Monotonic content-change counter (trigger-maintained).
    pub mutation_seq: i64,
    /// `mutation_seq` at the start of the last successful persist.
    pub persisted_seq: i64,
}

impl PersistenceState {
    /// `true` when the mirror holds content the KDBX file has not been
    /// handed yet — i.e. a `save_to_kdbx` is owed.
    ///
    /// `false` isn't proof that the file holds everything: see
    /// [`Engine::file_is_short`](crate::engine::Engine::file_is_short).
    #[must_use]
    pub fn is_dirty(&self) -> bool {
        self.mutation_seq > self.persisted_seq
    }

    /// Read the watermark pair through `conn` — a plain connection or an
    /// open transaction, so a caller can check and act under one lock.
    pub(crate) fn read(conn: &Connection) -> Result<Self, EngineError> {
        let read = |key: &str| -> Result<i64, EngineError> {
            conn.query_row(
                "SELECT value FROM setting WHERE key = ?1",
                rusqlite::params![key],
                |row| row.get::<_, i64>(0),
            )
            .map_err(EngineError::Sqlite)
        };
        Ok(Self {
            mutation_seq: read("persistence.mutation_seq")?,
            persisted_seq: read("persistence.persisted_seq")?,
        })
    }
}

/// Inside an open (IMMEDIATE) transaction, has the mirror moved since a
/// projection or read taken when its `mutation_seq` was `projected_at_seq`?
///
/// A read-then-write operation reads the seq before projecting (or listing
/// the rows it will act on), then takes the write lock and calls this as the
/// first thing under it. Another connection that committed a mutation in the
/// gap has bumped `mutation_seq`, so a different value means the plan is stale
/// and must not be applied — the caller re-projects and retries, or refuses.
///
/// Note the limit shared with [`PersistenceState`]'s own checks: `conflict_*`
/// writes don't move `mutation_seq`, so a caller that also depends on specific
/// parked conflict rows re-checks those separately (as the projected-vault
/// replace does with its `consumed` rows).
pub(crate) fn mirror_moved_since(
    conn: &Connection,
    projected_at_seq: i64,
) -> Result<bool, EngineError> {
    Ok(PersistenceState::read(conn)?.mutation_seq != projected_at_seq)
}

impl KdbxStateSignature {
    /// Stat `path` and build a signature from its `(mtime, size)` —
    /// the same truncating-millisecond formula
    /// [`Engine::record_kdbx_state_signature`](crate::engine::Engine::record_kdbx_state_signature)
    /// persists, so a caller-side comparison can never drift from the
    /// recorded value.
    ///
    /// # Errors
    ///
    /// [`EngineError::Io`] if `path` can't be stat'd or its mtime read.
    pub fn from_path(path: &Path) -> Result<Self, EngineError> {
        Self::from_metadata(&std::fs::metadata(path)?)
    }

    /// Read the file at `path`, returning its bytes and the signature of
    /// that same file.
    ///
    /// This is the only signature a read may record, because a stat taken
    /// later describes whatever is at the path by then. The stat is of the
    /// open handle, so a writer renaming a new file over `path` can't come
    /// between the two, and it precedes the read, so one writing in place
    /// leaves a signature older than the bytes. A stale signature only costs
    /// a redundant merge next time; a too-new one would mark unread content
    /// as seen.
    ///
    /// # Errors
    ///
    /// [`EngineError::Io`] if the file can't be opened, stat'd or read.
    pub fn read_file(path: &Path) -> Result<(Vec<u8>, Self), EngineError> {
        let mut file = File::open(path)?;
        let signature = Self::from_metadata(&file.metadata()?)?;
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)?;
        Ok((bytes, signature))
    }

    /// The signature of a file described by `meta`.
    fn from_metadata(meta: &Metadata) -> Result<Self, EngineError> {
        let mtime = meta.modified()?;
        let mtime_ms = match mtime.duration_since(SystemTime::UNIX_EPOCH) {
            Ok(d) => i64::try_from(d.as_millis()).unwrap_or(i64::MAX),
            Err(e) => {
                // Pre-1970 mtime — clamp to negative ms.
                -i64::try_from(e.duration().as_millis()).unwrap_or(i64::MAX)
            }
        };
        Ok(Self {
            mtime_ms,
            byte_count: meta.len(),
        })
    }
}

/// Engine-internal entry point. Called from
/// [`Engine::save_to_kdbx`](crate::engine::Engine::save_to_kdbx).
///
/// Returns the file written and the `mutation_seq` it was projected at, which
/// a new-file tail needs to settle the watermark against (see
/// [`Engine::settle_new_file`](crate::engine::Engine::settle_new_file)).
pub(crate) fn save(
    engine: &mut Engine,
    path: &Path,
    kdbx: &mut Kdbx<Unlocked>,
    temp_dir: Option<&Path>,
) -> Result<(VouchedFile, i64), EngineError> {
    save_inner(engine, path, kdbx, temp_dir, None, Destination::VaultFile)
}

/// Save-as entry point. Called from
/// [`Engine::save_to_new_kdbx`](crate::engine::Engine::save_to_new_kdbx).
pub(crate) fn save_new(
    engine: &mut Engine,
    path: &Path,
    envelope: &mut Kdbx<Unlocked>,
    role: NewFileRole,
    temp_dir: Option<&Path>,
) -> Result<(), EngineError> {
    let destination = match role {
        NewFileRole::VaultFile => Destination::NewVaultFile,
        NewFileRole::Copy => Destination::NewCopy,
    };
    let (written, seq_at_start) = save_inner(engine, path, envelope, temp_dir, None, destination)?;
    if role == NewFileRole::Copy {
        return Ok(());
    }
    // The new envelope's facts (cipher, KDF settings) become the recorded
    // ones, and the file just written holds them, so the mirror still
    // corresponds to it: refresh the facts and settle the watermark past them,
    // unless another writer moved the mirror while the save ran — then the
    // file lacks that change and the mirror is left owing a write.
    engine.settle_new_file(&written, envelope.outer_header(), seq_at_start)?;
    Ok(())
}

/// What a file written by
/// [`Engine::save_to_new_kdbx`](crate::engine::Engine::save_to_new_kdbx) is
/// to the mirror.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NewFileRole {
    /// The vault's file from now on: the mirror corresponds to it, and owes
    /// it nothing. The caller re-points the vault at it.
    VaultFile,
    /// A copy beside the vault's own file, wherever that is: what the mirror
    /// corresponds to, and whatever it owes that file, are unchanged.
    Copy,
}

/// The KDF settings a new envelope for this vault is minted at: those its
/// mirror recorded, from
/// [`Engine::new_envelope_settings`](crate::engine::Engine::new_envelope_settings).
/// Detached from the engine so the derivation needn't hold it.
pub struct NewEnvelopeSettings(pub(crate) keepass_core::format::KdfParams);

impl NewEnvelopeSettings {
    /// Mint an empty KDBX4 envelope keyed by `key`: AES-256-CBC, these KDF
    /// settings, every seed fresh. Slow: it runs the key derivation.
    ///
    /// # Errors
    ///
    /// [`EngineError::Serialise`] if the OS random source or the derivation
    /// fails.
    pub fn mint(&self, key: &CompositeKey) -> Result<Kdbx<Unlocked>, EngineError> {
        // The name is never written: a save replaces the empty vault's
        // contents, name and root group included.
        Kdbx::create_empty_v4(key, "")
            .and_then(|mut kdbx| kdbx.rekey_with_kdf(key, &self.0).map(|()| kdbx))
            .map_err(|e| EngineError::Serialise(format!("create a new vault envelope: {e}")))
    }
}

/// Re-keying entry point. Called from
/// [`Engine::rekey_to_kdbx`](crate::engine::Engine::rekey_to_kdbx).
///
/// Identical to [`save`] except that, after the `SQLite` mirror has
/// been projected onto `kdbx` and before serialisation, the handle's
/// crypto envelope is rotated to `new_key` via
/// [`Kdbx::rekey`](keepass_core::kdbx::Kdbx::rekey). The bytes written
/// to disk therefore open **only** under `new_key`; the key `kdbx` was
/// unlocked with no longer decrypts them.
pub(crate) fn save_rekeyed(
    engine: &mut Engine,
    path: &Path,
    kdbx: &mut Kdbx<Unlocked>,
    new_key: &CompositeKey,
    temp_dir: Option<&Path>,
) -> Result<VouchedFile, EngineError> {
    let (written, _seq_at_start) = save_inner(
        engine,
        path,
        kdbx,
        temp_dir,
        Some(new_key),
        Destination::VaultFile,
    )?;
    Ok(written)
}

// Test seam: a one-shot action a unit test can arm to run inside a save,
// after the mirror is projected (so the bytes about to be written are fixed)
// and before the correspondence is recorded — the exact window a write by
// another connection would land in, one the file can't hold. It lets a test
// commit such a change and assert the save leaves the mirror owing it rather
// than marking it saved. Compiled out of non-test builds entirely.
#[cfg(test)]
thread_local! {
    static POST_PROJECTION_INTERPOSE: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
}

/// Arms the save's post-projection interpose. The action runs once, inside the
/// next save on this thread, then disarms itself.
#[cfg(test)]
pub(crate) fn arm_post_projection_interpose(action: impl FnOnce() + 'static) {
    POST_PROJECTION_INTERPOSE.with(|cell| *cell.borrow_mut() = Some(Box::new(action)));
}

#[cfg(test)]
fn run_post_projection_interpose() {
    let armed = POST_PROJECTION_INTERPOSE.with(|cell| cell.borrow_mut().take());
    if let Some(action) = armed {
        action();
    }
}

// Test seam: a one-shot action a unit test can arm to run at the start of a
// new-file tail ([`Engine::settle_new_file`]) — the window between a save's own
// record of its file and the tail's settle. It lets a test have another
// connection fully save there (moving the mirror and recording its own save, so
// `mutation_seq == persisted_seq` is restored) and assert the tail still leaves
// the mirror owing the change this save's file lacks. Compiled out of non-test
// builds entirely.
#[cfg(test)]
thread_local! {
    static PRE_SETTLE_INTERPOSE: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
}

/// Arms the new-file tail's pre-settle interpose. The action runs once, at the
/// start of the next [`Engine::settle_new_file`] on this thread, then disarms.
#[cfg(test)]
pub(crate) fn arm_pre_settle_interpose(action: impl FnOnce() + 'static) {
    PRE_SETTLE_INTERPOSE.with(|cell| *cell.borrow_mut() = Some(Box::new(action)));
}

#[cfg(test)]
pub(crate) fn run_pre_settle_interpose() {
    let armed = PRE_SETTLE_INTERPOSE.with(|cell| cell.borrow_mut().take());
    if let Some(action) = armed {
        action();
    }
}

/// Shared body of [`save`], [`save_rekeyed`] and [`save_new`].
///
/// They differ in *where the new ciphertext's key comes from* — a plain
/// save re-encrypts under the envelope `kdbx` already carries; a re-key
/// rotates that envelope to `rekey` first — and in what `path` is to the
/// vault (`destination`). Everything else — projection, atomic write,
/// signatures, blob GC — is identical, so it lives here once rather than
/// being copied into near-identical functions.
fn save_inner(
    engine: &mut Engine,
    path: &Path,
    kdbx: &mut Kdbx<Unlocked>,
    temp_dir: Option<&Path>,
    rekey: Option<&CompositeKey>,
    destination: Destination,
) -> Result<(VouchedFile, i64), EngineError> {
    // A mirror that never captured its file's facets would write a file
    // without them: refuse before anything is projected or written.
    engine.ensure_facets_captured()?;

    // Attachments that alone are more than a file can hold: refuse now.
    // `save_to_bytes` would refuse too, but only once the vault has been
    // copied several times over to build the file, which a phone may not
    // have the memory for.
    crate::mutations::ensure_attachments_fit(
        engine.conn(),
        kdbx.version(),
        kdbx.outer_header().compression,
        DEFAULT_LIMIT_BYTES,
    )?;

    // 0. Snapshot the mutation watermark BEFORE projecting. The bytes
    //    we are about to write represent the mirror as of this instant;
    //    any mutation that lands after this point (should the engine
    //    ever admit one mid-save) must stay dirty past this persist.
    let seq_at_start = engine.persistence_state()?.mutation_seq;

    // 1. Project the SQLite mirror back to a Vault. After migration
    //    0003, the projection reconstitutes the full `Meta` and
    //    `deleted_objects` — no live-handle splice required.
    let projected = engine.project_to_vault()?;

    // 2. Install the projected vault on `kdbx`. The handle's previous
    //    vault contents (entries, groups, meta) are replaced wholesale.
    kdbx.replace_vault(projected);

    // Test seam: the bytes to be written are now fixed (projection taken,
    // installed on `kdbx`), and `seq_at_start` predates any write a test fires
    // here, so such a write stays dirty past this save. A no-op outside tests.
    #[cfg(test)]
    run_post_projection_interpose();

    // 2b. Re-key path only: rotate the crypto envelope (fresh master
    //     seed, IV, and KDF salt/transform-seed; transformed key
    //     re-derived against `new_key`) so the bytes serialised next
    //     decrypt only under `new_key`. Applied *after* `replace_vault`
    //     so the `master_key_changed` / `settings_changed` meta stamps
    //     `rekey` writes land on the vault that actually gets
    //     serialised (the mirror picks them up on its next ingest from
    //     disk). The inner-stream key that protects field values is
    //     untouched — it's independent of the master key — so projected
    //     protected fields survive the rotation unchanged.
    if let Some(new_key) = rekey {
        kdbx.rekey(new_key)
            .map_err(|e| EngineError::Serialise(e.to_string()))?;
    }

    // 3. Serialise.
    let bytes = kdbx
        .save_to_bytes()
        .map_err(|e| crate::error::save_failure(&e))?;

    // 4. Atomic write, over a file the mirror has absorbed. Checked last,
    //    so the window for another writer to land unseen is the stat-to-
    //    rename gap rather than the whole projection. A write that refuses
    //    any file at the path has nothing to check.
    let existing = match destination {
        Destination::VaultFile => {
            ensure_replaceable(engine, path)?;
            Existing::Replace
        }
        Destination::NewVaultFile | Destination::NewCopy => Existing::Refuse,
    };
    let written_file = write_durably(path, &bytes, temp_dir, existing)?;
    let written_meta = written_signature(path, written_file)?;

    let written = VouchedFile::of(&bytes, KdbxStateSignature::from_metadata(&written_meta)?);
    // A copy isn't the file this mirror corresponds to, so nothing below
    // concerns it.
    if let Destination::NewCopy = destination {
        return Ok((written, seq_at_start));
    }

    // 5. Record signature.
    engine.set_last_self_write(SelfWriteSignature {
        mtime: written_meta.modified()?,
        size: written_meta.len(),
    });

    // 6. Record the kdbx-state signature so Keys-Mac can skip re-ingest
    //    on the next unlock if SQLite already matches the on-disk KDBX.
    //    Stored separately from the self-write signature because that
    //    one is consume-on-match (file-watcher suppression) — sharing
    //    would let an ingest's signature swallow a real subsequent
    //    external-change event. The same call advances the persistence
    //    watermark to the sequence snapshotted at step 0 — the file
    //    just written corresponds to the mirror as of save start, not
    //    as of now. The file is vouched for by the bytes just written;
    //    the stat is only the hint that goes with them, and it is of the
    //    file this save wrote, whatever is at `path` now.
    engine.record_kdbx_correspondence(written, seq_at_start)?;

    // 7. Sweep the mirror's attachment blob pool — the mirror-side twin
    //    of keepass-core's save-time `gc_binaries_pool` for the file
    //    just written. Runs after the projection so the serialised
    //    state never references a row this removes (it only ever drops
    //    rows nothing references: no live link, no history snapshot, no
    //    parked-conflict root). A GC failure must not fail a save that
    //    already landed on disk — surfaced on stderr, never swallowed
    //    silently (the transaction rolls back, so a failed sweep just
    //    leaves the garbage for the next save).
    if let Err(e) = crate::mutations::gc_attachment_blobs(engine.conn_mut()) {
        eprintln!("keys-engine: attachment blob GC failed (save unaffected): {e}");
    }

    Ok((written, seq_at_start))
}

/// Refuse with [`EngineError::VaultFileChanged`] unless the file now at
/// `path` is one the mirror has absorbed, so a write may replace it without
/// discarding changes nothing merged. The cases are those documented on
/// [`Engine::save_to_kdbx`](crate::engine::Engine::save_to_kdbx).
pub(crate) fn ensure_replaceable(engine: &Engine, path: &Path) -> Result<(), EngineError> {
    match KdbxStateSignature::from_path(path) {
        Ok(on_disk) => ensure_absorbed(engine, on_disk),
        // No file at the path: the write replaces nothing.
        Err(EngineError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

/// [`ensure_replaceable`] for a file already stat'd (or read): `signature`
/// must be the file the mirror last corresponded with or the one this engine
/// last reconciled, unless the mirror is unsigned.
pub(crate) fn ensure_absorbed(
    engine: &Engine,
    signature: KdbxStateSignature,
) -> Result<(), EngineError> {
    // An unsigned mirror's first save: it has never corresponded with a
    // vault file, so there is no file of its own to have moved on.
    let Some(recorded) = engine.kdbx_state_signature()? else {
        return Ok(());
    };
    if signature == recorded || engine.merged_file() == Some(signature) {
        Ok(())
    } else {
        Err(EngineError::VaultFileChanged)
    }
}

/// Write `bytes` to `path` atomically.
///
/// 1. Create a `NamedTempFile` in `temp_dir` (when supplied) or the
///    destination's parent directory.
/// 2. Write all bytes, flush, `sync_all`.
/// 3. `persist` (rename) over the destination — POSIX guarantees
///    atomicity for same-volume renames.
/// 4. Open the parent directory and `sync_all` so the directory entry
///    survives a power loss.
///
/// `temp_dir`, when supplied, must live on the same filesystem volume
/// as `path` — `rename(2)` is not cross-volume atomic and will fail
/// with `EXDEV`. The override exists so sandboxed callers whose
/// security-scoped bookmark covers only the kdbx file (not its parent
/// directory) can route the tempfile through a known-writable
/// sandbox-friendly location. Public so every writer of a vault file
/// (keys-ffi's create and mark-as-test-vault) shares one durable write.
///
/// # Errors
///
/// [`EngineError::Io`] if any step up to the rename fails.
pub fn write_atomically(
    path: &Path,
    bytes: &[u8],
    temp_dir: Option<&Path>,
) -> Result<(), EngineError> {
    write_durably(path, bytes, temp_dir, Existing::Replace).map(drop)
}

/// [`write_atomically`], never over a file already at `path`: the rename
/// refuses one atomically, so a file put there meanwhile is never replaced.
/// Where the volume offers no such rename and no hard link either (some
/// network and non-APFS volumes), the write fails rather than risk
/// replacing a file.
///
/// # Errors
///
/// [`EngineError::Io`] if any step up to the rename fails, with
/// [`std::io::ErrorKind::AlreadyExists`] where a file is at `path`.
pub fn write_new_atomically(
    path: &Path,
    bytes: &[u8],
    temp_dir: Option<&Path>,
) -> Result<(), EngineError> {
    write_durably(path, bytes, temp_dir, Existing::Refuse).map(drop)
}

/// What the path a save writes to is to the vault.
#[derive(Clone, Copy)]
enum Destination {
    /// Its file: replaced, if it is one the mirror has absorbed.
    VaultFile,
    /// Its file from now on, which must not exist yet.
    NewVaultFile,
    /// A copy, which must not exist yet and records nothing.
    NewCopy,
}

/// What a durable write does with a file already at its path.
#[derive(Clone, Copy)]
enum Existing {
    Replace,
    Refuse,
}

/// The stat a save records for the file it just wrote at `path`, whose
/// handle is `written`.
///
/// The handle is closed first and `path` stat'd after, so a filesystem that
/// stamps the modification time on close is seen as later reads will see
/// it. That stat is used only if it is still the written file (same device
/// and inode); if another writer has renamed a file over `path` since, its
/// stat would mark that file as this save's, so the written file's own
/// handle is used instead and the other file stays unabsorbed.
fn written_signature(path: &Path, written: File) -> Result<Metadata, EngineError> {
    use std::os::unix::fs::MetadataExt;

    let own = written.metadata()?;
    drop(written);
    let at_path = std::fs::metadata(path)?;
    if (at_path.dev(), at_path.ino()) == (own.dev(), own.ino()) {
        Ok(at_path)
    } else {
        Ok(own)
    }
}

/// The durable write behind [`write_atomically`] and
/// [`write_new_atomically`]. Returns the handle of the file it wrote, now
/// at `path`.
fn write_durably(
    path: &Path,
    bytes: &[u8],
    temp_dir: Option<&Path>,
    existing: Existing,
) -> Result<File, EngineError> {
    let parent = path.parent().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "save path has no parent directory",
        )
    })?;

    // `tempfile::NamedTempFile::new_in` picks a random suffix and
    // creates the file with O_CREAT|O_EXCL, so there's no collision
    // with concurrent saves.
    let tmp_in = temp_dir.unwrap_or(parent);
    let mut tmp = tempfile::NamedTempFile::new_in(tmp_in)?;
    tmp.as_file_mut().write_all(bytes)?;
    tmp.as_file_mut().flush()?;
    tmp.as_file_mut().sync_all()?;

    // `persist` does an `fs::rename` under the hood, `persist_noclobber` a
    // rename that refuses an existing name; each returns the PersistError
    // on failure (which derefs to io::Error).
    let written = match existing {
        Existing::Replace => tmp.persist(path),
        Existing::Refuse => tmp.persist_noclobber(path),
    }
    .map_err(|e| e.error)?;

    sync_parent_dir(path);

    Ok(written)
}

/// Fsync the directory `path` is in, so the renames and removals made there
/// survive a power loss, and in order. Best effort: some platforms won't open
/// or sync a directory (Windows doesn't expose it the same way), and the
/// changes themselves have already happened.
pub(crate) fn sync_parent_dir(path: &Path) {
    let Some(parent) = path.parent() else { return };
    if let Ok(dir) = File::open(parent) {
        let _ = dir.sync_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_new_write_never_replaces_a_file_already_there() {
        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join("vault.kdbx");
        write_new_atomically(&path, b"first", None).expect("first write");
        assert_eq!(std::fs::read(&path).expect("read"), b"first");

        let Err(EngineError::Io(e)) = write_new_atomically(&path, b"second", None) else {
            panic!("a second new write replaced the file");
        };
        assert_eq!(e.kind(), std::io::ErrorKind::AlreadyExists);
        assert_eq!(std::fs::read(&path).expect("read"), b"first");
        // Nothing is left beside it.
        assert_eq!(std::fs::read_dir(dir.path()).expect("list").count(), 1);

        write_atomically(&path, b"replaced", None).expect("replacing write");
        assert_eq!(std::fs::read(&path).expect("read"), b"replaced");
    }

    #[test]
    fn a_save_never_records_a_file_renamed_over_its_own() {
        let dir = tempfile::tempdir().expect("dir");
        let path = dir.path().join("vault.kdbx");

        // Nothing in between: the stat is the path's, of the written file.
        let written = write_durably(&path, b"ours", None, Existing::Replace).expect("write");
        assert_eq!(written_signature(&path, written).expect("stat").len(), 4);

        // Another writer renames a different file over the path between the
        // write and the stat: the signature is still the written file's.
        let written = write_durably(&path, b"ours", None, Existing::Replace).expect("write");
        let theirs = dir.path().join("theirs.tmp");
        std::fs::write(&theirs, b"someone else's").expect("other file");
        std::fs::rename(&theirs, &path).expect("rename over");
        assert_eq!(written_signature(&path, written).expect("stat").len(), 4);
    }
}
