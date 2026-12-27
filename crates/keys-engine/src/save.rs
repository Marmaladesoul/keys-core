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
/// (via [`Engine::record_ingested_kdbx_signature`](crate::engine::Engine::record_ingested_kdbx_signature))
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

/// What the mirror records of a set of key factors (password + keyfile): the
/// [`key_factor_check_value`] of those factors, and the KDF parameters it was
/// derived under. Both come from one unlocked handle, so the value and the
/// salt behind it never disagree.
///
/// The mirror accepts the factors of one record, and of a second from just
/// before a save that changes them reaches the file until the change is
/// recorded: a save cut short at either point leaves a file that opens under
/// one of the two.
///
/// [`key_factor_check_value`]: keepass_core::crypto::key_factor_check_value
//
// `Debug` is written by hand (below) to keep the check value — a complete
// offline password verifier, paired with the parameters — out of any
// formatted output.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct KeyFactorRecord {
    /// HMAC of the transformed key under the check-value label — proves which
    /// factors last opened the vault, without revealing key material.
    pub(crate) check_value: [u8; KEY_FACTOR_CHECK_VALUE_LEN],
    /// The KDF parameters (a `VariantDictionary` encoding) `check_value` was
    /// derived under, so a candidate can be re-derived under exactly these
    /// when a file carries another salt. For a KDBX3 vault they are its
    /// AES-KDF transform seed and round count, encoded the same way.
    pub(crate) kdf_params: Vec<u8>,
}

/// The length of a [`keepass_core::crypto::key_factor_check_value`].
const KEY_FACTOR_CHECK_VALUE_LEN: usize = 32;

impl core::fmt::Debug for KeyFactorRecord {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("KeyFactorRecord")
            .field("check_value", &"<redacted>")
            .field(
                "kdf_params",
                &format_args!("<{} bytes>", self.kdf_params.len()),
            )
            .finish()
    }
}

impl KeyFactorRecord {
    /// Read the factor record a vault file was just opened or written under,
    /// from its unlocked handle.
    ///
    /// # Errors
    ///
    /// [`EngineError::Serialise`] if a KDBX3 file's KDF settings can't be
    /// encoded.
    pub(crate) fn of(unlocked: &Kdbx<Unlocked>) -> Result<Self, EngineError> {
        let kdf_params = match &unlocked.outer_header().version_fields {
            keepass_core::format::VersionFields::V4 { kdf_parameters, .. } => {
                kdf_parameters.clone()
            }
            keepass_core::format::VersionFields::V3 {
                transform_seed,
                transform_rounds,
                ..
            } => keepass_core::format::KdfParams::AesKdf {
                seed: transform_seed.0,
                rounds: *transform_rounds,
            }
            .to_var_dictionary_blob()
            .map_err(|e| EngineError::Serialise(format!("encode the KDF settings: {e}")))?,
        };
        Ok(Self {
            check_value: unlocked.key_factor_check_value(),
            kdf_params,
        })
    }

    /// The one of `recorded` that `key` is, if any: one KDF run for each, under
    /// the salt and settings it was recorded with.
    pub(crate) fn opened_by(
        key: &CompositeKey,
        recorded: &[Self],
    ) -> Result<Option<Self>, EngineError> {
        for record in recorded {
            let params = crate::meta::decode_kdf_params(&record.kdf_params)?;
            let transformed =
                keepass_core::crypto::derive_transformed_key(key, &params).map_err(|_| {
                    EngineError::Serialise("derive the key to check it against the vault's".into())
                })?;
            let value = keepass_core::crypto::key_factor_check_value(&transformed);
            if record.has_check_value(&value) {
                return Ok(Some(record.clone()));
            }
        }
        Ok(None)
    }

    /// Whether these are the same factors under the same salt.
    pub(crate) fn is_one_of(&self, recorded: &[Self]) -> bool {
        recorded
            .iter()
            .any(|record| record.has_check_value(&self.check_value))
    }

    fn has_check_value(&self, value: &[u8; KEY_FACTOR_CHECK_VALUE_LEN]) -> bool {
        use subtle::ConstantTimeEq;
        self.check_value[..].ct_eq(&value[..]).into()
    }

    /// The setting row this is stored as: the check value, then the parameters.
    pub(crate) fn to_row(&self) -> Vec<u8> {
        [&self.check_value[..], &self.kdf_params].concat()
    }

    /// # Errors
    ///
    /// [`EngineError::MirrorNeedsRebuild`] for a row too short to hold one. It
    /// is damage, and reading it as "nothing recorded" would accept any
    /// password.
    pub(crate) fn from_row(row: &[u8]) -> Result<Self, EngineError> {
        let (check_value, kdf_params) = row
            .split_first_chunk()
            .ok_or(EngineError::MirrorNeedsRebuild)?;
        Ok(Self {
            check_value: *check_value,
            kdf_params: kdf_params.to_vec(),
        })
    }
}

/// A change of the vault's password or keyfile made outside this mirror, which
/// the user has confirmed by giving the factors the vault had. See
/// [`Engine::reconcile_after_key_change`](crate::engine::Engine::reconcile_after_key_change).
#[derive(Clone, Copy)]
pub struct KeyChange<'a> {
    /// The factors the vault had: the ones this mirror recorded.
    pub previous: &'a CompositeKey,
    pub end_on: EndOn,
}

/// Which factors a vault ends on when its file opens under others than its
/// mirror recorded. Knowing the recorded ones doesn't say the change is
/// wanted, so the caller says which.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EndOn {
    /// The ones the mirror recorded: the file is a restored backup, or the
    /// change isn't wanted. The file is then owed a save under them
    /// ([`Engine::restore_recorded_key`](crate::engine::Engine::restore_recorded_key)).
    Recorded,
    /// The ones the file opens under.
    Opened,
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
    /// [`Engine::record_ingested_kdbx_signature`](crate::engine::Engine::record_ingested_kdbx_signature)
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
    let opened = KeyFactorRecord::of(kdbx)?;
    save_inner(
        engine,
        path,
        kdbx,
        temp_dir,
        &opened,
        None,
        Destination::VaultFile,
    )
}

/// Save-as entry point. Called from
/// [`Engine::save_to_new_kdbx`](crate::engine::Engine::save_to_new_kdbx).
pub(crate) fn save_new(
    engine: &mut Engine,
    path: &Path,
    envelope: &mut NewEnvelope,
    role: NewFileRole,
    temp_dir: Option<&Path>,
) -> Result<(), EngineError> {
    let destination = match role {
        NewFileRole::VaultFile => Destination::NewVaultFile,
        NewFileRole::Copy => Destination::NewCopy,
    };
    let NewEnvelope { kdbx, key } = envelope;
    let (written, seq_at_start) = save_inner(engine, path, kdbx, temp_dir, key, None, destination)?;
    if role == NewFileRole::Copy {
        return Ok(());
    }
    // The new envelope's facts (cipher, KDF settings) become the recorded
    // ones, and the file just written holds them, so the mirror still
    // corresponds to it: refresh the facts and settle the watermark past them,
    // unless another writer moved the mirror while the save ran — then the
    // file lacks that change and the mirror is left owing a write.
    //
    // The write has already landed, so a failure settling it is a
    // written-not-recorded, never a "nothing written": the file at `path`
    // holds this save's bytes. It opens next time regardless (it is a complete
    // KDBX on disk). `record_after_write` above already recorded the
    // mirror↔file correspondence, so this engine's recorded signature IS the
    // file just written (recording the correspondence also clears the
    // transient merged-file mark — it is the signature, not the mark, that
    // makes the file recognisable, and the signature survives a restart). A
    // new vault file keeps its KDF cost, so `ensure_absorbed` passes and the
    // next ordinary save on this engine recognises the file by that signature
    // and records what settling would have — it is not refused forever. (An
    // ordinary save doesn't refresh the outer-header facts, so a cipher
    // display could read stale until a reconcile; the data is intact.)
    // Surface it typed so the caller keeps the new file rather than treating
    // the save as failed.
    engine
        .settle_new_file(&written, kdbx.outer_header(), seq_at_start)
        .map_err(|cause| EngineError::SaveWrittenNotRecorded(Box::new(cause)))?;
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

/// What a new envelope for this vault is minted with, from
/// [`Engine::new_envelope_settings`](crate::engine::Engine::new_envelope_settings):
/// the KDF settings its mirror recorded, and the key factors it accepts.
/// Detached from the engine so the derivations needn't hold it.
pub struct NewEnvelopeSettings {
    pub(crate) kdf: keepass_core::format::KdfParams,
    pub(crate) accepted: Vec<KeyFactorRecord>,
}

/// An empty envelope keyed by a vault's own key, for
/// [`Engine::save_to_new_kdbx`](crate::engine::Engine::save_to_new_kdbx).
/// Only [`NewEnvelopeSettings::mint`] makes one.
pub struct NewEnvelope {
    kdbx: Kdbx<Unlocked>,
    /// The key, as the mirror recorded it, if it recorded one.
    key: KeyFactorRecord,
}

impl NewEnvelopeSettings {
    /// Mint an empty KDBX4 envelope keyed by `key`: AES-256-CBC, these KDF
    /// settings, every seed fresh. Slow: it runs the key derivation, and once
    /// more to look `key` up among the vault's.
    ///
    /// # Errors
    ///
    /// [`EngineError::OtherKeyFactors`] if `key` isn't the vault's;
    /// [`EngineError::Serialise`] if the OS random source or a derivation
    /// fails.
    pub fn mint(&self, key: &CompositeKey) -> Result<NewEnvelope, EngineError> {
        // Looked up here, while the key is at hand: the envelope's salt will be
        // new, so the save can't tell from the envelope whose key it is.
        let recorded = KeyFactorRecord::opened_by(key, &self.accepted)?;
        if recorded.is_none() && !self.accepted.is_empty() {
            return Err(EngineError::OtherKeyFactors);
        }
        // The name is never written: a save replaces the empty vault's
        // contents, name and root group included.
        let kdbx = Kdbx::create_empty_v4(key, "")
            .and_then(|mut kdbx| kdbx.rekey_with_kdf(key, &self.kdf).map(|()| kdbx))
            .map_err(|e| EngineError::Serialise(format!("create a new vault envelope: {e}")))?;
        let key = match recorded {
            Some(recorded) => recorded,
            None => KeyFactorRecord::of(&kdbx)?,
        };
        Ok(NewEnvelope { kdbx, key })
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
    held: &KeyFactorRecord,
    new_key: &CompositeKey,
    temp_dir: Option<&Path>,
) -> Result<VouchedFile, EngineError> {
    let (written, _seq_at_start) = save_inner(
        engine,
        path,
        kdbx,
        temp_dir,
        held,
        Some(new_key),
        Destination::VaultFile,
    )?;
    Ok(written)
}

/// Peer-KDF-adoption entry point. Called from
/// [`Engine::adopt_peer_kdf`](crate::engine::Engine::adopt_peer_kdf), which
/// re-keys the handle to the approved KDF settings in place before this save.
///
/// Identical to [`save`] but flags the save as KDF-cost-changing: on a
/// post-write correspondence-record failure the written file is NOT marked the
/// mirror's merged file, so it reads `FileStanding::Changed` and heals through
/// the merge path — which re-derives and honours KDF approval — rather than the
/// direct `SaveDue` path, which opens under no approval and would spin on
/// `KdfApprovalRequired`.
pub(crate) fn save_adopting_kdf(
    engine: &mut Engine,
    path: &Path,
    kdbx: &mut Kdbx<Unlocked>,
    held: &KeyFactorRecord,
    temp_dir: Option<&Path>,
) -> Result<(VouchedFile, i64), EngineError> {
    save_inner(
        engine,
        path,
        kdbx,
        temp_dir,
        held,
        None,
        Destination::VaultFileAtNewKdfCost,
    )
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

// Test seam: a one-shot failure a unit test can arm to fire inside the
// post-write bookkeeping of `save_inner` — after the durable write AND after
// the written signature is read and the merged-file mark is set, right before
// `record_kdbx_correspondence`. It models that `?` (the SQLite touch that
// records the correspondence) failing with the bytes already on disk, so a
// test can prove the save returns the typed `SaveWrittenNotRecorded` outcome
// while the file on disk carries the write and the merged-file mark lets the
// next direct save proceed. Compiled out of non-test builds entirely.
#[cfg(test)]
thread_local! {
    static FAIL_AFTER_DURABLE_WRITE: std::cell::RefCell<bool> =
        const { std::cell::RefCell::new(false) };
}

/// Arms a one-shot post-write failure. The next save on this thread fails
/// right after its durable write has landed on disk, then disarms itself.
#[cfg(test)]
pub(crate) fn arm_post_write_failure() {
    FAIL_AFTER_DURABLE_WRITE.with(|cell| *cell.borrow_mut() = true);
}

#[cfg(test)]
fn fail_after_durable_write() -> Result<(), EngineError> {
    let armed = FAIL_AFTER_DURABLE_WRITE.with(|cell| std::mem::take(&mut *cell.borrow_mut()));
    if armed {
        // A plausible post-write bookkeeping failure — the SQLite touch that
        // records the correspondence. Bare, it carries no indication the file
        // was already written; `save_inner` wraps it as the typed
        // `SaveWrittenNotRecorded`, which is what the test asserts on.
        return Err(EngineError::Sqlite(rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_ERROR),
            Some("post-write bookkeeping failed".to_owned()),
        )));
    }
    Ok(())
}

// A counter of durable KDBX writes on the current thread, for a test that
// asserts a save path writes the file no more times than it should — e.g. the
// save-owed loop retrying a write-that-didn't-record AT MOST ONCE rather than
// rewriting it round after round. Observation only: it injects no fault (a
// test supplies the fault itself, e.g. a SQLite trigger on a second
// connection), and it is gated on the `test-hooks` feature so a shipped build
// never contains it. Thread-local like `FAIL_AFTER_DURABLE_WRITE`, so a test
// sees only the writes its own thread drove — the save-owed loop runs the
// write inline on the thread that drives the call.
#[cfg(feature = "test-hooks")]
thread_local! {
    static DURABLE_WRITE_COUNT: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
}

/// Zero the durable-write counter on this thread (feature `test-hooks`).
#[cfg(feature = "test-hooks")]
pub fn reset_durable_write_count() {
    DURABLE_WRITE_COUNT.with(|cell| cell.set(0));
}

/// The durable KDBX writes counted on this thread since the last reset
/// (feature `test-hooks`).
#[cfg(feature = "test-hooks")]
pub fn durable_write_count() -> u32 {
    DURABLE_WRITE_COUNT.with(std::cell::Cell::get)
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
    // The factors the caller holds the vault by. Refused unless the mirror
    // still accepts them.
    held: &KeyFactorRecord,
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

    // The key factors this file is being written under — read after any
    // re-key. Recorded with the correspondence below.
    let factors = KeyFactorRecord::of(kdbx)?;

    // 3. Serialise.
    let bytes = kdbx
        .save_to_bytes()
        .map_err(|e| crate::error::save_failure(&e))?;

    // 4. Atomic write, over a file the mirror has absorbed. Checked last,
    //    so the window for another writer to land unseen is the stat-to-
    //    rename gap rather than the whole projection. A write that refuses
    //    any file at the path has nothing to check.
    let existing = match destination {
        Destination::VaultFile | Destination::VaultFileAtNewKdfCost => {
            ensure_replaceable(engine, path)?;
            Existing::Replace
        }
        Destination::NewVaultFile | Destination::NewCopy => Existing::Refuse,
    };
    // Nor in anyone's hands but the vault's: this is the one place every save
    // passes, so a file with an old password is never saved over or carried
    // on from, whoever calls. Here rather than at the start so that a change
    // another process made while this save ran is seen.
    let next = (!matches!(destination, Destination::NewCopy)).then_some(&factors);
    engine.admit_save(held, next)?;
    let written_file = write_durably(path, &bytes, temp_dir, existing)?;
    // The bytes are durably on disk now, whatever the bookkeeping below does.
    #[cfg(feature = "test-hooks")]
    DURABLE_WRITE_COUNT.with(|cell| cell.set(cell.get() + 1));

    // Everything past the durable write is post-write bookkeeping: the bytes
    // are already on disk. A `?`-failure in any of it would otherwise surface
    // as a bare error indistinguishable from a pre-write "nothing written"
    // refusal — yet the file at `path` now holds this mirror's projection.
    // Report such a failure as `SaveWrittenNotRecorded` carrying the cause, so
    // the caller knows the write landed. Saving again on this engine records
    // it, as does a reconcile on a new one.
    // Pre-write failures above keep their plain error: they genuinely wrote
    // nothing.
    record_after_write(
        engine,
        path,
        &bytes,
        written_file,
        seq_at_start,
        destination,
        &factors,
    )
    .map_err(|cause| EngineError::SaveWrittenNotRecorded(Box::new(cause)))
}

/// The post-write bookkeeping of [`save_inner`]. The projected bytes are
/// already durably on disk at `path`; this reads the written file's
/// signature, marks it the mirror's merged file, records the mirror↔file
/// correspondence, and records the self-write signature. Separated out so
/// [`save_inner`] can wrap every `?`-failure here as
/// [`EngineError::SaveWrittenNotRecorded`] — the file is written, only the
/// recording failed.
fn record_after_write(
    engine: &mut Engine,
    path: &Path,
    bytes: &[u8],
    written_file: File,
    seq_at_start: i64,
    destination: Destination,
    factors: &KeyFactorRecord,
) -> Result<(VouchedFile, i64), EngineError> {
    let written_meta = written_signature(path, written_file)?;
    let signature = KdbxStateSignature::from_metadata(&written_meta)?;
    let written = VouchedFile::of(bytes, signature);
    // A copy isn't the file this mirror corresponds to, so nothing below
    // concerns it.
    if let Destination::NewCopy = destination {
        return Ok((written, seq_at_start));
    }

    // Read the self-write signature's inputs now, up front, so the
    // correspondence record below is the last fallible step: a failure reading
    // these can never leave a correspondence that WAS recorded reported as
    // unrecorded.
    let self_write = SelfWriteSignature {
        mtime: written_meta.modified()?,
        size: written_meta.len(),
    };

    // Record the self-write signature BEFORE anything that touches the mirror. On
    // a failure there our own write's file-watcher event is then still
    // suppressed (the signature is armed), so a persistent post-write fault
    // cannot drive the watcher into repeated reconcile/save rounds across
    // events. The heal instead waits for the next explicit save, which the
    // merged-file mark below lets through in one write.
    engine.set_last_self_write(self_write);

    // Mark the file just written the mirror's merged file, paired with the
    // signature currently recorded. On the success path this is inert —
    // `record_kdbx_correspondence` clears it at the end. On a failure path (the
    // correspondence record below returning Err) it is what lets the next
    // direct save recognise our own on-disk file as `Absorbed { owes_write }`
    // through `ensure_absorbed` and re-save it, rather than refusing it as
    // `VaultFileChanged` against the stale recorded signature. Our written file
    // IS the mirror's own projection, so marking it merged is accurate; an
    // OUTSIDE write with a different signature must still fall to
    // `FileStanding::Changed` / `VaultFileChanged`, which it does — its
    // signature matches neither the recorded one nor this merged one.
    //
    // NOT for a KDF-COST-changing save (adopting a peer's KDF settings). On a
    // failure the recorded KDF facts stay as they were, so the file must read
    // `Changed` and heal through the merge path, which re-derives and honours
    // KDF approval; marking it merged would route the next save to the direct
    // `SaveDue` path, which opens under no approval and would spin on
    // `KdfApprovalRequired`. A plain re-key keeps the KDF cost — its recorded
    // facts still match the file — so it IS marked merged, like any save.
    if !matches!(destination, Destination::VaultFileAtNewKdfCost) {
        let recorded = engine.kdbx_state_signature()?;
        engine.set_merged_file(signature, recorded);
    }

    // Test seam: the correspondence record (the SQLite touch) failing after
    // the durable write. A no-op outside tests.
    #[cfg(test)]
    fail_after_durable_write()?;

    // Record the kdbx-state signature so a client can skip re-ingest on the
    // next unlock if SQLite already matches the on-disk KDBX. Stored
    // separately from the self-write signature because that one is
    // consume-on-match (file-watcher suppression) — sharing would let an
    // ingest's signature swallow a real subsequent external-change event. The
    // same call advances the persistence watermark to the sequence snapshotted
    // at step 0 — the file just written corresponds to the mirror as of save
    // start, not as of now. The file is vouched for by the bytes just written;
    // the stat is only the hint that goes with them, and it is of the file
    // this save wrote, whatever is at `path` now.
    engine.record_kdbx_correspondence(written, seq_at_start, factors)?;

    // Sweep the mirror's attachment blob pool — the mirror-side twin of
    // keepass-core's save-time `gc_binaries_pool` for the file just written.
    // Runs after the projection so the serialised state never references a row
    // this removes (it only ever drops rows nothing references: no live link,
    // no history snapshot, no parked-conflict root). A GC failure must not
    // fail a save that already landed on disk — surfaced on stderr, never
    // swallowed silently (the transaction rolls back, so a failed sweep just
    // leaves the garbage for the next save).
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
    /// Its file, replaced by one at another KDF cost: a peer's settings
    /// adopted. A re-key that only rotates the envelope isn't that.
    VaultFileAtNewKdfCost,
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
    use keepass_core::model::{EntryId, NewEntry};
    use keepass_core::protector::{FieldProtector, ProtectorError, SessionKey};
    use std::path::PathBuf;
    use uuid::Uuid;

    const PASSWORD: &[u8] = b"pw";
    const DB_KEY_BYTES: [u8; 32] = [0x42; 32];
    const SESSION_KEY_BYTES: [u8; 32] = [0x9c; 32];

    #[derive(Debug)]
    struct FixedKey;

    impl crate::KeyProvider for FixedKey {
        fn acquire_db_key(&self) -> Result<crate::DbKey, crate::KeyProviderError> {
            Ok(crate::DbKey::from_bytes(DB_KEY_BYTES))
        }
    }

    #[derive(Debug)]
    struct FixedProtector;

    impl FieldProtector for FixedProtector {
        fn acquire_session_key(&self) -> Result<SessionKey, ProtectorError> {
            Ok(SessionKey::from_bytes(SESSION_KEY_BYTES))
        }
    }

    fn composite() -> CompositeKey {
        CompositeKey::from_password(PASSWORD)
    }

    fn protector() -> Arc<dyn FieldProtector> {
        Arc::new(FixedProtector)
    }

    fn reopen(path: &Path) -> Kdbx<Unlocked> {
        Kdbx::open(path)
            .expect("open kdbx")
            .read_header()
            .expect("read header")
            .unlock_with_protector(&composite(), Some(protector()))
            .expect("unlock kdbx")
    }

    /// A save left in the written-but-unrecorded state: a one-entry vault
    /// ingested, saved once (so a `kdbx_state_signature` is recorded) and
    /// re-ingested from its file, then a large distinctive mutation, then a
    /// save with the post-write failure armed. On return the file on disk
    /// carries the mutation but the correspondence was never recorded.
    struct WrittenButUnrecorded {
        _dir: tempfile::TempDir,
        db_path: PathBuf,
        kdbx_path: PathBuf,
        engine: Engine,
        seed: Uuid,
        big_notes: String,
        first_bytes: Vec<u8>,
        err: EngineError,
    }

    fn written_but_unrecorded() -> WrittenButUnrecorded {
        let dir = tempfile::tempdir().expect("dir");
        let db_path = dir.path().join("keys.db");
        let kdbx_path = dir.path().join("vault.kdbx");

        // 1. A vault with one entry, ingested into a fresh engine and saved
        //    once so a kdbx_state_signature is recorded, then re-ingested from
        //    the saved file (as a real client does after its first save).
        let mut kdbx =
            Kdbx::create_empty_v4_with_protector(&composite(), "test", Some(protector()))
                .expect("create empty vault");
        let root = kdbx.vault().root.id;
        let seed = kdbx
            .add_entry(root, NewEntry::new("seed").username("alice"))
            .expect("add seed entry")
            .0;
        let mut engine = Engine::open(&db_path, &FixedKey, protector(), None).expect("open engine");
        engine.ingest_from_kdbx(&kdbx).expect("ingest");
        engine
            .save_to_kdbx(&kdbx_path, &mut kdbx, None)
            .expect("initial save");
        engine
            .ingest_from_kdbx(&reopen(&kdbx_path))
            .expect("re-ingest from saved file");

        // The file as the initial save left it.
        let first_bytes = std::fs::read(&kdbx_path).expect("read after first save");

        // 2. A mutation the mirror now owes a save. A large, distinctive notes
        //    value so the written file's byte count (not just its mtime) is
        //    sure to change — the signature check must see it move.
        let big_notes = "mutated-".repeat(512);
        engine
            .update_entry(
                seed,
                crate::EntryUpdate {
                    notes: Some(big_notes.clone()),
                    ..Default::default()
                },
            )
            .expect("mutate the entry");
        assert!(
            engine.persistence_state().expect("state").is_dirty(),
            "the mutation left the mirror owing a save",
        );

        // 3. Arm the post-write failure, then save again: the durable write
        //    lands on disk, then the correspondence record fails.
        let mut again = reopen(&kdbx_path);
        crate::save::arm_post_write_failure();
        let err = engine
            .save_to_kdbx(&kdbx_path, &mut again, None)
            .expect_err("the post-write bookkeeping failure surfaces as an error");

        WrittenButUnrecorded {
            _dir: dir,
            db_path,
            kdbx_path,
            engine,
            seed,
            big_notes,
            first_bytes,
            err,
        }
    }

    /// A save whose durable write lands but whose post-write correspondence
    /// record then fails returns the TYPED `SaveWrittenNotRecorded` outcome
    /// (carrying the underlying cause), not the bare post-write error — so a
    /// caller can tell it from a pre-write "nothing written" failure. The file
    /// on disk is updated all the same.
    #[test]
    fn a_save_that_commits_then_fails_bookkeeping_reports_the_written_not_recorded_outcome() {
        let w = written_but_unrecorded();

        // The error is the typed written-but-unrecorded outcome, carrying the
        // injected post-write cause.
        let EngineError::SaveWrittenNotRecorded(cause) = &w.err else {
            panic!(
                "expected SaveWrittenNotRecorded carrying the cause, got {:?}",
                w.err,
            );
        };
        assert!(
            matches!(**cause, EngineError::Sqlite(_)),
            "expected the injected post-write Sqlite cause, got {cause:?}",
        );

        // The write LANDED despite the error: the file on disk changed.
        let after_bytes = std::fs::read(&w.kdbx_path).expect("read after failed save");
        assert_ne!(
            after_bytes, w.first_bytes,
            "the failed save still rewrote the file on disk",
        );
        // Its own write's watcher event is still known for its own.
        let on_disk = std::fs::metadata(&w.kdbx_path).expect("stat the file");
        let armed = w.engine.last_self_write().expect("a self-write signature");
        assert_eq!(armed.size, on_disk.len());
        assert_eq!(armed.mtime, on_disk.modified().expect("mtime"));
    }

    /// (a) After a written-but-unrecorded save, the merged-file mark lets the
    /// next ordinary save to the same path SUCCEED — `ensure_absorbed`
    /// recognises our own on-disk file rather than refusing it as
    /// `VaultFileChanged` against the stale recorded signature.
    #[test]
    fn after_a_written_not_recorded_save_the_next_save_succeeds() {
        let mut w = written_but_unrecorded();

        let mut again = reopen(&w.kdbx_path);
        w.engine
            .save_to_kdbx(&w.kdbx_path, &mut again, None)
            .expect("the merged-file mark lets the next save proceed");

        // The correspondence is now recorded and the mirror no longer owes a
        // write: the save settled cleanly.
        assert!(
            !w.engine.persistence_state().expect("state").is_dirty(),
            "the successful save settled the watermark",
        );
        // The mirror still holds the mutation.
        assert_eq!(
            entry_notes(&w.engine, w.seed),
            w.big_notes,
            "the mutation survived",
        );
    }

    /// (b) The merged-file mark vouches ONLY for our own write. After a
    /// written-but-unrecorded save, a genuine OUTSIDE write to the path (a
    /// different file) is still caught: the next save refuses with
    /// `VaultFileChanged`.
    #[test]
    fn after_a_written_not_recorded_save_an_outside_write_is_still_refused() {
        let mut w = written_but_unrecorded();

        // Open a save handle from the file as our write left it, BEFORE the
        // outside change — a save needs a valid handle to serialise, and the
        // outside write is what the signature check must then catch.
        let mut again = reopen(&w.kdbx_path);

        // Someone else rewrites the vault file with different bytes (a
        // different size, so its signature cannot coincide with our write's).
        std::fs::write(&w.kdbx_path, b"an outside change, not our write")
            .expect("simulate an outside write");

        let err = w
            .engine
            .save_to_kdbx(&w.kdbx_path, &mut again, None)
            .expect_err("a genuine outside change must still be refused");
        assert!(
            matches!(err, EngineError::VaultFileChanged),
            "expected VaultFileChanged for the outside write, got {err:?}",
        );
    }

    /// (c) The merged-file mark is RAM-only. A fresh process on the same
    /// mirror + file has no mark, but the file on disk already holds the
    /// mutation (the failed save wrote it), so reconciling is the no-op
    /// self-merge path: it converges with nothing to take and parks no
    /// conflict, and no data is lost.
    #[test]
    fn a_fresh_process_reconciles_the_written_not_recorded_file_cleanly() {
        let w = written_but_unrecorded();
        let (db_path, kdbx_path, seed, big_notes) = (w.db_path, w.kdbx_path, w.seed, w.big_notes);
        // Drop the original engine so the RAM-only merged-file mark is gone,
        // as it would be for a new process.
        drop(w.engine);

        let mut fresh =
            Engine::open(&db_path, &FixedKey, protector(), None).expect("reopen engine");
        let result = fresh
            .reconcile_with_disk_park_conflicts(&kdbx_path, &composite(), chrono::Utc::now())
            .expect("reconcile the written-but-unrecorded file");

        // Nothing came in and nothing was parked: the file already holds the
        // mirror's content (the failed save wrote exactly it).
        assert!(
            matches!(result, crate::ParkConflictsResult::NoChange),
            "expected a no-op self-merge (NoChange), got {result:?}",
        );
        assert!(
            fresh
                .entries_with_parked_conflict()
                .expect("parked query")
                .is_empty(),
            "no conflict should be parked",
        );
        // No data lost: the mutation is still there.
        assert_eq!(
            entry_notes(&fresh, seed),
            big_notes,
            "the mutation survived the fresh-process reconcile",
        );
    }

    /// A re-key rotates only the crypto envelope — fresh salt and seeds — and
    /// keeps the vault's KDF COST, so a re-key whose durable write lands but
    /// whose correspondence record then fails IS marked the mirror's merged
    /// file, like any plain save: the recorded KDF facts still match the file,
    /// so its on-disk file reads `Absorbed { owes_write: true }`, not `Changed`,
    /// and the next save records it through the direct path.
    ///
    /// The merged mark is withheld only for a KDF-COST change (a peer adoption),
    /// which `save_adopting_kdf` flags; a re-key is not that and must not be
    /// caught by it. The adoption case — a written-but-unrecorded adoption
    /// reading `Changed` — is proven against the real path in `settle_tests`.
    #[test]
    fn a_written_not_recorded_rekey_is_marked_merged_like_a_plain_save() {
        let dir = tempfile::tempdir().expect("dir");
        let db_path = dir.path().join("keys.db");
        let kdbx_path = dir.path().join("vault.kdbx");

        // A one-entry vault, ingested, saved once (so a signature is recorded),
        // then re-ingested from the saved file — the same lead-in as
        // `written_but_unrecorded`, but ending in a re-key rather than a plain
        // save.
        let mut kdbx =
            Kdbx::create_empty_v4_with_protector(&composite(), "test", Some(protector()))
                .expect("create empty vault");
        let root = kdbx.vault().root.id;
        let seed = kdbx
            .add_entry(root, NewEntry::new("seed").username("alice"))
            .expect("add seed entry")
            .0;
        let mut engine = Engine::open(&db_path, &FixedKey, protector(), None).expect("open engine");
        engine.ingest_from_kdbx(&kdbx).expect("ingest");
        engine
            .save_to_kdbx(&kdbx_path, &mut kdbx, None)
            .expect("initial save");
        engine
            .ingest_from_kdbx(&reopen(&kdbx_path))
            .expect("re-ingest from saved file");

        // A large, distinctive mutation so the re-keyed file's byte count (not
        // just its mtime) is sure to differ from the recorded signature.
        let big_notes = "mutated-".repeat(512);
        engine
            .update_entry(
                seed,
                crate::EntryUpdate {
                    notes: Some(big_notes),
                    ..Default::default()
                },
            )
            .expect("mutate the entry");

        // Arm the post-write failure, then RE-KEY the vault: the durable write
        // lands under the new key, then the correspondence record fails.
        let mut again = reopen(&kdbx_path);
        let new_key = CompositeKey::from_password(b"a new password");
        crate::save::arm_post_write_failure();
        let err = engine
            .rekey_to_kdbx(&kdbx_path, &mut again, &new_key, None)
            .expect_err("the post-write bookkeeping failure surfaces as an error");
        assert!(
            matches!(err, EngineError::SaveWrittenNotRecorded(_)),
            "expected SaveWrittenNotRecorded, got {err:?}",
        );

        // The re-key kept the KDF cost, so it IS marked merged: its on-disk file
        // reads Absorbed and the next save records it through the direct path,
        // rather than having to heal through the merge path.
        assert_eq!(
            engine.file_standing(&kdbx_path).expect("file standing"),
            crate::FileStanding::Absorbed { owes_write: true },
            "a written-not-recorded re-key is marked merged like a plain save",
        );
    }

    /// The seed entry's notes, projected from `engine`'s mirror.
    fn entry_notes(engine: &Engine, seed: Uuid) -> String {
        let vault = engine.project_to_vault().expect("project");
        crate::util::tree::find_entry(&vault.root, EntryId(seed))
            .expect("seed entry present")
            .notes
            .clone()
    }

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

    /// An engine whose mirror has recorded `composite()` as the factors that
    /// open its vault file, with the vault's path.
    fn engine_recording_password(dir: &Path) -> (Engine, PathBuf) {
        let db_path = dir.join("mirror.db");
        let kdbx_path = dir.join("vault.kdbx");
        let mut kdbx =
            Kdbx::create_empty_v4_with_protector(&composite(), "test", Some(protector()))
                .expect("create empty vault");
        let root = kdbx.vault().root.id;
        kdbx.add_entry(root, NewEntry::new("seed"))
            .expect("seed entry");
        let mut engine = Engine::open(&db_path, &FixedKey, protector(), None).expect("open engine");
        engine.ingest_from_kdbx(&kdbx).expect("ingest");
        engine
            .save_to_kdbx(&kdbx_path, &mut kdbx, None)
            .expect("the initial save records the factors");
        engine
            .ingest_from_kdbx(&reopen(&kdbx_path))
            .expect("re-ingest from the saved file");
        (engine, kdbx_path)
    }

    #[test]
    fn other_factors_are_refused_unless_the_recorded_ones_vouch_for_them() {
        let dir = tempfile::tempdir().expect("dir");
        let (engine, kdbx_path) = engine_recording_password(dir.path());
        // The same vault under a different password than the record.
        let other_key = CompositeKey::from_password(b"a-different-master");
        let mut other = reopen(&kdbx_path);
        other.rekey(&other_key).expect("change the password");

        // No previous offered: refused.
        let refused = |previous: Option<&CompositeKey>| {
            let change = previous.map(|previous| KeyChange {
                previous,
                end_on: EndOn::Opened,
            });
            matches!(
                engine.check_factors(&other, &other_key, change),
                Err(EngineError::OtherKeyFactors),
            )
        };
        assert!(refused(None));
        // A previous that itself doesn't match the record: still refused.
        let wrong_previous = CompositeKey::from_password(b"not-what-was-recorded");
        assert!(refused(Some(&wrong_previous)));
        assert!(
            engine
                .check_factors(
                    &other,
                    &other_key,
                    Some(KeyChange {
                        previous: &composite(),
                        end_on: EndOn::Opened,
                    }),
                )
                .expect("the recorded factors vouch for the file")
                .key_changed,
        );
    }

    /// Replacing the whole mirror is held to its record like a merge is.
    #[test]
    fn a_file_under_another_key_never_replaces_the_mirror() {
        let dir = tempfile::tempdir().expect("dir");
        let (mut engine, _kdbx_path) = engine_recording_password(dir.path());
        let other_key = CompositeKey::from_password(b"a-different-master");
        let other = Kdbx::create_empty_v4_with_protector(&other_key, "other", Some(protector()))
            .expect("create a vault under other factors");
        assert!(matches!(
            engine.ingest_from_kdbx(&other),
            Err(EngineError::OtherKeyFactors),
        ));
        let titles: i64 = engine
            .conn()
            .query_row("SELECT count(*) FROM entry", [], |row| row.get(0))
            .expect("count");
        assert_eq!(titles, 1, "the seed entry is still there");
    }

    /// Another process changed the key while this one merged the file as it
    /// was before: its record stands.
    #[test]
    fn a_merge_never_records_over_a_change_made_while_it_ran() {
        let dir = tempfile::tempdir().expect("dir");
        let (mut engine, kdbx_path) = engine_recording_password(dir.path());
        let mut before = reopen(&kdbx_path);
        let merged = KeyFactorRecord::of(&before).expect("factors");
        let new_key = CompositeKey::from_password(b"the vault's new password");
        engine
            .rekey_to_kdbx(&kdbx_path, &mut before, &new_key, None)
            .expect("the change");

        engine
            .record_merged_key_factors(&merged, std::slice::from_ref(&merged))
            .expect("nothing to record");
        assert!(matches!(
            engine.ensure_accepts(&merged),
            Err(EngineError::OtherKeyFactors),
        ));
    }

    #[test]
    fn damaged_recorded_factors_are_never_read_as_none() {
        let dir = tempfile::tempdir().expect("dir");
        let (engine, kdbx_path) = engine_recording_password(dir.path());
        // Cut the recorded factors short: damage, which must not read as
        // "nothing recorded" and so accept any password.
        engine
            .conn()
            .execute(
                "UPDATE setting SET value = ?1 WHERE key = 'kdbx_key_factors'",
                rusqlite::params![vec![0u8; 5]],
            )
            .expect("corrupt the check-value row");
        let handle = reopen(&kdbx_path);
        assert!(
            matches!(
                engine.check_factors(&handle, &composite(), None),
                Err(EngineError::MirrorNeedsRebuild),
            ),
            "a present-but-malformed check value must fail closed, not accept as-is",
        );
    }
}
