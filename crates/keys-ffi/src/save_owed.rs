//! "Merge if the vault file changed, save what's owed, then close": the
//! whole job a client runs on a save, a lock or a quit, in one call.
//!
//! Both verbs loop over one question put to the engine under its lock
//! ([`eng::Engine::file_standing`]): has the file moved on, and does the
//! mirror owe it a write? A changed file is reconciled, an owed write saved,
//! and only a check that finds neither ends the loop. So an edit landing
//! during a save, or another process's save landing over this one, gets
//! another round rather than being missed.

#![allow(clippy::doc_markdown)]

use std::path::{Path, PathBuf};

use keepass_core::CompositeKey;
use keys_engine as eng;
use secrecy::{ExposeSecret, SecretString};
use zeroize::Zeroizing;

use crate::engine::Engine;
use crate::engine_error::EngineError;
use crate::kdf::KdfSettings;
use crate::keyfile::KeyfileBytes;

/// The merges and saves one call makes before it answers
/// [`SaveOwedError::KeptChanging`]: four rounds of a merge and a save each.
/// One round settles an ordinary change; more means something keeps writing.
const MAX_STEPS: usize = 8;

/// What a call that succeeded did ([`SavedState`]).
#[derive(uniffi::Enum, Debug, Clone, Copy, PartialEq, Eq)]
pub enum SaveOwedOutcome {
    /// The file already held everything, and nothing came in from it. If it
    /// hadn't changed it wasn't opened, so this says nothing about the
    /// password.
    NothingOwed,
    /// The file was written. Nothing came in from it.
    Saved,
    /// The file had changed, and content came in from it: read the lists
    /// again.
    Merged {
        /// Whether the file was written too. `false`: it already held
        /// everything the merged mirror does.
        wrote: bool,
    },
}

/// The answer of [`Engine::save_owed`] and [`Engine::save_owed_and_close`]:
/// the vault file holds every entry and group the mirror does, with their
/// present fields, attachments and places, but for the entries named here.
///
/// A file another writer replaced isn't rewritten for less than that.
/// [`Self::entries_held_in_part`] names the entries it holds with less, where
/// this engine did the merge that found them. Not named at all: the vault's
/// own settings (its name, its custom icons), and
/// deleted old versions. An old version deleted here may still be in such a
/// file, and comes back if the mirror is rebuilt from it.
#[derive(uniffi::Record, Debug, Clone, PartialEq, Eq)]
pub struct SavedState {
    pub outcome: SaveOwedOutcome,
    /// The entries holding a conflict for the user to resolve, whichever
    /// merge parked it. The other side of one may exist nowhere but the
    /// mirror, so don't delete the mirror while this names any, unless
    /// another copy is known to hold that side.
    pub held_conflicts: Vec<String>,
    /// The entries the file has without everything the mirror holds of them:
    /// an old version, the expiry, the built-in icon or the custom data.
    /// Another writer put back a file without it. Known from this engine's
    /// own merges: one opened since then may name none, though the file is
    /// still short.
    ///
    /// So a client that deletes its mirror calls [`Engine::save_owed`] first
    /// and, unless [`Self::held_conflicts`] names any, saves outright whether
    /// or not this does ([`Engine::save_to_kdbx`] writes even if nothing is
    /// owed). It then calls [`Engine::save_owed_and_close`], and deletes the
    /// mirror only if all three succeed and the last names nothing in either
    /// list. The last can succeed after the outright save was refused, as
    /// nothing may be owed by its rule.
    pub entries_held_in_part: Vec<String>,
}

/// Why the vault file doesn't hold everything the mirror does. Whichever it
/// is, nothing is lost: the engine is still open, and what the mirror owed
/// it still owes. Content may have come in from the file before the failure,
/// so read the lists again.
#[derive(Debug, thiserror::Error, uniffi::Error)]
#[non_exhaustive]
pub enum SaveOwedError {
    /// There is no file at the path. Returned even when no write is owed, as
    /// the mirror may then be the vault's only copy.
    #[error("there is no vault file at the path")]
    FileMissing,

    /// The file can't be read, or isn't a whole vault file: half copied, or
    /// damaged.
    #[error("the vault file can't be read: {detail}")]
    FileUnreadable { detail: String },

    /// The password or keyfile doesn't open the file: it was changed in
    /// another app, or the file is damaged (one failure, by design). Asked
    /// again with the file's new password, the call merges into it.
    #[error("the password or keyfile doesn't open this vault file, or the file is corrupt")]
    KeyRefused,

    /// As [`EngineError::KdfApprovalRequired`]: show the user the settings,
    /// and on their yes repeat the call with those as `approved_kdf`.
    #[error("the vault file's KDF ({file}) needs approval before deriving")]
    KdfApprovalRequired {
        /// This vault's recorded KDF settings, if any (display form).
        recorded: Option<String>,
        /// The KDF settings the file's header demands (display form).
        file: String,
    },

    /// The file at the path is a different vault. Don't retry: re-point the
    /// vault.
    #[error("the vault file is a different vault (root group {found})")]
    DifferentVault {
        /// The root-group UUID of the file.
        found: String,
    },

    /// Exactly one of the file and this vault is a test vault. Don't retry.
    #[error("{}", keys_engine::test_vault::mismatch_message(*local_is_test, *file_is_test))]
    DifferentKind {
        local_is_test: bool,
        file_is_test: bool,
    },

    /// No room left on a disk the save writes to: the vault file's, the
    /// temporary folder's or the mirror's.
    #[error("there is no room left on the disk")]
    StorageFull,

    /// The system refused the write: no permission, a read-only disk, or a
    /// `temp_dir` on another volume.
    #[error("the vault file can't be written: {detail}")]
    WriteRefused { detail: String },

    /// As [`EngineError::VaultTooLarge`].
    #[error("the vault is too large to save: {detail}")]
    VaultTooLarge { detail: String },

    /// As [`EngineError::MirrorNeedsRebuild`]. Rebuilding discards what the
    /// mirror owes the file, which here is always something.
    #[error("this vault's local data predates facet capture; rebuild it from the vault file")]
    MirrorNeedsRebuild,

    /// The file, or the mirror, had changed again after every merge and
    /// save. Try again shortly.
    #[error("the vault kept changing while it was being saved")]
    KeptChanging,

    /// The engine was already closed when the call began, or was closed by
    /// another call meanwhile. This call can't say what the file holds.
    #[error("the vault is already closed")]
    AlreadyClosed,

    /// Anything else.
    #[error("the vault couldn't be saved: {detail}")]
    Internal { detail: String },

    /// The vault file was written, but recording that failed, and failed again
    /// on one retry. The file holds what the mirror did, unless another writer
    /// has replaced it since; the mirror still counts the write as owed. So
    /// don't tell the user that nothing was saved, don't undo the edit, and
    /// keep the mirror, even where closing would delete it: a later call, once
    /// the fault has passed, records the write. Don't call again at once, as
    /// each call may write the whole file more than once. Kept ahead of only
    /// the variants appended after it, so no earlier variant's wire index
    /// moves.
    #[error(
        "the vault file was written but the save could not be recorded; it will be with a later save"
    )]
    WrittenNotRecorded,

    /// The file the save opened is not the one the mirror recorded as this
    /// vault's: it opens under another password or keyfile. Nothing is
    /// written. As [`crate::EngineError::OtherKeyFactors`]. Appended after
    /// `WrittenNotRecorded` so no earlier variant's wire index moves.
    #[error("this vault file opens under another password or keyfile than the vault last had")]
    OtherKeyFactors,
}

/// A vault's key factors, held for as long as one call runs.
#[derive(Clone)]
pub(crate) struct KeyFactors {
    pub(crate) password: SecretString,
    pub(crate) keyfile: Option<KeyfileBytes>,
}

impl KeyFactors {
    pub(crate) fn new(password: String, keyfile: Option<Vec<u8>>) -> Self {
        Self {
            password: SecretString::from(password),
            keyfile: keyfile.map(Zeroizing::new),
        }
    }

    pub(crate) fn composite(&self) -> Result<CompositeKey, StepError> {
        crate::keyfile::composite_for_engine(
            self.password.expose_secret().as_bytes(),
            self.keyfile.as_ref(),
        )
        .map_err(StepError::Other)
    }
}

/// How one merge or save failed, by the step it failed at: an IO error
/// means one thing reading the file and another writing it.
pub(crate) enum StepError {
    Reading(eng::EngineError),
    Writing(eng::EngineError),
    Closed,
    Other(EngineError),
}

impl From<StepError> for EngineError {
    fn from(error: StepError) -> Self {
        match error {
            StepError::Reading(e) => crate::kdf::open_failure(e),
            StepError::Writing(e) => e.into(),
            StepError::Closed => Self::NotFound {
                entity: "engine".to_owned(),
            },
            StepError::Other(e) => e,
        }
    }
}

impl From<StepError> for SaveOwedError {
    fn from(error: StepError) -> Self {
        use eng::EngineError as E;
        let (error, reading) = match error {
            StepError::Reading(e) => (e, true),
            StepError::Writing(e) => (e, false),
            StepError::Closed => return Self::AlreadyClosed,
            StepError::Other(e) => {
                return Self::Internal {
                    detail: e.to_string(),
                };
            }
        };
        if error.is_storage_full() {
            return Self::StorageFull;
        }
        match error {
            E::Io(e) if reading && e.kind() == std::io::ErrorKind::NotFound => Self::FileMissing,
            // The kind alone: the error's own text can name a path.
            E::Io(e) if reading => Self::FileUnreadable {
                detail: e.kind().to_string(),
            },
            E::Io(e) => Self::WriteRefused {
                detail: e.kind().to_string(),
            },
            E::KdbxUnreadable(detail) => Self::FileUnreadable { detail },
            E::VaultKeyRefused => Self::KeyRefused,
            E::KdfApprovalRequired { recorded, file } => Self::KdfApprovalRequired {
                recorded: recorded.as_ref().map(ToString::to_string),
                file: file.to_string(),
            },
            E::VaultIdentityMismatch { expected: _, found } => Self::DifferentVault {
                found: found.to_string(),
            },
            E::TestVaultMarkerMismatch {
                local_is_test,
                replica_is_test,
            } => Self::DifferentKind {
                local_is_test,
                file_is_test: replica_is_test,
            },
            E::VaultTooLarge(too_large) => Self::VaultTooLarge {
                detail: too_large.to_string(),
            },
            E::MirrorNeedsRebuild => Self::MirrorNeedsRebuild,
            E::SaveWrittenNotRecorded(_) => Self::WrittenNotRecorded,
            // The save refused a file opened under factors the mirror never
            // recorded. Typed through, never flattened to `Internal` (which a
            // save-owed step would then read as a written-not-recorded save).
            E::OtherKeyFactors => Self::OtherKeyFactors,
            other => Self::Internal {
                detail: other.to_string(),
            },
        }
    }
}

/// What to answer when a save reached the file, recording it failed, and a
/// *later* step of the same call failed with `error`.
///
/// An error the user must act on is answered as itself, and so is one that
/// shows the file at the path is no longer the one written: gone, or not a
/// whole vault file. Any other failure (IO, storage, SQLite) becomes
/// [`SaveOwedError::WrittenNotRecorded`], as "no room" or "can't write" would
/// say that nothing was saved.
fn after_pending_record(error: StepError) -> SaveOwedError {
    // The file was read, and isn't a vault file: FileUnreadable is also what a
    // read that failed gives, which says nothing about the file.
    let not_a_vault = matches!(
        error,
        StepError::Reading(eng::EngineError::KdbxUnreadable(_))
    );
    match SaveOwedError::from(error) {
        answer if not_a_vault => answer,
        answer @ (SaveOwedError::KeyRefused
        | SaveOwedError::KdfApprovalRequired { .. }
        | SaveOwedError::DifferentVault { .. }
        | SaveOwedError::DifferentKind { .. }
        | SaveOwedError::FileMissing
        | SaveOwedError::OtherKeyFactors
        | SaveOwedError::AlreadyClosed) => answer,
        _ => SaveOwedError::WrittenNotRecorded,
    }
}

/// What to do with the engine once the file holds everything.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Then {
    KeepOpen,
    Close,
}

fn names<'a>(entries: impl IntoIterator<Item = &'a uuid::Uuid>) -> Vec<String> {
    entries.into_iter().map(ToString::to_string).collect()
}

/// What a check found.
enum Check {
    /// Nothing is left to do. Under [`Then::Close`] the engine is closed.
    Settled {
        held_conflicts: Vec<uuid::Uuid>,
        shortfall: eng::FileShortfall,
    },
    /// The file changed: reconcile with it.
    MergeDue,
    /// The file is one the mirror has taken in, and it is owed a write.
    SaveDue,
}

#[uniffi::export(async_runtime = "tokio")]
impl Engine {
    /// Make the vault file at `kdbx_path` hold everything this vault does:
    /// merge it first if it changed, then save if a write is owed, and check
    /// again until neither is due.
    ///
    /// Cheap when nothing is due (a stat, no key derivation), so a client can
    /// call it after every edit and on every file event, its own saves'
    /// included.
    ///
    /// On success the file held everything at the moment of the last check,
    /// but for what the answer names; an edit made since owes its own save.
    /// Another app that replaces the file in the instant between a save's last
    /// stat of it and the rename is overwritten unseen, as with any save.
    ///
    /// `temp_dir` is as for [`Self::save_to_kdbx`], and `approved_kdf` as for
    /// [`Self::sync_with_disk`].
    ///
    /// # Errors
    ///
    /// [`SaveOwedError`], one case per cause. Nothing is lost by any of them.
    #[uniffi::method(default(approved_kdf = None))]
    pub async fn save_owed(
        &self,
        kdbx_path: String,
        password: String,
        keyfile: Option<Vec<u8>>,
        temp_dir: Option<String>,
        approved_kdf: Option<KdfSettings>,
    ) -> Result<SavedState, SaveOwedError> {
        let factors = KeyFactors::new(password, keyfile);
        self.settle(kdbx_path, factors, temp_dir, approved_kdf, Then::KeepOpen)
            .await
    }

    /// [`Self::save_owed`], then close the engine. The last check and the
    /// close are one step under the engine's lock, so no edit made through
    /// this engine can land between them.
    ///
    /// **It refuses to close on every error.** The engine is then still open
    /// and still owes what it owed. For a lock, don't keep it open to wait
    /// for a save: ask once more on [`SaveOwedError::KeptChanging`], then
    /// [`Self::close`] it whatever the answer. A mirror that outlives the
    /// lock keeps what's owed, and the next open writes it. A client that
    /// deletes its mirror loses that by closing, so it tells the user what
    /// wasn't saved and why (and on [`SaveOwedError::FileMissing`] first
    /// writes a new file with [`Self::save_to_new_kdbx`]). It also has to act
    /// on what a success names while the engine is open, so it calls
    /// [`Self::save_owed`] first.
    ///
    /// # Errors
    ///
    /// As [`Self::save_owed`].
    #[uniffi::method(default(approved_kdf = None))]
    pub async fn save_owed_and_close(
        &self,
        kdbx_path: String,
        password: String,
        keyfile: Option<Vec<u8>>,
        temp_dir: Option<String>,
        approved_kdf: Option<KdfSettings>,
    ) -> Result<SavedState, SaveOwedError> {
        let factors = KeyFactors::new(password, keyfile);
        self.settle(kdbx_path, factors, temp_dir, approved_kdf, Then::Close)
            .await
    }
}

impl Engine {
    async fn settle(
        &self,
        kdbx_path: String,
        factors: KeyFactors,
        temp_dir: Option<String>,
        approved_kdf: Option<KdfSettings>,
        then: Then,
    ) -> Result<SavedState, SaveOwedError> {
        let path = PathBuf::from(kdbx_path);
        let approved = crate::kdf::approved_cost(approved_kdf).map_err(StepError::Other)?;
        let mut merged = false;
        let mut wrote = false;
        // A save's bytes reached the file but recording them failed. Retried
        // once: a second such write means the fault persists, and going round
        // again would only rewrite the whole file. Until it's recorded or
        // another writer's change replaces it, a failure is reported as
        // `after_pending_record` says.
        let mut wrote_pending_record = false;
        let mut steps = 0;
        loop {
            let check = match self.check(&path, then) {
                Ok(check) => check,
                Err(e) if wrote_pending_record => return Err(after_pending_record(e)),
                Err(e) => return Err(e.into()),
            };
            if let Check::Settled {
                held_conflicts,
                shortfall,
            } = check
            {
                let outcome = match (merged, wrote) {
                    (true, wrote) => SaveOwedOutcome::Merged { wrote },
                    (false, true) => SaveOwedOutcome::Saved,
                    (false, false) => SaveOwedOutcome::NothingOwed,
                };
                return Ok(SavedState {
                    outcome,
                    held_conflicts: names(&held_conflicts),
                    entries_held_in_part: names(&shortfall.held_in_part),
                });
            }
            if steps == MAX_STEPS {
                return Err(if wrote_pending_record {
                    SaveOwedError::WrittenNotRecorded
                } else {
                    SaveOwedError::KeptChanging
                });
            }
            steps += 1;
            if let Check::MergeDue = check {
                match self.merge_file(&path, &factors, approved.as_ref()) {
                    Ok(changed) => {
                        merged |= changed;
                        // What came in owes the file a write of its own.
                        if changed {
                            wrote_pending_record = false;
                        }
                    }
                    // Another process kept writing the mirror, so nothing of
                    // the file was merged: it is still due. A write waiting to
                    // be recorded still waits, so this can't earn it another
                    // retry.
                    Err(StepError::Reading(eng::EngineError::MirrorChangedMeanwhile)) => {}
                    Err(e) if wrote_pending_record => return Err(after_pending_record(e)),
                    Err(e) => return Err(e.into()),
                }
                continue;
            }
            match self
                .save_over_file(&path, &factors, temp_dir.as_deref())
                .await
            {
                Ok(()) => {
                    wrote = true;
                    wrote_pending_record = false;
                }
                // The file changed after the check: the next one says so. It
                // holds another writer's bytes now, not the ones to record.
                Err(StepError::Writing(eng::EngineError::VaultFileChanged)) => {
                    wrote_pending_record = false;
                }
                // The engine marked the file it wrote as merged, so the next
                // check finds a save owed over it, not a changed file.
                Err(StepError::Writing(eng::EngineError::SaveWrittenNotRecorded(_))) => {
                    if wrote_pending_record {
                        return Err(SaveOwedError::WrittenNotRecorded);
                    }
                    wrote = true;
                    wrote_pending_record = true;
                }
                Err(e) if wrote_pending_record => return Err(after_pending_record(e)),
                Err(e) => return Err(e.into()),
            }
        }
    }

    /// Ask what is due, and if nothing is, do `then` before letting go of
    /// the engine's lock.
    fn check(&self, path: &Path, then: Then) -> Result<Check, StepError> {
        let mut guard = self.inner.lock().expect("Engine mutex poisoned");
        let engine = guard.as_ref().ok_or(StepError::Closed)?;
        match engine.file_standing(path).map_err(StepError::Reading)? {
            eng::FileStanding::Missing => {
                return Err(StepError::Reading(eng::EngineError::Io(
                    std::io::ErrorKind::NotFound.into(),
                )));
            }
            eng::FileStanding::Changed => return Ok(Check::MergeDue),
            eng::FileStanding::Absorbed { owes_write: true } => return Ok(Check::SaveDue),
            eng::FileStanding::Absorbed { owes_write: false } | eng::FileStanding::NothingHeld => {}
        }
        let held_conflicts = engine
            .entries_with_parked_conflict()
            .map_err(StepError::Reading)?;
        let shortfall = engine.file_shortfall().clone();
        if then == Then::Close
            && let Some(engine) = guard.take()
            && let Err(e) = engine.close()
        {
            // The file holds everything and the handle is gone either way, so
            // this isn't the "still open, still owed" an error would claim.
            eprintln!("keys-ffi: closing the mirror after its last save failed: {e}");
        }
        Ok(Check::Settled {
            held_conflicts,
            shortfall,
        })
    }

    /// Reconcile with the changed file at `path`. Returns whether content
    /// came in from it.
    fn merge_file(
        &self,
        path: &Path,
        factors: &KeyFactors,
        approved: Option<&eng::KdfCost>,
    ) -> Result<bool, StepError> {
        let composite = factors.composite()?;
        let mut guard = self.inner.lock().expect("Engine mutex poisoned");
        let engine = guard.as_mut().ok_or(StepError::Closed)?;
        let result = engine
            .reconcile_with_disk_kdf_policy(
                path,
                &composite,
                chrono::Utc::now(),
                crate::kdf::policy(approved),
            )
            .map_err(StepError::Reading)?;
        match result {
            eng::ParkConflictsResult::NoChange => Ok(false),
            // Empty when the file only held less than the mirror.
            eng::ParkConflictsResult::Applied { applied, .. } => {
                Ok(applied != eng::MergeStats::default())
            }
            _ => Err(StepError::Other(EngineError::Internal(
                "the merge answered in a way this build doesn't know".to_owned(),
            ))),
        }
    }

    /// Save the mirror over the vault file at `path`, which is opened first
    /// as the envelope the save writes in. The derivation runs off the
    /// engine's lock, at the cost recorded for the file: one whose KDF
    /// settings changed under the mirror needs approval through a reconcile,
    /// not a silent derive here.
    pub(crate) async fn save_over_file(
        &self,
        path: &Path,
        factors: &KeyFactors,
        temp_dir: Option<&str>,
    ) -> Result<(), StepError> {
        let recorded = {
            let guard = self.inner.lock().expect("Engine mutex poisoned");
            let engine = guard.as_ref().ok_or(StepError::Closed)?;
            engine.recorded_kdf_cost().map_err(StepError::Reading)?
        };
        let path_for_open = path.to_owned();
        let factors = factors.clone();
        let mut kdbx = tokio::task::spawn_blocking(move || {
            let composite = factors.composite()?;
            eng::reconcile::open_vault_file(
                &path_for_open,
                &composite,
                recorded.as_ref(),
                crate::kdf::policy(None),
            )
            .map(|(kdbx, _read)| kdbx)
            .map_err(StepError::Reading)
        })
        .await
        .map_err(|e| StepError::Other(EngineError::Internal(format!("join: {e}"))))??;

        let mut guard = self.inner.lock().expect("Engine mutex poisoned");
        let engine = guard.as_mut().ok_or(StepError::Closed)?;
        // The template IS the file at `path` (as read above): refuse to
        // overwrite it if it is a different vault or the other kind of
        // vault (test vault vs ordinary). Checked under the same engine
        // lock as the save, so no other engine op interleaves; a swap of
        // the file itself between the read above and the rename is a
        // residual window this gate does not close.
        engine
            .ensure_same_replica(
                eng::identity::file_identity(&kdbx),
                &kdbx.vault().meta.custom_data,
            )
            .map_err(StepError::Reading)?;
        engine
            .save_to_kdbx(path, &mut kdbx, temp_dir.map(Path::new))
            .map_err(StepError::Writing)?;
        Ok(())
    }
}

// The save-owed loop caps the write-that-didn't-record retry: the write is
// attempted once, retried AT MOST once, and a second landed-but-unrecorded
// write is reported as `WrittenNotRecorded` rather than spun on round after
// round. Driven against a genuine SQLite fault — a trigger on a second
// connection that aborts the correspondence write — with the engine's durable
// KDBX writes counted so the cap itself is asserted, not merely the outcome.
//
// Gated on `mirror-test-hooks` so the durable-write counter (behind the
// engine's `test-hooks` feature) is compiled in; a shipped build carries
// neither the counter nor this module.
#[cfg(all(test, feature = "mirror-test-hooks"))]
pub(crate) mod written_not_recorded_tests {
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU32, Ordering};

    use keepass_core::CompositeKey;
    use keepass_core::kdbx::Kdbx;
    use keepass_core::model::NewEntry;

    use super::{SaveOwedError, SaveOwedOutcome};
    use crate::engine::Engine;
    use crate::engine_types::{IconRef, NewEntryFields, Page};
    use crate::{
        VaultDbKeyProvider, VaultDbKeyProviderError, VaultFieldProtector, VaultProtectorError,
    };

    pub(crate) const PASSWORD: &str = "test-password";
    /// The raw 32-byte SQLCipher key the engine applies for [`FixedKeys`], as
    /// `PRAGMA key = "x'4242…42'"` and nothing else (default SQLCipher config).
    const DB_KEY_BYTES: [u8; 32] = [0x42; 32];
    const SESSION_KEY_BYTES: [u8; 32] = [0x9c; 32];

    #[derive(Debug)]
    pub(crate) struct FixedKeys;

    impl VaultDbKeyProvider for FixedKeys {
        fn acquire_db_key(&self) -> Result<Vec<u8>, VaultDbKeyProviderError> {
            Ok(DB_KEY_BYTES.to_vec())
        }
        fn delete_db_key(&self) -> Result<(), VaultDbKeyProviderError> {
            Ok(())
        }
    }

    impl VaultFieldProtector for FixedKeys {
        fn acquire_session_key(&self) -> Result<Vec<u8>, VaultProtectorError> {
            Ok(SESSION_KEY_BYTES.to_vec())
        }
    }

    /// Session keys for a second engine over the mirror of `other`, which
    /// writes that mirror at each of the next `writes` requests, as another
    /// process might part-way through a merge.
    struct BusyMirror {
        other: Arc<Engine>,
        root: String,
        writes: AtomicU32,
    }

    impl VaultFieldProtector for BusyMirror {
        fn acquire_session_key(&self) -> Result<Vec<u8>, VaultProtectorError> {
            let left = self.writes.load(Ordering::SeqCst);
            if left > 0 {
                self.writes.store(left - 1, Ordering::SeqCst);
                self.other
                    .create_entry(self.root.clone(), new_entry(&format!("theirs {left}")))
                    .expect("another process's entry");
            }
            Ok(SESSION_KEY_BYTES.to_vec())
        }
    }

    /// Lower-case hex of `bytes`, for a `PRAGMA key = "x'…'"`.
    fn hex(bytes: &[u8]) -> String {
        use std::fmt::Write as _;
        bytes.iter().fold(String::new(), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        })
    }

    /// A second keyed connection to the mirror at `path`, opened exactly as the
    /// engine keys its own: the raw db key as `PRAGMA key = "x'…'"`, nothing
    /// else. The precedent is `keys-engine`'s `settle_tests::keyed_conn`.
    pub(crate) fn keyed_conn(path: &std::path::Path) -> rusqlite::Connection {
        let conn = rusqlite::Connection::open(path).expect("open mirror conn");
        conn.busy_timeout(std::time::Duration::from_secs(5))
            .expect("set busy timeout");
        conn.execute_batch(&format!("PRAGMA key = \"x'{}'\"", hex(&DB_KEY_BYTES)))
            .expect("key the mirror conn");
        conn
    }

    /// A schema trigger that aborts the correspondence write every save makes —
    /// the `INSERT OR REPLACE INTO setting` for `kdbx_state_signature_mtime_ms`.
    /// Persistent (not TEMP) so the engine's own connection sees it. The
    /// durable KDBX write has already landed by the time this fires, so each
    /// firing models a write-that-didn't-record.
    pub(crate) fn install_record_fault(conn: &rusqlite::Connection) {
        conn.execute_batch(
            "CREATE TRIGGER fail_record BEFORE INSERT ON setting \
             WHEN NEW.key = 'kdbx_state_signature_mtime_ms' \
             BEGIN SELECT RAISE(ABORT, 'injected record fault'); END;",
        )
        .expect("install the record-fault trigger");
    }

    pub(crate) fn drop_record_fault(conn: &rusqlite::Connection) {
        conn.execute_batch("DROP TRIGGER fail_record;")
            .expect("drop the record-fault trigger");
    }

    /// Whether the KDBX file at `path` opens under `password` — the honest
    /// "which factor does the on-disk file take now?" check, a fresh open of
    /// the bytes rather than anything the engine remembers.
    pub(crate) fn opens_under(path: &str, password: &str) -> bool {
        let Ok(opened) = Kdbx::open(path) else {
            return false;
        };
        let Ok(headered) = opened.read_header() else {
            return false;
        };
        headered
            .unlock(&CompositeKey::from_password(password.as_bytes()))
            .is_ok()
    }

    /// Field values for a throwaway entry, built-in icon, no custom fields.
    pub(crate) fn new_entry(title: &str) -> NewEntryFields {
        NewEntryFields {
            title: title.to_owned(),
            username: String::new(),
            url: String::new(),
            notes: String::new(),
            password: String::new(),
            icon: IconRef::Builtin { index: 0 },
            custom_fields: Vec::new(),
            tags: Vec::new(),
        }
    }

    /// A fresh vault file on disk plus an engine synced to it, returned with
    /// its runtime and the vault path. The temp dir is returned so the files
    /// outlive the test.
    pub(crate) struct Synced {
        _dir: tempfile::TempDir,
        pub(crate) runtime: tokio::runtime::Runtime,
        pub(crate) engine: Arc<Engine>,
        pub(crate) db_path: PathBuf,
        pub(crate) vault_path: String,
        pub(crate) root: String,
    }

    pub(crate) fn synced() -> Synced {
        let kdbx = Kdbx::create_empty_v4(&CompositeKey::from_password(PASSWORD.as_bytes()), "test")
            .expect("create empty vault");
        synced_to(&kdbx.save_to_bytes().expect("serialise vault"))
    }

    /// As [`synced`], to the vault file `file`, keyed by [`PASSWORD`].
    pub(crate) fn synced_to(file: &[u8]) -> Synced {
        let dir = tempfile::tempdir().expect("tempdir");
        let db_path = dir.path().join("keys.db");
        let vault_path = dir.path().join("vault.kdbx");

        std::fs::write(&vault_path, file).expect("write vault file");

        let runtime = tokio::runtime::Runtime::new().expect("runtime");
        let engine = Engine::open(
            db_path.to_string_lossy().into_owned(),
            Arc::new(FixedKeys),
            Arc::new(FixedKeys),
        )
        .expect("open engine");
        let vault_path = vault_path.to_string_lossy().into_owned();
        runtime
            .block_on(engine.sync_with_disk(
                vault_path.clone(),
                PASSWORD.to_owned(),
                None,
                None,
                None,
            ))
            .expect("first sync records the correspondence");
        let groups = engine.group_tree().expect("groups");
        let root = groups.into_iter().find(|g| g.parent_uuid.is_none());
        let root = root.expect("a root group").uuid;

        Synced {
            _dir: dir,
            runtime,
            engine,
            db_path,
            vault_path,
            root,
        }
    }

    /// Dirty the mirror so a write is owed: a create the file does not hold.
    pub(crate) fn mutate(s: &Synced) {
        s.engine
            .create_entry(s.root.clone(), new_entry("owed"))
            .expect("create an entry the file does not hold");
        assert!(
            s.engine.persistence_state().expect("state").is_dirty,
            "the create left the mirror owing a write",
        );
    }

    fn save_owed(s: &Synced) -> Result<super::SavedState, SaveOwedError> {
        s.runtime.block_on(s.engine.save_owed(
            s.vault_path.clone(),
            PASSWORD.to_owned(),
            None,
            None,
            None,
        ))
    }

    pub(crate) const NEW_PASSWORD: &str = "test-password-rotated";

    /// A re-key whose write lands but whose record then fails reaches the
    /// DIRECT verb's caller as the typed
    /// [`crate::EngineError::SaveWrittenNotRecorded`], not a flattened
    /// `Internal`. This is the lock-out guard: the file now opens only under
    /// the NEW password, so a caller told "written, not recorded" keeps the
    /// new factors; one told a bare `Internal` (a failure) might keep the old
    /// and strand the vault at every later save.
    #[test]
    fn a_rekey_written_but_not_recorded_is_typed_not_internal() {
        let s = synced();
        let before = std::fs::read(&s.vault_path).expect("read vault before re-key");

        let conn = keyed_conn(&s.db_path);
        install_record_fault(&conn);

        let err = s
            .runtime
            .block_on(s.engine.rekey_to_kdbx(
                s.vault_path.clone(),
                PASSWORD.to_owned(),
                NEW_PASSWORD.to_owned(),
                None,
            ))
            .expect_err("a record fault after the re-key write surfaces an error");
        assert!(
            matches!(err, crate::EngineError::SaveWrittenNotRecorded),
            "a direct-verb re-key written-but-unrecorded must be typed, got {err:?}",
        );

        // The re-key's bytes did land: the file changed from the pre-re-key
        // snapshot, so the file at the path now needs the NEW password — which
        // is exactly why the caller must be told the write took effect.
        let after = std::fs::read(&s.vault_path).expect("read vault after re-key");
        assert_ne!(after, before, "the re-key wrote the file despite the fault");

        // The file now opens under the NEW password and no longer under the
        // OLD one: the re-key took effect on disk. This is the lock-out
        // precondition — a caller that kept the old factor would be stranded —
        // and so exactly why the typed outcome must tell the caller the write
        // took effect.
        assert!(
            opens_under(&s.vault_path, NEW_PASSWORD),
            "the re-keyed file opens under the new password",
        );
        assert!(
            !opens_under(&s.vault_path, PASSWORD),
            "the old password no longer opens the re-keyed file",
        );
    }

    /// The same for the plain direct save verb `save_to_kdbx`: a landed write
    /// whose record fails is typed, not `Internal`.
    #[test]
    fn a_direct_save_written_but_not_recorded_is_typed_not_internal() {
        let s = synced();
        mutate(&s);

        let conn = keyed_conn(&s.db_path);
        install_record_fault(&conn);

        let err = s
            .runtime
            .block_on(
                s.engine
                    .save_to_kdbx(s.vault_path.clone(), PASSWORD.to_owned(), None),
            )
            .expect_err("a record fault after the save write surfaces an error");
        assert!(
            matches!(err, crate::EngineError::SaveWrittenNotRecorded),
            "a direct-verb save written-but-unrecorded must be typed, got {err:?}",
        );
    }

    /// After a record fault leaves a save written-but-unrecorded, the NEXT
    /// ordinary save on the same engine heals it: the merged-file mark the
    /// faulted write set (before the correspondence step the fault aborts)
    /// lets this save recognise its own on-disk file and record it, rather
    /// than refusing it forever as changed.
    #[test]
    fn a_written_not_recorded_save_is_healed_by_the_next_save() {
        let s = synced();
        mutate(&s);

        let conn = keyed_conn(&s.db_path);
        install_record_fault(&conn);
        let err = s
            .runtime
            .block_on(
                s.engine
                    .save_to_kdbx(s.vault_path.clone(), PASSWORD.to_owned(), None),
            )
            .expect_err("the record fault surfaces as written-not-recorded");
        assert!(
            matches!(err, crate::EngineError::SaveWrittenNotRecorded),
            "expected the typed outcome, got {err:?}",
        );
        assert!(
            s.engine.persistence_state().expect("state").is_dirty,
            "the faulted save left the mirror still owing a write",
        );

        // Clear the fault; the next save must record what the faulted one
        // wrote and leave the mirror no longer owing.
        drop_record_fault(&conn);
        s.runtime
            .block_on(
                s.engine
                    .save_to_kdbx(s.vault_path.clone(), PASSWORD.to_owned(), None),
            )
            .expect("the next save heals the written-not-recorded state");
        assert!(
            !s.engine.persistence_state().expect("state").is_dirty,
            "the heal left the mirror no longer owing a write",
        );
    }

    /// `save_to_new_kdbx` (a new vault file) surfaces the typed outcome on a
    /// record fault too, not `Internal`.
    #[test]
    fn a_save_to_new_kdbx_written_but_not_recorded_is_typed_not_internal() {
        let s = synced();
        let new_path = format!("{}.new", s.vault_path);

        let conn = keyed_conn(&s.db_path);
        install_record_fault(&conn);
        let err = s
            .runtime
            .block_on(s.engine.save_to_new_kdbx(
                new_path.clone(),
                PASSWORD.to_owned(),
                None,
                true,
                None,
            ))
            .expect_err("the record fault surfaces an error");
        assert!(
            matches!(err, crate::EngineError::SaveWrittenNotRecorded),
            "a new-file save written-but-unrecorded must be typed, got {err:?}",
        );
        assert!(
            std::path::Path::new(&new_path).exists(),
            "the new file's bytes landed despite the fault",
        );
    }

    /// `sync_with_disk`'s write-back arm surfaces the typed outcome on a record
    /// fault too. A local edit the file lacks, plus another app's edit to the
    /// file, makes sync merge the two and then write the merged result back —
    /// the write-back arm — where the fault lands on its record step. (A bare
    /// local edit with the file unchanged is the save path, not sync's, so sync
    /// would report `UpToDate` and write nothing.)
    #[test]
    fn a_sync_write_back_written_but_not_recorded_is_typed_not_internal() {
        let s = synced();
        mutate(&s);

        // Another app adds an entry to the file, so the mirror (which also
        // holds the local edit) and the file each have something the other
        // lacks: sync merges, then owes the file the merged result.
        let mut theirs = Kdbx::open(&s.vault_path)
            .expect("open the file")
            .read_header()
            .expect("read its header")
            .unlock(&CompositeKey::from_password(PASSWORD.as_bytes()))
            .expect("unlock it");
        let root = theirs.vault().root.id;
        theirs
            .add_entry(root, NewEntry::new("from another app"))
            .expect("add an entry");
        std::fs::write(&s.vault_path, theirs.save_to_bytes().expect("serialise"))
            .expect("write another app's file");

        let conn = keyed_conn(&s.db_path);
        install_record_fault(&conn);
        let err = s
            .runtime
            .block_on(s.engine.sync_with_disk(
                s.vault_path.clone(),
                PASSWORD.to_owned(),
                None,
                None,
                None,
            ))
            .expect_err("the record fault surfaces an error");
        assert!(
            matches!(err, crate::EngineError::SaveWrittenNotRecorded),
            "a sync write-back written-but-unrecorded must be typed, got {err:?}",
        );
    }

    /// (1a) A persistent record fault: the save-owed loop writes once, retries
    /// exactly once, then reports `WrittenNotRecorded` — bounded, not spinning.
    /// The whole point is the write COUNT: two durable writes (one + one
    /// retry). Were the cap to regress to the old loop this would climb toward
    /// `MAX_STEPS`.
    #[test]
    fn a_persistent_record_fault_is_bounded_and_written_not_recorded() {
        let s = synced();
        mutate(&s);
        let before = std::fs::read(&s.vault_path).expect("read vault before save");

        // The trigger lives on a second connection but is schema-wide, so the
        // engine's own connection fires it. Installed after the sync + create,
        // with no engine transaction open, so `CREATE TRIGGER` takes its write
        // lock cleanly.
        let conn = keyed_conn(&s.db_path);
        install_record_fault(&conn);

        keys_engine::save::reset_durable_write_count();
        let err = save_owed(&s).expect_err("a persistent record fault surfaces");
        assert!(
            matches!(err, SaveOwedError::WrittenNotRecorded),
            "expected WrittenNotRecorded, got {err:?}",
        );
        assert_eq!(
            keys_engine::save::durable_write_count(),
            2,
            "the loop wrote once and retried exactly once — the cap held",
        );

        // A write did land: the file on disk changed from the pre-save snapshot.
        let after = std::fs::read(&s.vault_path).expect("read vault after save");
        assert_ne!(after, before, "the save wrote the file despite the fault");
    }

    /// (1b) With no fault, a clean save writes the file exactly once.
    #[test]
    fn a_clean_save_writes_the_file_exactly_once() {
        let s = synced();
        mutate(&s);

        keys_engine::save::reset_durable_write_count();
        let saved = save_owed(&s).expect("a clean save succeeds");
        assert_eq!(
            saved.outcome,
            SaveOwedOutcome::Saved,
            "an owed write with nothing coming in from the file is Saved",
        );
        assert_eq!(
            keys_engine::save::durable_write_count(),
            1,
            "a clean save writes the file once",
        );
    }

    /// (1c) Cross-call heal: a save-owed call left written-but-unrecorded by the
    /// fault records what landed on the NEXT call once the fault clears — the
    /// merged-file mark the failed write set lets that call recognise our own
    /// on-disk file and save over it rather than refusing it as changed.
    #[test]
    fn a_later_call_records_what_an_earlier_one_left_unrecorded() {
        let s = synced();
        mutate(&s);

        let conn = keyed_conn(&s.db_path);
        install_record_fault(&conn);
        let err = save_owed(&s).expect_err("the fault leaves the first call unrecorded");
        assert!(
            matches!(err, SaveOwedError::WrittenNotRecorded),
            "expected WrittenNotRecorded, got {err:?}",
        );

        // Clear the fault; the next call records the write that already landed.
        drop_record_fault(&conn);
        let healed = save_owed(&s).expect("the next call heals");
        assert_eq!(
            healed.outcome,
            SaveOwedOutcome::Saved,
            "the heal settles as a plain save",
        );
        assert!(
            !s.engine.persistence_state().expect("state").is_dirty,
            "the heal cleared what was owed",
        );
        // The mutation survived the heal: the created entry is still there.
        let entries = s
            .engine
            .list_entries(
                Some(s.root.clone()),
                Page {
                    offset: 0,
                    limit: u64::MAX,
                },
            )
            .expect("list the root's entries");
        assert!(
            entries.iter().any(|e| e.title == "owed"),
            "the created entry survived the written-not-recorded heal",
        );
    }

    /// Both retries in one call: the merge goes round again while another
    /// process writes the mirror, brings in another app's change, and then no
    /// write can be recorded. The rounds before it earn the write no more than
    /// its one retry.
    #[test]
    fn a_merge_that_went_round_again_leaves_the_write_its_one_retry() {
        let s = synced();
        mutate(&s);
        let busy = Arc::new(BusyMirror {
            other: Arc::clone(&s.engine),
            root: s.root.clone(),
            writes: AtomicU32::new(0),
        });
        let engine = Engine::open(
            s.db_path.to_string_lossy().into_owned(),
            Arc::new(FixedKeys),
            busy.clone(),
        )
        .expect("open a second engine");

        let mut theirs = Kdbx::open(&s.vault_path)
            .expect("open the file")
            .read_header()
            .expect("read its header")
            .unlock(&CompositeKey::from_password(PASSWORD.as_bytes()))
            .expect("unlock it");
        let root = theirs.vault().root.id;
        theirs
            .add_entry(root, NewEntry::new("from another app"))
            .expect("add an entry");
        std::fs::write(&s.vault_path, theirs.save_to_bytes().expect("serialise"))
            .expect("write another app's file");

        let conn = keyed_conn(&s.db_path);
        install_record_fault(&conn);
        // How many writes it takes one merge, on its own, to give up. Under
        // just that many, the call below gives up once and goes round again.
        busy.writes.store(u32::MAX, Ordering::SeqCst);
        let gave_up = engine.merge_file(
            std::path::Path::new(&s.vault_path),
            &super::KeyFactors {
                password: PASSWORD.to_owned().into(),
                keyfile: None,
            },
            None,
        );
        assert!(matches!(
            gave_up,
            Err(super::StepError::Reading(
                keys_engine::EngineError::MirrorChangedMeanwhile
            ))
        ));

        let to_give_up = u32::MAX - busy.writes.load(Ordering::SeqCst);
        busy.writes.store(to_give_up, Ordering::SeqCst);
        keys_engine::save::reset_durable_write_count();
        let result = s.runtime.block_on(engine.save_owed(
            s.vault_path.clone(),
            PASSWORD.to_owned(),
            None,
            None,
            None,
        ));
        assert!(
            matches!(result, Err(SaveOwedError::WrittenNotRecorded)),
            "expected WrittenNotRecorded, got {result:?}",
        );
        assert_eq!(
            busy.writes.load(Ordering::SeqCst),
            0,
            "the mirror was written under the merge",
        );
        assert_eq!(
            keys_engine::save::durable_write_count(),
            2,
            "one write and one retry",
        );
    }

    /// What a failure after an unrecorded write is answered as: itself where
    /// the user must act or the file is no longer the one written, and
    /// otherwise that the file was written.
    #[test]
    fn a_failure_after_an_unrecorded_write_says_what_is_true_of_the_file() {
        use super::StepError::{Closed, Reading, Writing};
        use keys_engine::EngineError as E;
        use std::io::ErrorKind;

        let after = super::after_pending_record;
        let kdf = crate::kdf::approved_cost(Some(crate::KdfSettings::AesKdf { rounds: 1 }))
            .expect("modelled settings")
            .expect("a cost");
        assert!(matches!(
            after(Reading(E::VaultKeyRefused)),
            SaveOwedError::KeyRefused
        ));
        assert!(matches!(
            after(Reading(E::KdfApprovalRequired {
                recorded: None,
                file: kdf,
            })),
            SaveOwedError::KdfApprovalRequired { .. }
        ));
        assert!(matches!(
            after(Reading(E::Io(ErrorKind::NotFound.into()))),
            SaveOwedError::FileMissing
        ));
        assert!(matches!(
            after(Reading(E::KdbxUnreadable("cut short".to_owned()))),
            SaveOwedError::FileUnreadable { .. }
        ));
        assert!(matches!(after(Closed), SaveOwedError::AlreadyClosed));

        for unsaid in [
            Reading(E::Io(ErrorKind::PermissionDenied.into())),
            Writing(E::Io(ErrorKind::PermissionDenied.into())),
            Writing(E::Io(ErrorKind::StorageFull.into())),
        ] {
            assert!(matches!(after(unsaid), SaveOwedError::WrittenNotRecorded));
        }
    }
}
