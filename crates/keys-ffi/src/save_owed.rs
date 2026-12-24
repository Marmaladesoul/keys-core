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

use std::collections::BTreeSet;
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
/// While [`Self::unmerged_entries`] names any, it may lack more than those.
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
    /// The entries this version couldn't merge, as it can't read part of what
    /// one side holds (a newer version's data, or damage). What the file had
    /// of them wasn't taken in, and any save, by this call or a later one,
    /// replaces it with the mirror's copy: one is made if anything else came
    /// in from the file and the two copies differ. Where nothing did and no
    /// write was owed, the file is left as it is, whatever else it lacks. So
    /// tell the user, treat the vault as not saved, and don't delete the
    /// mirror. Nor ingest the file over the mirror at the next open:
    /// [`Engine::persistence_state`] may read clean, so
    /// [`Engine::sync_with_disk`] it. Known from this engine's own merges, as
    /// the list below.
    pub unmerged_entries: Vec<String>,
    /// The entries the file has without everything the mirror holds of them:
    /// an old version, the expiry, the built-in icon or the custom data.
    /// Another writer put back a file without it. A client that deletes its
    /// mirror on closing calls [`Engine::save_owed`] first, and where this
    /// names any saves outright ([`Engine::save_to_kdbx`] writes whether or
    /// not anything is owed) or tells the user, then closes. Not where
    /// [`Self::unmerged_entries`] names any: saving outright replaces the
    /// file's copies of those. Known from this engine's own merges: one
    /// opened since then may name none.
    pub entries_held_in_part: Vec<String>,
}

/// Why the vault file doesn't hold everything the mirror does. Whichever it
/// is, nothing is lost: the engine is still open, and what the mirror owed
/// it still owes. Content may have come in from the file before the failure,
/// so read the lists again. It may also follow a save of the same call that
/// replaced the file's copy of an entry this version couldn't merge
/// ([`SavedState::unmerged_entries`]), which it doesn't name.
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
}

/// A vault's key factors, held for as long as one call runs.
#[derive(Clone)]
pub(crate) struct KeyFactors {
    pub(crate) password: SecretString,
    pub(crate) keyfile: Option<KeyfileBytes>,
}

impl KeyFactors {
    fn composite(&self) -> Result<CompositeKey, StepError> {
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
            other => Self::Internal {
                detail: other.to_string(),
            },
        }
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
        let factors = KeyFactors {
            password: SecretString::from(password),
            keyfile: keyfile.map(Zeroizing::new),
        };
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
        let factors = KeyFactors {
            password: SecretString::from(password),
            keyfile: keyfile.map(Zeroizing::new),
        };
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
        // Kept across a save, which clears the engine's.
        let mut unmerged = BTreeSet::new();
        let mut steps = 0;
        loop {
            let check = self.check(&path, then)?;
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
                unmerged.extend(shortfall.unmerged);
                return Ok(SavedState {
                    outcome,
                    held_conflicts: names(&held_conflicts),
                    unmerged_entries: names(&unmerged),
                    entries_held_in_part: names(&shortfall.held_in_part),
                });
            }
            if steps == MAX_STEPS {
                return Err(SaveOwedError::KeptChanging);
            }
            steps += 1;
            if let Check::MergeDue = check {
                merged |= self.merge_file(&path, &factors, approved.as_ref())?;
                continue;
            }
            match self
                .save_over_file(&path, &factors, temp_dir.as_deref())
                .await
            {
                Ok(replaced) => {
                    wrote = true;
                    unmerged.extend(replaced);
                }
                // The file changed after the check: the next one says so.
                Err(StepError::Writing(eng::EngineError::VaultFileChanged)) => {}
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
    /// not a silent derive here. Returns the entries of which the save
    /// replaced a copy the last merge couldn't take in.
    pub(crate) async fn save_over_file(
        &self,
        path: &Path,
        factors: &KeyFactors,
        temp_dir: Option<&str>,
    ) -> Result<Vec<uuid::Uuid>, StepError> {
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
        // Read here, as the save clears it, and under the lock it saves under.
        let replaced = engine.file_shortfall().unmerged.clone();
        engine
            .save_to_kdbx(path, &mut kdbx, temp_dir.map(Path::new))
            .map_err(StepError::Writing)?;
        Ok(replaced)
    }
}
