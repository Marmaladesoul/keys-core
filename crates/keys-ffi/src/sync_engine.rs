//! An unlocked [`Engine`] as the sync core sees it: [`SyncVaultEngine`]
//! implements [`keys_sync::VaultEngine`].
//!
//! The engine stays the merge brain; this adapter only translates. It
//! reports every file the engine vouches for through the core's tap, merges
//! a peer's copy under the vault's key, classifies a copy's changed KDF
//! settings against the ceiling and the floor, and adopts settings the user
//! approved.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use keepass_core::kdbx::Kdbx;
use keys_engine::kdf_cost::{KdfCeiling, KdfCost};
use keys_engine::{
    EngineError as Engine2Error, MirrorHeld, ParkConflictsResult, PeerCopyIngest, PersistenceState,
    PersistenceTap, VouchedFile,
};
use keys_sync::{
    ContentHash, DeviceId, IngestError, IngestOutcome, Ingested, KdfBounds, KdfCostId, MirrorPoint,
    PeerKdf, VaultEngine, VaultKey, Vouched,
};
use secrecy::SecretString;

use crate::engine::Engine;
use crate::engine_error::EngineError;

/// Why a merge or an adoption failed, as the numbers the core reports.
pub mod failure {
    use keys_sync::FailureCode;

    /// The engine failed in a way the core has no name for.
    pub const ENGINE: FailureCode = FailureCode(1);
    /// The vault's key factors couldn't be made into a key.
    pub const KEY_UNUSABLE: FailureCode = FailureCode(2);
    /// The copy's header couldn't be read.
    pub const COPY_UNREADABLE: FailureCode = FailureCode(3);
    /// The mirror records no KDF settings to hold a copy to: it hasn't been
    /// ingested from its file since they were first recorded.
    pub const MIRROR_KDF_UNKNOWN: FailureCode = FailureCode(4);
    /// The vault's password isn't text, which the engine's adopt path
    /// takes it as.
    pub const PASSWORD_NOT_TEXT: FailureCode = FailureCode(5);
    /// The merge answered in a way this build doesn't know.
    pub const UNRECOGNISED_OUTCOME: FailureCode = FailureCode(6);
}

/// An unlocked vault's engine, for the core. One per unlock: attach it
/// when the vault unlocks, and detach it when the vault locks.
pub struct SyncVaultEngine {
    engine: Arc<Engine>,
    /// The vault's own file, which the persistence tap reports at attach
    /// if the mirror is already current with it.
    vault_file: PathBuf,
    /// Where the adopt path's async engine calls run to completion. The
    /// core calls the engine from its blocking pool, never from a task.
    runtime: tokio::runtime::Handle,
}

impl SyncVaultEngine {
    #[must_use]
    pub fn new(engine: Arc<Engine>, vault_file: PathBuf, runtime: tokio::runtime::Handle) -> Self {
        Self {
            engine,
            vault_file,
            runtime,
        }
    }

    /// The KDF settings the vault recorded for its file.
    fn vault_cost(&self) -> Result<KdfCost, IngestError> {
        self.engine
            .with_engine(|e| Ok(e.recorded_kdf_cost()?))
            .map_err(|_| IngestError::Closed)?
            .ok_or(IngestError::Failed(failure::MIRROR_KDF_UNKNOWN))
    }

    /// What a refused merge means to the core.
    fn refusal(error: Engine2Error) -> IngestError {
        match error {
            Engine2Error::KdfParametersMismatch { local, peer } => {
                IngestError::KdfChange(classify(&peer, &local))
            }
            Engine2Error::VaultIdentityMismatch { .. } => IngestError::VaultIdentityMismatch,
            Engine2Error::TestVaultMarkerMismatch { .. } => IngestError::TestVaultMarkerMismatch,
            Engine2Error::VaultKeyRefused => IngestError::VaultKeyRefused,
            Engine2Error::MirrorKdfUnknown => IngestError::Failed(failure::MIRROR_KDF_UNKNOWN),
            // The merge gave up under a mirror that kept moving: transient, so
            // the round retries the head rather than failing it.
            Engine2Error::MirrorChangedMeanwhile => IngestError::MirrorMoved,
            _ => IngestError::Failed(failure::ENGINE),
        }
    }
}

/// The point a merge that left the mirror as `state` says waits for, if the
/// mirror owes its file a write.
fn owed(state: &PersistenceState) -> Option<MirrorPoint> {
    state.is_dirty().then_some(MirrorPoint(state.mutation_seq))
}

/// What a merge did, to the core: whether it `changed` the vault, so that
/// the client's save path writes it out, and whether the copy is `settled`,
/// so that it needn't be offered again. A copy that held conflicts for the
/// user is unsettled until they are resolved.
fn outcome(changed: bool, settled: bool) -> IngestOutcome {
    match (changed, settled) {
        (true, true) => IngestOutcome::Merged,
        (true, false) => IngestOutcome::ParkedConflicts,
        (false, true) => IngestOutcome::NoChange,
        (false, false) => IngestOutcome::ConflictsHeld,
    }
}

/// Whether a merge's result applied anything to the mirror.
fn applied(result: &ParkConflictsResult) -> Result<bool, IngestError> {
    match result {
        ParkConflictsResult::NoChange => Ok(false),
        ParkConflictsResult::Applied { .. } => Ok(true),
        _ => Err(IngestError::Failed(failure::UNRECOGNISED_OUTCOME)),
    }
}

/// A peer copy's KDF settings set against the vault's: past the standard
/// ceiling or under the floor is out of bounds; within them, whether
/// approving them weakens the vault, and whether a memory-constrained
/// process could still open it.
fn classify(peer: &KdfCost, vault: &KdfCost) -> PeerKdf {
    let bounds = if peer.exceeds(KdfCeiling::STANDARD) {
        KdfBounds::AboveCeiling
    } else if peer.below_floor() {
        KdfBounds::BelowFloor
    } else {
        KdfBounds::Within {
            weakens: !peer.weakenings_from(vault).is_empty(),
            strengthens: peer.strengthens(vault),
            exceeds_constrained: peer.exceeds(KdfCeiling::MEMORY_CONSTRAINED),
        }
    };
    PeerKdf {
        proposed: peer.to_string(),
        bounds,
        cost: KdfCostId(peer.id()),
    }
}

/// The KDF settings the KDBX file at `path` demands, from its header.
fn cost_of_file(path: &Path) -> Result<KdfCost, IngestError> {
    let read = Kdbx::open(path)
        .and_then(Kdbx::read_header)
        .map_err(|_| IngestError::Failed(failure::COPY_UNREADABLE))?;
    KdfCost::of_header(&read).map_err(|_| IngestError::Failed(failure::COPY_UNREADABLE))
}

/// The id a merged copy is recorded under: its owner's device id, in hex.
fn owner_id(owner: DeviceId) -> String {
    use std::fmt::Write as _;
    owner.0.iter().fold(String::new(), |mut hex, byte| {
        let _ = write!(hex, "{byte:02x}");
        hex
    })
}

impl VaultEngine for SyncVaultEngine {
    fn subscribe_persistence(&self, tap: keys_sync::PersistenceTap) {
        let report = move |file: &VouchedFile, held: MirrorHeld| {
            let vouched = Vouched {
                hash: ContentHash(file.content_hash),
                mtime_ms: file.signature.mtime_ms,
                size: file.signature.byte_count,
            };
            let held = match held {
                MirrorHeld::UpTo(seq) => keys_sync::MirrorHeld::UpTo(MirrorPoint(seq)),
                MirrorHeld::Replaced => keys_sync::MirrorHeld::Replaced,
                MirrorHeld::Short => keys_sync::MirrorHeld::Short,
            };
            tap.vouched(vouched, held);
        };
        let vault_file = self.vault_file.clone();
        // A locked engine has nothing to report; the core attaches another
        // at the next unlock.
        let _ = self.engine.with_engine_mut(|e| {
            e.set_persistence_tap(Some(PersistenceTap::new(Arc::new(report))));
            // A mirror already current with its file reports it now, as does
            // one that met a short file: no save, ingest or reconcile would. A file that can't be read now is
            // reported by the next save or ingest that reads it.
            let _ = e.vouch_current_file(&vault_file);
            Ok(())
        });
    }

    fn ingest_peer(
        &self,
        owner: DeviceId,
        copy: &Path,
        key: &VaultKey,
        must_open: bool,
    ) -> Result<Ingested, IngestError> {
        let composite = crate::keyfile::composite_for_engine(&key.password, key.keyfile.as_ref())
            .map_err(|_| IngestError::Failed(failure::KEY_UNUSABLE))?;
        let owner = owner_id(owner);
        let merged = self
            .engine
            .with_engine_mut(|e| {
                let merged = if must_open {
                    e.open_and_ingest_peer_from_kdbx(copy, &composite, &owner)
                } else {
                    e.ingest_peer_from_kdbx(copy, &composite, &owner)
                };
                // Before anything else can change the mirror or save it.
                Ok((merged, e.persistence_state()?, e.file_is_short()))
            })
            .map_err(|_| IngestError::Closed)?;
        let (merged, state, short) = merged;
        let PeerCopyIngest { result, settled } = merged.map_err(Self::refusal)?;
        // Applied only counts once the mirror owes its file the change: the
        // client's save path writes that, and the core waits for it.
        let owes_write = owed(&state);
        let changed = applied(&result)? && owes_write.is_some();
        Ok(Ingested {
            outcome: outcome(changed, settled),
            // A short file is owed no write, but may lack what this copy
            // brought all the same.
            owed: owes_write.or(short.then_some(MirrorPoint(state.mutation_seq))),
        })
    }

    fn adopt_peer_kdf(
        &self,
        owner: DeviceId,
        copy: &Path,
        approved: KdfCostId,
        judged: &KdfBounds,
        key: &VaultKey,
        vault_file: &Path,
        save_temp_dir: Option<&Path>,
    ) -> Result<Ingested, IngestError> {
        // The approval covers exactly the settings the user was shown, judged
        // as they were then, so a copy carrying any others, or a vault whose
        // own settings have moved since, is refused before anything derives.
        // The engine then adopts at exactly the settings read here.
        let offered = cost_of_file(copy)?;
        let now = classify(&offered, &self.vault_cost()?);
        if now.cost != approved || now.bounds != *judged {
            return Err(IngestError::KdfChange(now));
        }
        let approved = offered;
        let settings = crate::kdf::summary(&approved)
            .map_err(|_| IngestError::Failed(failure::COPY_UNREADABLE))?
            .settings;
        // Checked in place, so a password that isn't text is refused
        // without a copy. The one copy taken goes straight into a
        // SecretString, and the keyfile stays in zeroising storage (a
        // zeroising clone), so neither factor is left in a plain buffer on
        // this path.
        let password = SecretString::from(
            std::str::from_utf8(&key.password)
                .map_err(|_| IngestError::Failed(failure::PASSWORD_NOT_TEXT))?,
        );
        let adopted = self.runtime.block_on(self.engine.adopt_peer_copy(
            owner_id(owner),
            copy.to_string_lossy().into_owned(),
            vault_file.to_string_lossy().into_owned(),
            password,
            key.keyfile.clone(),
            settings,
            save_temp_dir.map(|dir| dir.to_string_lossy().into_owned()),
        ));
        match adopted {
            // The adoption saved the vault's file itself, so what it applied
            // is already written.
            Ok((PeerCopyIngest { result, settled }, state)) => Ok(Ingested {
                outcome: outcome(applied(&result)?, settled),
                owed: owed(&state),
            }),
            Err(EngineError::NotFound { .. }) => Err(IngestError::Closed),
            Err(EngineError::KdfParametersMismatch { .. }) => Err(IngestError::KdfChange(
                classify(&cost_of_file(copy)?, &self.vault_cost()?),
            )),
            Err(EngineError::VaultIdentityMismatch { .. }) => {
                Err(IngestError::VaultIdentityMismatch)
            }
            Err(EngineError::TestVaultMarkerMismatch { .. }) => {
                Err(IngestError::TestVaultMarkerMismatch)
            }
            Err(EngineError::VaultKeyRefused) => Err(IngestError::VaultKeyRefused),
            // The adoption gave up under a mirror that kept moving: none
            // of the copy was applied, so it's transient and the round retries.
            Err(EngineError::MirrorChangedMeanwhile) => Err(IngestError::MirrorMoved),
            Err(_) => Err(IngestError::Failed(failure::ENGINE)),
        }
    }
}

#[cfg(test)]
mod tests {
    use keepass_core::CompositeKey;
    use keepass_core::format::{Argon2Variant, Argon2Version, KdfParams};
    use keepass_core::model::{EntryId, HistoryPolicy, NewEntry};

    use super::*;
    use crate::{
        VaultDbKeyProvider, VaultDbKeyProviderError, VaultFieldProtector, VaultProtectorError,
    };

    const MIB: u64 = 1024 * 1024;

    fn argon2id(memory_bytes: u64, iterations: u64) -> KdfCost {
        KdfCost::of(&KdfParams::Argon2 {
            variant: Argon2Variant::Argon2id,
            salt: vec![1; 32],
            iterations,
            memory_bytes,
            parallelism: 2,
            version: Argon2Version::V13,
        })
    }

    #[test]
    fn a_merge_is_told_by_what_it_changed_and_whether_its_copy_is_done() {
        assert_eq!(outcome(true, true), IngestOutcome::Merged);
        assert_eq!(outcome(true, false), IngestOutcome::ParkedConflicts);
        assert_eq!(outcome(false, true), IngestOutcome::NoChange);
        assert_eq!(outcome(false, false), IngestOutcome::ConflictsHeld);
    }

    #[test]
    fn a_mirror_that_kept_moving_under_a_merge_is_a_transient_refusal() {
        // The engine gives up a merge whose mirror kept moving with
        // `MirrorChangedMeanwhile`, with none of it applied. The core must read
        // that as transient — the head is left pending for a later round —
        // not as a hard engine failure, which would strand the head until a
        // new head or an unlock. Without this arm it falls to the catch-all
        // `Failed(ENGINE)` and this assertion fails.
        assert!(matches!(
            SyncVaultEngine::refusal(Engine2Error::MirrorChangedMeanwhile),
            IngestError::MirrorMoved
        ));
    }

    #[test]
    fn settings_past_the_standard_ceiling_are_out_of_bounds() {
        let vault = argon2id(64 * MIB, 2);
        assert_eq!(
            classify(&argon2id(2048 * MIB, 2), &vault).bounds,
            KdfBounds::AboveCeiling
        );
    }

    #[test]
    fn settings_under_the_floor_are_out_of_bounds() {
        let vault = argon2id(64 * MIB, 2);
        assert_eq!(
            classify(&argon2id(8 * MIB, 50), &vault).bounds,
            KdfBounds::BelowFloor
        );
        assert_eq!(
            classify(&KdfCost::aes_kdf(1_000), &vault).bounds,
            KdfBounds::BelowFloor
        );
    }

    #[test]
    fn settings_within_bounds_say_whether_they_weaken_and_whether_autofill_copes() {
        let vault = argon2id(64 * MIB, 2);
        assert_eq!(
            classify(&argon2id(128 * MIB, 2), &vault).bounds,
            KdfBounds::Within {
                weakens: false,
                strengthens: true,
                exceeds_constrained: true,
            }
        );
        assert_eq!(
            classify(&argon2id(32 * MIB, 2), &vault).bounds,
            KdfBounds::Within {
                weakens: true,
                strengthens: false,
                exceeds_constrained: false,
            }
        );
    }

    #[test]
    fn a_change_names_its_settings_by_cost_id() {
        let vault = argon2id(64 * MIB, 2);
        let peer = argon2id(128 * MIB, 2);
        let change = classify(&peer, &vault);
        assert_eq!(change.cost, KdfCostId(peer.id()));
        assert_eq!(change.proposed, peer.to_string());
    }

    struct FixedKeys;

    impl VaultDbKeyProvider for FixedKeys {
        fn acquire_db_key(&self) -> Result<Vec<u8>, VaultDbKeyProviderError> {
            Ok(vec![0x42; 32])
        }
        fn delete_db_key(&self) -> Result<(), VaultDbKeyProviderError> {
            Ok(())
        }
    }

    impl VaultFieldProtector for FixedKeys {
        fn acquire_session_key(&self) -> Result<Vec<u8>, VaultProtectorError> {
            Ok(vec![0x9c; 32])
        }
    }

    const PASSWORD: &str = "test-password";

    /// The vault file at `path`, with its entry `id` renamed by another app.
    fn renamed(path: &Path, id: EntryId, title: &str) -> Vec<u8> {
        let mut kdbx = Kdbx::open(path)
            .expect("open")
            .read_header()
            .expect("header")
            .unlock(&CompositeKey::from_password(PASSWORD.as_bytes()))
            .expect("unlock");
        kdbx.edit_entry(id, HistoryPolicy::Snapshot, |e| {
            e.set_title(title);
        })
        .expect("edit");
        kdbx.save_to_bytes().expect("bytes")
    }

    /// A clean mirror isn't proof that the file holds it. Another app's file
    /// that the engine leaves as it is, for a conflict, may lack what a peer's copy brought: the core hears so,
    /// even attached afterwards, and the same copy merged again counts only
    /// once a later save holds it.
    #[test]
    fn a_file_left_short_no_longer_holds_what_a_peer_brought() {
        let key = VaultKey {
            password: PASSWORD.as_bytes().to_vec().into(),
            keyfile: None,
        };
        let peer_id = DeviceId([7; 32]);
        let runtime = tokio::runtime::Runtime::new().expect("runtime");
        let dir = tempfile::tempdir().expect("tempdir");
        let vault = dir.path().join("vault.kdbx");
        let copy = dir.path().join("copy.kdbx");
        let path = vault.to_string_lossy().into_owned();
        let mut first =
            Kdbx::create_empty_v4(&CompositeKey::from_password(PASSWORD.as_bytes()), "test")
                .expect("create");
        let root = first.vault().root.id;
        let id = first.add_entry(root, NewEntry::new("before")).expect("add");
        std::fs::write(&vault, first.save_to_bytes().expect("bytes")).expect("write");
        std::fs::write(&copy, renamed(&vault, id, "the peer's")).expect("write copy");
        let theirs = renamed(&vault, id, "another app's");

        let engine = Engine::open(
            dir.path().join("keys.db").to_string_lossy().into_owned(),
            Arc::new(FixedKeys),
            Arc::new(FixedKeys),
            None,
        )
        .expect("open engine");
        let save_owed = || {
            runtime
                .block_on(engine.save_owed(path.clone(), PASSWORD.to_owned(), None, None, None))
                .expect("save owed")
        };
        runtime
            .block_on(engine.sync_with_disk(path.clone(), PASSWORD.to_owned(), None, None, None))
            .expect("first sync");
        let heard = Arc::new(std::sync::Mutex::new(Vec::new()));
        let attach = || {
            let sink = Arc::clone(&heard);
            let adapter =
                SyncVaultEngine::new(Arc::clone(&engine), vault.clone(), runtime.handle().clone());
            adapter.subscribe_persistence(keys_sync::PersistenceTap::new(Arc::new(
                move |_, held| sink.lock().expect("lock").push(held),
            )));
            adapter
        };
        let last_heard = || *heard.lock().expect("lock").last().expect("a report");
        let adapter = attach();

        let merged = adapter
            .ingest_peer(peer_id, &copy, &key, false)
            .expect("merge");
        assert_eq!(merged.outcome, IngestOutcome::Merged);
        save_owed();
        let point = merged.owed.expect("unsaved");
        assert!(matches!(last_heard(), keys_sync::MirrorHeld::UpTo(at) if at >= point));
        let again = adapter
            .ingest_peer(peer_id, &copy, &key, false)
            .expect("again");
        assert_eq!(again.owed, None, "the file holds it");

        std::fs::write(&vault, &theirs).expect("their file lands");
        save_owed();
        assert_eq!(
            std::fs::read(&vault).expect("read"),
            theirs,
            "left as it is"
        );
        let clean = |e: &Engine| !e.persistence_state().expect("state").is_dirty;
        assert!(clean(&engine), "nothing is owed for it");
        assert_eq!(last_heard(), keys_sync::MirrorHeld::Short);
        heard.lock().expect("lock").clear();
        let adapter = attach();
        assert_eq!(last_heard(), keys_sync::MirrorHeld::Short, "attached since");

        let again = adapter
            .ingest_peer(peer_id, &copy, &key, false)
            .expect("again");
        assert_eq!(again.outcome, IngestOutcome::NoChange);
        let point = again.owed.expect("the file may lack it");
        runtime
            .block_on(engine.save_to_kdbx(path.clone(), PASSWORD.to_owned(), None))
            .expect("save over it");
        assert!(matches!(last_heard(), keys_sync::MirrorHeld::UpTo(at) if at >= point));
        let again = adapter
            .ingest_peer(peer_id, &copy, &key, false)
            .expect("again");
        assert_eq!(again.owed, None, "the file holds it again");
    }

    /// The copy last merged from a peer is known on sight, whatever key comes
    /// with it, unless the core asks that it open: then only the vault's own
    /// key will do.
    #[test]
    fn a_known_copy_must_open_only_when_the_core_asks() {
        let key = |password: &str| VaultKey {
            password: password.as_bytes().to_vec().into(),
            keyfile: None,
        };
        let peer_id = DeviceId([7; 32]);
        let runtime = tokio::runtime::Runtime::new().expect("runtime");
        let dir = tempfile::tempdir().expect("tempdir");
        let vault = dir.path().join("vault.kdbx");
        let copy = dir.path().join("copy.kdbx");
        let mut first =
            Kdbx::create_empty_v4(&CompositeKey::from_password(PASSWORD.as_bytes()), "test")
                .expect("create");
        let root = first.vault().root.id;
        let id = first.add_entry(root, NewEntry::new("before")).expect("add");
        std::fs::write(&vault, first.save_to_bytes().expect("bytes")).expect("write");
        std::fs::write(&copy, renamed(&vault, id, "the peer's")).expect("write copy");
        let engine = Engine::open(
            dir.path().join("keys.db").to_string_lossy().into_owned(),
            Arc::new(FixedKeys),
            Arc::new(FixedKeys),
            None,
        )
        .expect("open engine");
        let path = vault.to_string_lossy().into_owned();
        runtime
            .block_on(engine.sync_with_disk(path, PASSWORD.to_owned(), None, None, None))
            .expect("first sync");
        let adapter = SyncVaultEngine::new(engine, vault, runtime.handle().clone());
        let ingest = |password: &str, must_open| {
            adapter
                .ingest_peer(peer_id, &copy, &key(password), must_open)
                .map(|ingested| ingested.outcome)
        };

        assert_eq!(ingest(PASSWORD, false), Ok(IngestOutcome::Merged));
        assert_eq!(ingest("another", false), Ok(IngestOutcome::NoChange));
        assert_eq!(ingest("another", true), Err(IngestError::VaultKeyRefused));
        assert_eq!(ingest(PASSWORD, true), Ok(IngestOutcome::NoChange));
    }

    /// The save an adoption ends with writes its temporary file where the
    /// caller said, never beside the vault instead: told of a folder that
    /// isn't there it fails and leaves the vault file as it was.
    #[test]
    fn an_adoption_saves_through_the_folder_it_is_given() {
        let runtime = tokio::runtime::Runtime::new().expect("runtime");
        let dir = tempfile::tempdir().expect("tempdir");
        let vault = dir.path().join("vault.kdbx");
        let copy = dir.path().join("copy.kdbx");
        let composite = CompositeKey::from_password(PASSWORD.as_bytes());
        let mut kdbx = Kdbx::create_empty_v4(&composite, "test").expect("create");
        std::fs::write(&vault, kdbx.save_to_bytes().expect("bytes")).expect("write vault");

        let root = kdbx.vault().root.id;
        kdbx.add_entry(root, NewEntry::new("from-peer"))
            .expect("add entry");
        let mut params = kdbx.outer_header().decode_kdf_params().expect("params");
        let KdfParams::Argon2 { iterations, .. } = &mut params else {
            panic!("a new vault is Argon2");
        };
        *iterations += 1;
        kdbx.rekey_with_kdf(&composite, &params).expect("re-key");
        std::fs::write(&copy, kdbx.save_to_bytes().expect("bytes")).expect("write copy");

        let engine = Engine::open(
            dir.path().join("keys.db").to_string_lossy().into_owned(),
            Arc::new(FixedKeys),
            Arc::new(FixedKeys),
            None,
        )
        .expect("open engine");
        runtime
            .block_on(engine.sync_with_disk(
                vault.to_string_lossy().into_owned(),
                PASSWORD.to_owned(),
                None,
                None,
                None,
            ))
            .expect("first sync");
        let adapter = SyncVaultEngine::new(engine, vault.clone(), runtime.handle().clone());
        let change = classify(
            &cost_of_file(&copy).expect("copy's settings"),
            &adapter.vault_cost().expect("vault's settings"),
        );
        let key = VaultKey {
            password: PASSWORD.as_bytes().to_vec().into(),
            keyfile: None,
        };
        let adopt = |temp: &Path| {
            adapter.adopt_peer_kdf(
                DeviceId([7; 32]),
                &copy,
                change.cost,
                &change.bounds,
                &key,
                &vault,
                Some(temp),
            )
        };

        let before = std::fs::read(&vault).expect("read vault");
        assert_eq!(
            adopt(&dir.path().join("missing")),
            Err(IngestError::Failed(failure::ENGINE))
        );
        assert_eq!(std::fs::read(&vault).expect("read vault"), before);

        let temp = dir.path().join("save-temp");
        std::fs::create_dir(&temp).expect("temp folder");
        // The failed save left the merge in the mirror, so whether this one
        // counts as a change is beside the point: the file must be written.
        adopt(&temp).expect("adopt through a folder that exists");
        assert_eq!(
            cost_of_file(&vault).expect("vault's settings"),
            cost_of_file(&copy).expect("copy's settings")
        );
    }
}
