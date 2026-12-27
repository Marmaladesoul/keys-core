//! [`Engine`] — uniffi-facing wrapper around [`keys_engine::Engine`].
//!
//! Wraps the engine in a [`Mutex`] for FFI-side `&self`/`Send`/`Sync`
//! satisfaction (the engine itself takes `&self` for reads and `&mut
//! self` for mutations; the mutex serialises both). Reads land sync;
//! the slow ops (`ingest_from_kdbx`, `save_to_kdbx`,
//! `reconcile_with_disk_park_conflicts`, `apply_conflict_resolution`)
//! are `async` and dispatched onto a tokio multi-thread runtime.
//!
//! ## What's exposed
//!
//! Mirrors every public `Engine::*` method except the test-only /
//! `#[doc(hidden)]` ones. KDBX-handle-bearing methods
//! (`ingest_from_kdbx`, `save_to_kdbx`,
//! `reconcile_with_disk_park_conflicts`) take a
//! `kdbx_path: String` + `password: String` and open the kdbx in-method
//! — there's no FFI-side `Kdbx` Object to pass through (one could be
//! added later if call sites need to amortise the open cost; for now
//! each slow op opens fresh).
//!
//! ## What's deliberately NOT exposed
//!
//! - `Engine::project_to_vault` — needs the keepass-core `Vault` type
//!   on the wire, which we don't model at the FFI.
//! - `Engine::set_reconcile_trigger` / `clear_reconcile_trigger` —
//!   ReconcileTrigger is a Rust-only trait used by the file-watcher
//!   path; frontends drive reconcile directly via the async method.
//! - `Engine::consume_self_write_signature` — internal to the
//!   file-watcher path.
//! - `Engine::fingerprint` / `Engine::strength` — pure helpers that
//!   the FFI hasn't needed yet; trivial to add if a frontend asks.
//! - `Engine::last_self_write` — internal to the file-watcher
//!   self-write suppression.
//! - The `#[doc(hidden)]` test accessors.

// uniffi-exported methods take owned `String` even when they only borrow
// — matches the existing Vault pattern.
#![allow(clippy::needless_pass_by_value)]
// Every method holds `inner.lock().expect(..)`. Documenting the same
// structurally-impossible mutex-poisoning panic on every method would
// be more noise than signal — same posture as `vault.rs`.
#![allow(clippy::missing_panics_doc)]
// All methods return `Result<_, EngineError>` and the per-variant
// errors are documented on the enum itself; repeating them per
// method would be noise.
#![allow(clippy::missing_errors_doc)]
// Doc comments name FFI-side wire types (`SQLite`, `Kdbx`, etc.)
// freely; backticking each instance would be noise.
#![allow(clippy::doc_markdown)]

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use keepass_core::CompositeKey;
use keys_engine as eng;
use keys_engine::KdfCost;
use secrecy::{ExposeSecret, SecretString};
use zeroize::Zeroizing;

use crate::db_key_provider::{BridgeDbKeyProvider, VaultDbKeyProvider};
use crate::engine_error::EngineError;
use crate::engine_file_watcher::{self, VaultFileWatcher};
use crate::engine_observer::{BridgeObserver, VaultDataChangeObserver};
use crate::engine_portable::EnginePortableEntry;
use crate::engine_types::{
    AttachmentBlobStats, AttachmentEdits, ConflictPayloadFfi, CreatedEntry, EngineDatabaseMetadata,
    EngineEntrySummary, EntryFull, EntrySave, EntryUpdate, GroupDiscardPlan, GroupNode,
    GroupRestore, GroupUpdate, HistoricEntry, IconRef, KdbxStateSignatureFfi, KeyToKeep,
    NewEntryFields, NewGroupFields, Page, ParkConflictsResultFfi, PermanentDelete,
    PersistenceStateFfi, Predicate, RecycleBinFilter, SaveOutcome, SearchScope, SmartFolder,
    StoredAttachment, SyncWithDiskFfi, TagUsageCount, VaultState, parse_uuid,
};
use crate::kdf::{KdfSettings, KdfSummary};
use crate::keyfile::KeyfileBytes;
use crate::merge::{
    AttachmentDeltaFfi, AttachmentDeltaKindFfi, DeleteEditConflictFfi, EntryConflictFfi,
    FieldDeltaFfi, FieldDeltaKindFfi, IconDeltaFfi, ResolutionFfi, SettledPartFfi,
    resolution_ffi_to_km,
};
use crate::protector::{BridgeProtector, VaultFieldProtector};
use crate::save_owed::KeyFactors;

/// FFI handle to a [`keys_engine::Engine`]. See module docs.
#[derive(uniffi::Object)]
pub struct Engine {
    pub(crate) inner: Mutex<Option<eng::Engine>>,
}

impl std::fmt::Debug for Engine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let open = self.inner.lock().expect("Engine mutex poisoned").is_some();
        f.debug_struct("Engine")
            .field("open", &open)
            .finish_non_exhaustive()
    }
}

#[uniffi::export(async_runtime = "tokio")]
impl Engine {
    /// Open (or create) the SQLCipher-encrypted SQLite database at `path`.
    ///
    /// `key_provider` is asked once for the 32-byte raw key.
    /// `field_protector` supplies session keys for AES-GCM (un)wrap of
    /// protected fields. `file_watcher`, when supplied, is registered
    /// for external-change events.
    ///
    /// # Errors
    ///
    /// - [`EngineError::KeyProvider`] if the provider can't materialise
    ///   a key.
    /// - [`EngineError::WrongKey`] if the supplied key doesn't decrypt
    ///   an existing database.
    /// - [`EngineError::Internal`] for any other engine open failure.
    #[uniffi::constructor]
    pub fn open(
        path: String,
        key_provider: Arc<dyn VaultDbKeyProvider>,
        field_protector: Arc<dyn VaultFieldProtector>,
        file_watcher: Option<Arc<dyn VaultFileWatcher>>,
    ) -> Result<Arc<Self>, EngineError> {
        Self::open_inner(path, key_provider, field_protector, file_watcher, None)
    }

    /// Like [`Engine::open`] but pins the engine's clock to a fixed
    /// instant (`clock_ms`, epoch-milliseconds). Every local mutation
    /// through this handle then stamps that exact time on
    /// `modified_at` / `location_changed_at` / tombstones, making the
    /// timestamps that drive sync LWW reconciliation deterministic.
    ///
    /// **Test / fuzz scaffolding only.** Production clients use
    /// [`Engine::open`] (system clock). The keyhole driver exposes this
    /// via its `--at` flag so scenarios can force a same-second tie or
    /// pin an exact LWW winner without `sleep`ing between processes.
    ///
    /// # Errors
    ///
    /// - [`EngineError::Internal`] if `clock_ms` is not a representable
    ///   UTC instant.
    /// - Otherwise as [`Engine::open`].
    #[uniffi::constructor]
    pub fn open_with_fixed_clock(
        path: String,
        key_provider: Arc<dyn VaultDbKeyProvider>,
        field_protector: Arc<dyn VaultFieldProtector>,
        file_watcher: Option<Arc<dyn VaultFileWatcher>>,
        clock_ms: i64,
    ) -> Result<Arc<Self>, EngineError> {
        Self::open_inner(
            path,
            key_provider,
            field_protector,
            file_watcher,
            Some((clock_ms, None)),
        )
    }

    /// Like [`Engine::open_with_fixed_clock`] but *also* makes entity
    /// ids deterministic: new entries / groups draw from a
    /// [`SeededUuids`](keys_engine::uuid_source::SeededUuids) rooted at
    /// `uuid_seed` instead of random v4. With the clock pinned and ids
    /// seeded, a run is byte-reproducible — the keyhole fuzzer uses this
    /// (distinct `uuid_seed` per device) so a failing run replays
    /// instead of merely preserving its artefacts.
    ///
    /// **Test / fuzz scaffolding only.** Production uses [`Engine::open`].
    ///
    /// # Errors
    ///
    /// - [`EngineError::Internal`] if `clock_ms` is not a representable
    ///   UTC instant.
    /// - Otherwise as [`Engine::open`].
    #[uniffi::constructor]
    pub fn open_deterministic(
        path: String,
        key_provider: Arc<dyn VaultDbKeyProvider>,
        field_protector: Arc<dyn VaultFieldProtector>,
        file_watcher: Option<Arc<dyn VaultFileWatcher>>,
        clock_ms: i64,
        uuid_seed: u64,
    ) -> Result<Arc<Self>, EngineError> {
        Self::open_inner(
            path,
            key_provider,
            field_protector,
            file_watcher,
            Some((clock_ms, Some(uuid_seed))),
        )
    }

    /// Close the engine; subsequent method calls return
    /// [`EngineError::NotFound`] (`entity = "engine"`). Idempotent.
    ///
    /// This doesn't save. What the mirror still owes the vault file stays in
    /// the mirror for the next open to write, so a client that deletes its
    /// mirror afterwards loses it. [`Self::save_owed_and_close`] saves first
    /// and closes only once nothing is owed.
    ///
    /// # Errors
    ///
    /// Returns [`EngineError::Internal`] if the underlying SQLite
    /// connection can't be finalised cleanly. The handle is dropped
    /// regardless.
    pub fn close(&self) -> Result<(), EngineError> {
        if let Some(eng) = self.inner.lock().expect("Engine mutex poisoned").take() {
            eng.close()?;
        }
        Ok(())
    }

    /// Current lifecycle/health state.
    pub fn state(&self) -> Result<VaultState, EngineError> {
        self.with_engine(|e| Ok(e.state().into()))
    }

    /// The `(mtime, size)` signature of the KDBX file whose contents the
    /// engine's SQLite mirror currently corresponds to, or `None` if
    /// no ingest / save has happened yet on this database.
    ///
    /// Recorded automatically after a successful `ingest_from_kdbx` or
    /// `save_to_kdbx` call. Persisted in the SQLite settings table so
    /// the value survives engine close + reopen.
    ///
    /// Frontends use this on unlock to skip re-ingest when the on-disk
    /// KDBX hasn't changed since the last sync (`stat` the file, build
    /// the same `(mtime_ms, byte_count)`, compare). Swift: take
    /// `FileManager.attributesOfItem(atPath:)`'s `.modificationDate`
    /// (`* 1000` for ms) and `.fileSizeKey`.
    pub fn kdbx_state_signature(&self) -> Result<Option<KdbxStateSignatureFfi>, EngineError> {
        self.with_engine(|e| Ok(e.kdbx_state_signature()?.map(Into::into)))
    }

    /// The persistence watermark pair — "does the KDBX still owe a
    /// write?". Dirty means the SQLite mirror holds content the KDBX
    /// file has not been handed yet; a save orchestrator should flush
    /// (debounced, plus on lifecycle edges like lock/quit). Computed
    /// engine-side so no client re-derives the comparison; survives
    /// close + reopen, so a frontend that crashed between a mutation
    /// and its save sees `is_dirty == true` on the next open and can
    /// flush immediately. See
    /// [`keys_engine::Engine::persistence_state`].
    pub fn persistence_state(&self) -> Result<PersistenceStateFfi, EngineError> {
        self.with_engine(|e| Ok(e.persistence_state()?.into()))
    }

    /// Refuses with [`EngineError::MirrorNeedsRebuild`] if the vault's
    /// mirror was built before it kept every facet of the vault file. Every
    /// save, write-back and sync attach makes the same check; call it as
    /// the vault opens too, so the rebuild happens before any edit that no
    /// save could write. See
    /// [`keys_engine::Engine::ensure_facets_captured`].
    pub fn ensure_facets_captured(&self) -> Result<(), EngineError> {
        self.with_engine(|e| Ok(e.ensure_facets_captured()?))
    }

    /// Hex-encoded SHA-256 digest of the vault's user-visible content
    /// (fields, locations, icons, group tree and expiry, recycle-bin state —
    /// history, other timestamps and tombstones excluded). Equal digests ⇔
    /// converged replicas, for digests produced by the same build;
    /// never persist the value. See
    /// [`keys_engine::Engine::content_digest`] and the scope contract
    /// in `keepass_merge::digest`. Driving consumer is keyhole's
    /// sync-convergence assertions.
    ///
    /// **Treat the value as secret-adjacent.** Its preimage includes
    /// plaintext field values with no salt or KDF, so a leaked digest
    /// is an offline guessing oracle against a vault whose other
    /// contents are known. Compare in memory; never log it, write it
    /// to disk, or send it off-device.
    ///
    /// Walks the whole mirror (including unwrapping protected fields),
    /// so it is not free on large vaults — a test/diagnostics surface,
    /// not a per-frame one.
    pub fn content_digest(&self) -> Result<String, EngineError> {
        self.with_engine(|e| Ok(hex_encode(e.content_digest()?)))
    }

    // ────────────────────────────────────────────────────────────────────
    // Observers
    // ────────────────────────────────────────────────────────────────────

    /// Install the data-change observer. Replaces any prior observer.
    pub fn set_observer(
        &self,
        observer: Arc<dyn VaultDataChangeObserver>,
    ) -> Result<(), EngineError> {
        self.with_engine_mut(|e| {
            e.set_observer(Arc::new(BridgeObserver { inner: observer }));
            Ok(())
        })
    }

    /// Remove any installed data-change observer.
    pub fn clear_observer(&self) -> Result<(), EngineError> {
        self.with_engine_mut(|e| {
            e.clear_observer();
            Ok(())
        })
    }

    // ────────────────────────────────────────────────────────────────────
    // Reads
    // ────────────────────────────────────────────────────────────────────

    pub fn list_entries(
        &self,
        group_uuid: Option<String>,
        page: Page,
    ) -> Result<Vec<EngineEntrySummary>, EngineError> {
        let group = group_uuid
            .as_deref()
            .map(|s| parse_uuid(s, "group"))
            .transpose()?;
        self.with_engine(|e| {
            Ok(e.list_entries(group, page.into())?
                .into_iter()
                .map(Into::into)
                .collect())
        })
    }

    pub fn entry(&self, uuid: String) -> Result<Option<EntryFull>, EngineError> {
        let u = parse_uuid(&uuid, "entry")?;
        self.with_engine(|e| Ok(e.entry(u)?.map(Into::into)))
    }

    pub fn entry_count(&self, group_uuid: Option<String>) -> Result<u64, EngineError> {
        let group = group_uuid
            .as_deref()
            .map(|s| parse_uuid(s, "group"))
            .transpose()?;
        self.with_engine(|e| Ok(e.entry_count(group)?))
    }

    /// Count of entries outside the recycle bin — the "live" entry count
    /// a client shows on a vault tile / "All Items", computed with a
    /// single query and no entry hydration. Bin-subtree membership is
    /// excluded only while the bin is enabled; see
    /// `keys_engine`'s `entry_count_excluding_recycle_bin`.
    pub fn entry_count_excluding_recycle_bin(&self) -> Result<u64, EngineError> {
        self.with_engine(|e| Ok(e.entry_count_excluding_recycle_bin()?))
    }

    pub fn group_tree(&self) -> Result<Vec<GroupNode>, EngineError> {
        self.with_engine(|e| Ok(e.group_tree()?.into_iter().map(Into::into).collect()))
    }

    /// Return the parent group's UUID for `child_uuid` as a string, or
    /// `None` if `child_uuid` is the root group.
    ///
    /// Mirrors the legacy `Vault::group_parent_uuid(childUuid:)` shape
    /// so Swift call sites migrating off the in-memory `Vault` swap
    /// the receiver and otherwise leave the call unchanged.
    pub fn group_parent_uuid(&self, child_uuid: String) -> Result<Option<String>, EngineError> {
        let u = parse_uuid(&child_uuid, "group")?;
        self.with_engine(|e| Ok(e.group_parent_uuid(u)?.map(|p| p.to_string())))
    }

    /// `true` if `group_uuid` is at any depth inside the subtree
    /// rooted at `ancestor_uuid`. Not inclusive — a group is not its
    /// own descendant.
    pub fn is_descendant_of(
        &self,
        group_uuid: String,
        ancestor_uuid: String,
    ) -> Result<bool, EngineError> {
        let g = parse_uuid(&group_uuid, "group")?;
        let a = parse_uuid(&ancestor_uuid, "group")?;
        self.with_engine(|e| Ok(e.is_descendant_of(g, a)?))
    }

    /// Every group UUID in the subtree rooted at `root_uuid`, **root
    /// included** — the inclusive, whole-subtree counterpart to
    /// `is_descendant_of`. UUIDs are engine-canonical (lowercase) and
    /// ordered.
    ///
    /// Membership follows live group ancestry, so a group recycled into
    /// the bin is reported at once, without waiting on the per-entry
    /// `is_recycled` flag. `NotFound` (`entity = "group"`) if the root
    /// doesn't exist — a caller scanning multiple vaults can treat that
    /// as "not in this vault".
    pub fn group_uuids_in_subtree(&self, root_uuid: String) -> Result<Vec<String>, EngineError> {
        let root = parse_uuid(&root_uuid, "group")?;
        self.with_engine(|e| {
            Ok(e.group_uuids_in_subtree(root)?
                .into_iter()
                .map(|u| u.to_string())
                .collect())
        })
    }

    /// Every entry UUID anywhere in the subtree rooted at `root_uuid`
    /// (root group included), engine-canonical and ordered.
    ///
    /// Ancestry-derived like `group_uuids_in_subtree`, so entries buried
    /// in a freshly-recycled subgroup are included immediately. `NotFound`
    /// (`entity = "group"`) if the root doesn't exist.
    pub fn entry_uuids_in_subtree(&self, root_uuid: String) -> Result<Vec<String>, EngineError> {
        let root = parse_uuid(&root_uuid, "group")?;
        self.with_engine(|e| {
            Ok(e.entry_uuids_in_subtree(root)?
                .into_iter()
                .map(|u| u.to_string())
                .collect())
        })
    }

    pub fn list_tags(&self) -> Result<Vec<String>, EngineError> {
        self.with_engine(|e| Ok(e.list_tags()?))
    }

    /// See [`keys_engine::Engine::attachment_blob_stats`].
    pub fn attachment_blob_stats(&self) -> Result<AttachmentBlobStats, EngineError> {
        self.with_engine(|e| {
            let (count, bytes) = e.attachment_blob_stats()?;
            Ok(AttachmentBlobStats { count, bytes })
        })
    }

    /// See [`keys_engine::Engine::largest_attachments`].
    pub fn largest_attachments(&self, limit: u32) -> Result<Vec<StoredAttachment>, EngineError> {
        self.with_engine(|e| {
            Ok(e.largest_attachments(limit)?
                .into_iter()
                .map(StoredAttachment::from)
                .collect())
        })
    }

    /// See [`keys_engine::Engine::tag_usage_counts`].
    pub fn tag_usage_counts(&self) -> Result<Vec<TagUsageCount>, EngineError> {
        self.with_engine(|e| {
            Ok(e.tag_usage_counts()?
                .into_iter()
                .map(|(name, count)| TagUsageCount { name, count })
                .collect())
        })
    }

    // ── Meta surface ───────────────────────────────────────────────────

    /// See [`keys_engine::Engine::recycle_bin_uuid`].
    pub fn recycle_bin_uuid(&self) -> Result<Option<String>, EngineError> {
        self.with_engine(|e| Ok(e.recycle_bin_uuid()?))
    }

    /// See [`keys_engine::Engine::recycle_bin_enabled`].
    pub fn recycle_bin_enabled(&self) -> Result<bool, EngineError> {
        self.with_engine(|e| Ok(e.recycle_bin_enabled()?))
    }

    /// See [`keys_engine::Engine::recycling_keeps_entries`]. Ask this, not
    /// `recycle_bin_enabled`, before promising a delete is recoverable or
    /// permanent: a designated bin is used even with the setting off.
    pub fn recycling_keeps_entries(&self) -> Result<bool, EngineError> {
        self.with_engine(|e| Ok(e.recycling_keeps_entries()?))
    }

    /// See [`keys_engine::Engine::history_max_items`].
    pub fn history_max_items(&self) -> Result<i32, EngineError> {
        self.with_engine(|e| Ok(e.history_max_items()?))
    }

    /// See [`keys_engine::Engine::database_metadata`]. Backs the
    /// Keys-Mac `DatabaseEditorView` properties pane (generator,
    /// cipher, KDF, attachment-pool stats) — final retirement of
    /// `DatabaseDocument.ffiVault` in Phase 6.17-I-3d.
    pub fn database_metadata(&self) -> Result<EngineDatabaseMetadata, EngineError> {
        self.with_engine(|e| Ok(e.database_metadata()?.into()))
    }

    /// See [`keys_engine::Engine::is_test_vault`]. Clients that must only
    /// ever open throwaway fixtures gate on this after the unlock. A mirror's
    /// kind is fixed: mark a vault's *file* with
    /// [`crate::mark_test_vault_file`], then re-add it.
    pub fn is_test_vault(&self) -> Result<bool, EngineError> {
        self.with_engine(|e| Ok(e.is_test_vault()?))
    }

    /// See [`keys_engine::Engine::history_max_size`].
    pub fn history_max_size(&self) -> Result<i64, EngineError> {
        self.with_engine(|e| Ok(e.history_max_size()?))
    }

    /// See [`keys_engine::Engine::set_recycle_bin`]. `group_uuid` is
    /// the canonical lowercase UUID string of the bin group, or `None`
    /// to clear the bin designation. A malformed `group_uuid` surfaces
    /// as [`EngineError::NotFound`] with `entity = "group"`, mirroring
    /// every other engine-FFI parse path.
    pub fn set_recycle_bin(
        &self,
        enabled: bool,
        group_uuid: Option<String>,
    ) -> Result<(), EngineError> {
        let parsed = match group_uuid {
            Some(s) => Some(parse_uuid(&s, "group")?),
            None => None,
        };
        self.with_engine_mut(|e| Ok(e.set_recycle_bin(enabled, parsed)?))
    }

    /// See [`keys_engine::Engine::ensure_recycle_bin`]. Call once when a
    /// vault is first added so an enabled-but-binless vault gets its bin
    /// group created up front. Replicas of a vault in the same state mint
    /// the same bin group, so devices that each add the vault before pairing
    /// end up with one bin. Idempotent; returns the bin uuid if one exists/was created.
    pub fn ensure_recycle_bin(&self) -> Result<Option<String>, EngineError> {
        self.with_engine_mut(|e| Ok(e.ensure_recycle_bin()?))
    }

    /// See [`keys_engine::Engine::empty_recycle_bin`].
    pub fn empty_recycle_bin(&self) -> Result<(), EngineError> {
        self.with_engine_mut(|e| Ok(e.empty_recycle_bin()?))
    }

    /// See [`keys_engine::Engine::set_history_max_items`].
    pub fn set_history_max_items(&self, max: i32) -> Result<(), EngineError> {
        self.with_engine_mut(|e| Ok(e.set_history_max_items(max)?))
    }

    /// See [`keys_engine::Engine::set_history_max_size`].
    pub fn set_history_max_size(&self, max: i64) -> Result<(), EngineError> {
        self.with_engine_mut(|e| Ok(e.set_history_max_size(max)?))
    }

    /// See [`keys_engine::Engine::add_custom_icon`]. Returns the icon's
    /// UUID as a string (fresh on insert, the existing one on a
    /// SHA-256 dedup hit).
    pub fn add_custom_icon(&self, png_bytes: Vec<u8>) -> Result<String, EngineError> {
        self.with_engine_mut(|e| Ok(e.add_custom_icon(&png_bytes)?))
    }

    /// See [`keys_engine::Engine::clear_entry_custom_icon`]. Nulls the
    /// entry's `icon_custom_uuid` column; the blob in `meta_custom_icon`
    /// is left in place.
    pub fn clear_entry_custom_icon(&self, entry_uuid: String) -> Result<(), EngineError> {
        let u = parse_uuid(&entry_uuid, "entry")?;
        self.with_engine_mut(|e| Ok(e.clear_entry_custom_icon(u)?))
    }

    /// See [`keys_engine::Engine::link_entry_custom_icon`]. Sets the
    /// entry's custom icon to a fetched favicon WITHOUT archiving a
    /// history snapshot or bumping `modified_at` — a favicon is cosmetic
    /// enrichment, not a user edit. The user-driven icon picker uses
    /// `update_entry` (which archives + bumps) instead.
    pub fn link_entry_custom_icon(
        &self,
        entry_uuid: String,
        icon_uuid: String,
    ) -> Result<(), EngineError> {
        let entry = parse_uuid(&entry_uuid, "entry")?;
        let icon = parse_uuid(&icon_uuid, "custom_icon")?;
        self.with_engine_mut(|e| Ok(e.link_entry_custom_icon(entry, icon)?))
    }

    /// See [`keys_engine::Engine::touch_entry`]. Bumps the entry's
    /// `last_used_at` to now without touching `modified_at`; emits the
    /// quiet `ChangeEvent::EntryTouched` event so listeners can avoid
    /// re-rendering full entry detail.
    pub fn touch_entry(&self, entry_uuid: String) -> Result<(), EngineError> {
        let u = parse_uuid(&entry_uuid, "entry")?;
        self.with_engine_mut(|e| Ok(e.touch_entry(u)?))
    }

    /// See [`keys_engine::Engine::clear_entry_last_access`]. Sets the
    /// entry's `last_used_at` back to NULL; emits
    /// `ChangeEvent::EntriesUpdated` (this is a user-driven explicit
    /// clear from the entry detail editor).
    pub fn clear_entry_last_access(&self, entry_uuid: String) -> Result<(), EngineError> {
        let u = parse_uuid(&entry_uuid, "entry")?;
        self.with_engine_mut(|e| Ok(e.clear_entry_last_access(u)?))
    }

    /// See [`keys_engine::Engine::custom_icon_bytes`]. Returns `None`
    /// if no icon with that UUID is in the pool.
    pub fn custom_icon_bytes(&self, uuid: String) -> Result<Option<Vec<u8>>, EngineError> {
        let u = parse_uuid(&uuid, "custom_icon")?;
        self.with_engine(|e| Ok(e.custom_icon_bytes(u)?))
    }

    /// See [`keys_engine::Engine::search`]. `bin` decides how the
    /// recycle bin participates — an explicit caller choice, never an
    /// implicit policy: `ExcludeRecycled` for a search box over live
    /// entries, `RecycledOnly` for a "Deleted items" view searching
    /// inside the bin, `IncludeRecycled` for no filtering.
    pub fn search(
        &self,
        query: String,
        scope: SearchScope,
        bin: RecycleBinFilter,
        page: Page,
    ) -> Result<Vec<EngineEntrySummary>, EngineError> {
        self.with_engine(|e| {
            Ok(e.search(&query, scope.into(), bin.into(), page.into())?
                .into_iter()
                .map(Into::into)
                .collect())
        })
    }

    /// See [`keys_engine::Engine::search_by_service`].
    ///
    /// The identifier's scheme is part of the contract. A web page or a
    /// web-associated app passes its URL or bare host (`http`, `https`
    /// or no scheme), and is offered only entries saved under web URLs.
    /// A native app passes its own scheme: an Android app passes
    /// `androidapp://<package>` (`androidapp://com.example.app`), which
    /// finds entries saved under exactly that URL's scheme and host. A
    /// bare package name is read as a web host and finds no app entry,
    /// so a web site whose name spells a package is never offered that
    /// app's credentials.
    pub fn search_by_service(
        &self,
        identifier: String,
        limit: u64,
    ) -> Result<Vec<EngineEntrySummary>, EngineError> {
        let limit_usize = usize::try_from(limit).unwrap_or(usize::MAX);
        self.with_engine(|e| {
            Ok(e.search_by_service(&identifier, limit_usize)?
                .into_iter()
                .map(Into::into)
                .collect())
        })
    }

    // ── Smart folders ──────────────────────────────────────────────────

    pub fn list_smart_folders(&self) -> Result<Vec<SmartFolder>, EngineError> {
        self.with_engine(|e| {
            Ok(e.list_smart_folders()?
                .into_iter()
                .map(Into::into)
                .collect())
        })
    }

    pub fn smart_folder(&self, id: i64) -> Result<Option<SmartFolder>, EngineError> {
        self.with_engine(|e| Ok(e.smart_folder(id)?.map(Into::into)))
    }

    pub fn smart_folder_entries(
        &self,
        folder_id: i64,
        page: Page,
    ) -> Result<Vec<EngineEntrySummary>, EngineError> {
        self.with_engine(|e| {
            Ok(e.smart_folder_entries(folder_id, page.into())?
                .into_iter()
                .map(Into::into)
                .collect())
        })
    }

    pub fn smart_folder_count(&self, folder_id: i64) -> Result<u64, EngineError> {
        self.with_engine(|e| Ok(e.smart_folder_count(folder_id)?))
    }

    pub fn entries_matching(
        &self,
        predicate: Predicate,
        page: Page,
    ) -> Result<Vec<EngineEntrySummary>, EngineError> {
        let pred: eng::Predicate = predicate.try_into()?;
        self.with_engine(|e| {
            Ok(e.entries_matching(&pred, page.into())?
                .into_iter()
                .map(Into::into)
                .collect())
        })
    }

    pub fn count_matching(&self, predicate: Predicate) -> Result<u64, EngineError> {
        let pred: eng::Predicate = predicate.try_into()?;
        self.with_engine(|e| Ok(e.count_matching(&pred)?))
    }

    pub fn create_smart_folder(
        &self,
        name: String,
        predicate: Predicate,
    ) -> Result<i64, EngineError> {
        let pred: eng::Predicate = predicate.try_into()?;
        self.with_engine_mut(|e| Ok(e.create_smart_folder(&name, &pred)?))
    }

    pub fn update_smart_folder(
        &self,
        id: i64,
        name: String,
        predicate: Predicate,
    ) -> Result<(), EngineError> {
        let pred: eng::Predicate = predicate.try_into()?;
        self.with_engine_mut(|e| Ok(e.update_smart_folder(id, &name, &pred)?))
    }

    pub fn delete_smart_folder(&self, id: i64) -> Result<(), EngineError> {
        self.with_engine_mut(|e| Ok(e.delete_smart_folder(id)?))
    }

    // ── Reveal ─────────────────────────────────────────────────────────

    /// Reveal the canonical Password slot. Plaintext crosses as a
    /// `String` — the caller is responsible for clearing copies
    /// aggressively (uniffi can't preserve zeroize-on-drop into
    /// Swift/Kotlin strings).
    pub fn reveal_password(&self, uuid: String) -> Result<String, EngineError> {
        let u = parse_uuid(&uuid, "entry")?;
        self.with_engine(|e| Ok(e.reveal_password(u)?.expose_secret().to_owned()))
    }

    /// Reveal a custom field's plaintext. See [`Self::reveal_password`]
    /// for the lifetime caveat.
    pub fn reveal_custom_field(
        &self,
        uuid: String,
        field_name: String,
    ) -> Result<String, EngineError> {
        let u = parse_uuid(&uuid, "entry")?;
        self.with_engine(|e| {
            Ok(e.reveal_custom_field(u, &field_name)?
                .expose_secret()
                .to_owned())
        })
    }

    /// Read the value of a non-protected custom field. Counterpart to
    /// [`Self::reveal_custom_field`] for fields stored in plaintext in
    /// `entry_custom_field`. Returns `None` when no row matches
    /// `(uuid, field_name)` — either the field is protected (use
    /// `reveal_custom_field` instead) or doesn't exist.
    pub fn non_protected_custom_field(
        &self,
        uuid: String,
        field_name: String,
    ) -> Result<Option<String>, EngineError> {
        let u = parse_uuid(&uuid, "entry")?;
        self.with_engine(|e| Ok(e.non_protected_custom_field(u, &field_name)?))
    }

    /// Reveal a field on a historical snapshot, named by its
    /// [`HistoricEntry::id`].
    pub fn reveal_history_field(
        &self,
        uuid: String,
        version_id: String,
        field_name: String,
    ) -> Result<String, EngineError> {
        let u = parse_uuid(&uuid, "entry")?;
        self.with_engine(|e| {
            Ok(e.reveal_history_field(u, &version_id.into(), &field_name)?
                .expose_secret()
                .to_owned())
        })
    }

    /// Reveal a single field on the local side of a stashed conflict.
    ///
    /// Companion to [`Self::pending_conflict`] for the resolver UI's
    /// hover-reveal: the peek payload carries field-level diffs but
    /// redacts protected values; this method lets the frontend fetch
    /// cleartext for one field on the local side on demand. Plaintext
    /// crosses as a `String` — uniffi can't preserve zeroize-on-drop
    /// into Swift/Kotlin strings, so the caller is responsible for
    /// clearing copies aggressively (same caveat as
    /// [`Self::reveal_password`]).
    pub fn reveal_conflict_local_field(
        &self,
        conflict_id: i64,
        entry_uuid: String,
        field_name: String,
    ) -> Result<String, EngineError> {
        let u = parse_uuid(&entry_uuid, "entry")?;
        self.with_engine(|e| {
            Ok(e.reveal_conflict_local_field(conflict_id, u, &field_name)?
                .expose_secret()
                .to_owned())
        })
    }

    /// Reveal a single field on the remote side of a stashed conflict.
    ///
    /// Sibling of [`Self::reveal_conflict_local_field`]; reads from
    /// the remote-side vault in the stash. Same zeroize caveat applies.
    pub fn reveal_conflict_remote_field(
        &self,
        conflict_id: i64,
        entry_uuid: String,
        field_name: String,
    ) -> Result<String, EngineError> {
        let u = parse_uuid(&entry_uuid, "entry")?;
        self.with_engine(|e| {
            Ok(e.reveal_conflict_remote_field(conflict_id, u, &field_name)?
                .expose_secret()
                .to_owned())
        })
    }

    // ── History ────────────────────────────────────────────────────────

    pub fn history(&self, uuid: String) -> Result<Vec<HistoricEntry>, EngineError> {
        let u = parse_uuid(&uuid, "entry")?;
        self.with_engine(|e| Ok(e.history(u)?.into_iter().map(Into::into).collect()))
    }

    // ── Attachments ────────────────────────────────────────────────────

    /// Fetch the raw bytes of a named attachment on an entry.
    ///
    /// Sync — attachment blobs are small enough (KDBX stores them
    /// inline) that the underlying SQLite read is sub-millisecond.
    /// Returns the content-addressed blob bytes; clients hash + cache
    /// out-of-band if they need to.
    pub fn attachment_bytes(
        &self,
        uuid: String,
        attachment_name: String,
    ) -> Result<Vec<u8>, EngineError> {
        let u = parse_uuid(&uuid, "entry")?;
        self.with_engine(|e| Ok(e.attachment_bytes(u, &attachment_name)?))
    }

    /// Fetch the bytes of an attachment as it existed in a specific
    /// history snapshot of an entry. See
    /// [`keys_engine::Engine::history_attachment_bytes`] for the full
    /// resolution chain.
    pub fn history_attachment_bytes(
        &self,
        uuid: String,
        version_id: String,
        attachment_name: String,
    ) -> Result<Vec<u8>, EngineError> {
        let u = parse_uuid(&uuid, "entry")?;
        self.with_engine(|e| {
            Ok(e.history_attachment_bytes(u, &version_id.into(), &attachment_name)?)
        })
    }

    // ────────────────────────────────────────────────────────────────────
    // Mutations (sync — each is one transaction)
    // ────────────────────────────────────────────────────────────────────

    pub fn create_entry(
        &self,
        group_uuid: String,
        fields: NewEntryFields,
    ) -> Result<String, EngineError> {
        let g = parse_uuid(&group_uuid, "group")?;
        let f: eng::NewEntryFields = fields.try_into()?;
        self.with_engine_mut(|e| Ok(e.create_entry(g, f)?.to_string()))
    }

    /// Create an entry together with an initial set of attachments in ONE
    /// transaction — the entry and its files land together, or nothing
    /// does. Returns the new entry's uuid and revision. See
    /// [`keys_engine::Engine::create_entry_with_attachments`]. A new entry
    /// holds nothing to remove, so a non-empty `attachments.remove` is
    /// refused (`AttachmentNotFound`).
    pub fn create_entry_with_attachments(
        &self,
        group_uuid: String,
        fields: NewEntryFields,
        attachments: AttachmentEdits,
    ) -> Result<CreatedEntry, EngineError> {
        let g = parse_uuid(&group_uuid, "group")?;
        let f: eng::NewEntryFields = fields.try_into()?;
        let a: eng::AttachmentEdits = attachments.into();
        self.with_engine_mut(|e| Ok(e.create_entry_with_attachments(g, f, a)?.into()))
    }

    pub fn update_entry(&self, uuid: String, update: EntryUpdate) -> Result<(), EngineError> {
        let u = parse_uuid(&uuid, "entry")?;
        let upd: eng::EntryUpdate = update.try_into()?;
        self.with_engine_mut(|e| Ok(e.update_entry(u, upd)?))
    }

    /// See [`keys_engine::Engine::save_entry`]. Applies the full desired
    /// entry state in ONE transaction with AT MOST ONE history snapshot
    /// — the entry editor's single "Save" funnel, replacing the old
    /// sequence of per-field mutations that each archived their own
    /// snapshot. `custom_fields` is a replace-all set; `tags` is applied
    /// with set-semantics. A save that changes nothing is a no-op: no
    /// snapshot, no `modified_at` bump, and the vault owes no write.
    pub fn save_entry(&self, uuid: String, save: EntrySave) -> Result<(), EngineError> {
        let u = parse_uuid(&uuid, "entry")?;
        let s: eng::EntrySave = save.try_into()?;
        self.with_engine_mut(|e| Ok(e.save_entry(u, s)?))
    }

    /// See [`keys_engine::Engine::save_entry_with_attachments`]. Applies
    /// the full desired entry state AND a set of attachment deltas
    /// (`attachments.put` add-or-replace by name, `attachments.remove`
    /// unlink by name) in ONE transaction with AT MOST ONE history
    /// snapshot — the editor's single "Save" when it also touches files.
    /// Returns a [`SaveOutcome`]: the entry's resulting revision (pass it as
    /// the next save's `base_revision`; a no-op save returns the unchanged
    /// revision), plus `conflicts_unsettled`, which is `true` only when the
    /// save committed but the post-save conflict sweep could not finish. The
    /// save is durable in that case too; the sweep retries on the next
    /// reconcile pass.
    ///
    /// `save.base_revision` covers the entry's attachments too, so a file
    /// another device changed under the same name since the read is refused
    /// (`EntryChangedSinceRead`), not overwritten. A `remove` of a name the
    /// entry doesn't hold is refused (`AttachmentNotFound`); a name repeated
    /// in `put`, or in both `put` and `remove`, is refused
    /// (`ConflictingAttachmentEdit`). On any refusal nothing is written.
    ///
    /// After `EntryChangedSinceRead`, a "save mine anyway" must re-read the
    /// entry and re-plan the attachment deltas against it as it now is, not
    /// just resend the first attempt's `put`/`remove` with a new
    /// `base_revision`: if another device removed the same file meanwhile,
    /// the stale `remove` now names a name the entry doesn't hold and the
    /// retry is refused with `AttachmentNotFound`.
    pub fn save_entry_with_attachments(
        &self,
        uuid: String,
        save: EntrySave,
        attachments: AttachmentEdits,
    ) -> Result<SaveOutcome, EngineError> {
        let u = parse_uuid(&uuid, "entry")?;
        let s: eng::EntrySave = save.try_into()?;
        let a: eng::AttachmentEdits = attachments.into();
        self.with_engine_mut(|e| Ok(e.save_entry_with_attachments(u, s, a)?.into()))
    }

    /// The entry's current revision, to pass as `EntrySave.base_revision`.
    /// Read it *before* the state an editor shows (`entry`, the reveals):
    /// a change landing between the reads then gets the save refused,
    /// where the other order would let the save overwrite it.
    ///
    /// Any change to the entry's content moves it, whoever made it: the
    /// caller's own other mutations (`set_protected_field`, `attach_file`,
    /// `remove_attachment`, a history restore) and a favicon linked by
    /// `link_entry_custom_icon` included. Re-read it after any of those.
    pub fn entry_revision(&self, uuid: String) -> Result<Vec<u8>, EngineError> {
        let u = parse_uuid(&uuid, "entry")?;
        self.with_engine_mut(|e| Ok(e.entry_revision(u)?.0.to_vec()))
    }

    /// Move an entry to the Recycle Bin (nothing to do if it is there). When
    /// the vault has no bin and keeps none, the entry can only be deleted
    /// permanently: `permanent` says whether that may happen. Pass `Refuse`
    /// when `recycling_keeps_entries` said the bin would keep it, and on
    /// `WouldDeletePermanently` ask the user again. With `Allow` the entry
    /// still goes to a bin the vault has by now: the change event says which
    /// happened (`EntriesRecycled` or `EntriesDeleted`).
    pub fn recycle_entry(
        &self,
        uuid: String,
        permanent: PermanentDelete,
    ) -> Result<(), EngineError> {
        let u = parse_uuid(&uuid, "entry")?;
        self.with_engine_mut(|e| Ok(e.recycle_entry(u, permanent.into())?))
    }

    pub fn restore_entry(&self, uuid: String) -> Result<(), EngineError> {
        let u = parse_uuid(&uuid, "entry")?;
        self.with_engine_mut(|e| Ok(e.restore_entry(u)?))
    }

    pub fn delete_entry(&self, uuid: String) -> Result<(), EngineError> {
        let u = parse_uuid(&uuid, "entry")?;
        self.with_engine_mut(|e| Ok(e.delete_entry(u)?))
    }

    pub fn move_entry(&self, uuid: String, new_group_uuid: String) -> Result<(), EngineError> {
        let u = parse_uuid(&uuid, "entry")?;
        let g = parse_uuid(&new_group_uuid, "group")?;
        self.with_engine_mut(|e| Ok(e.move_entry(u, g)?))
    }

    pub fn set_protected_field(
        &self,
        uuid: String,
        field_name: String,
        plaintext: String,
    ) -> Result<(), EngineError> {
        let u = parse_uuid(&uuid, "entry")?;
        let pt = SecretString::from(plaintext);
        self.with_engine_mut(|e| Ok(e.set_protected_field(u, &field_name, pt)?))
    }

    pub fn set_non_protected_custom_field(
        &self,
        uuid: String,
        field_name: String,
        value: String,
    ) -> Result<(), EngineError> {
        let u = parse_uuid(&uuid, "entry")?;
        self.with_engine_mut(|e| Ok(e.set_non_protected_custom_field(u, &field_name, &value)?))
    }

    pub fn remove_custom_field(&self, uuid: String, field_name: String) -> Result<(), EngineError> {
        let u = parse_uuid(&uuid, "entry")?;
        self.with_engine_mut(|e| Ok(e.remove_custom_field(u, &field_name)?))
    }

    pub fn set_tags(&self, uuid: String, tags: Vec<String>) -> Result<(), EngineError> {
        let u = parse_uuid(&uuid, "entry")?;
        self.with_engine_mut(|e| Ok(e.set_tags(u, tags)?))
    }

    pub fn attach_file(
        &self,
        uuid: String,
        name: String,
        bytes: Vec<u8>,
    ) -> Result<(), EngineError> {
        let u = parse_uuid(&uuid, "entry")?;
        self.with_engine_mut(|e| Ok(e.attach_file(u, &name, bytes)?))
    }

    /// Add or replace an attachment by name. See
    /// [`keys_engine::Engine::set_attachment`] — content-addressed pool
    /// insert + per-entry link upsert, with a history snapshot first.
    pub fn set_attachment(
        &self,
        uuid: String,
        name: String,
        bytes: Vec<u8>,
    ) -> Result<(), EngineError> {
        let u = parse_uuid(&uuid, "entry")?;
        self.with_engine_mut(|e| Ok(e.set_attachment(u, &name, &bytes)?))
    }

    pub fn remove_attachment(&self, uuid: String, name: String) -> Result<(), EngineError> {
        let u = parse_uuid(&uuid, "entry")?;
        self.with_engine_mut(|e| Ok(e.remove_attachment(u, &name)?))
    }

    /// See [`keys_engine::Engine::delete_history_version`].
    pub fn delete_history_version(
        &self,
        entry_uuid: String,
        version_id: String,
    ) -> Result<(), EngineError> {
        let u = parse_uuid(&entry_uuid, "entry")?;
        self.with_engine_mut(|e| Ok(e.delete_history_version(u, &version_id.into())?))
    }

    /// See [`keys_engine::Engine::restore_history_version`].
    pub fn restore_history_version(
        &self,
        entry_uuid: String,
        version_id: String,
    ) -> Result<(), EngineError> {
        let u = parse_uuid(&entry_uuid, "entry")?;
        self.with_engine_mut(|e| Ok(e.restore_history_version(u, &version_id.into())?))
    }

    /// See [`keys_engine::Engine::export_entry`]. Returns an opaque
    /// [`EnginePortableEntry`] handle the caller passes to
    /// [`Self::import_entry`] on the destination engine (or the same
    /// engine, for a within-database copy). The carrier is **single-use**
    /// — a second `import_entry` returns [`EngineError::Internal`].
    pub fn export_entry(
        &self,
        entry_uuid: String,
    ) -> Result<std::sync::Arc<EnginePortableEntry>, EngineError> {
        let u = parse_uuid(&entry_uuid, "entry")?;
        self.with_engine(|e| {
            let portable = e.export_entry(u)?;
            Ok(std::sync::Arc::new(EnginePortableEntry::new(portable)))
        })
    }

    /// See [`keys_engine::Engine::import_entry`]. Consumes the carrier
    /// produced by [`Self::export_entry`] and returns the new entry's
    /// UUID. Custom-icon bytes (when present) are rehomed into the
    /// target engine's icon pool via SHA-256 dedup.
    pub fn import_entry(
        &self,
        portable: std::sync::Arc<EnginePortableEntry>,
        target_group_uuid: String,
    ) -> Result<String, EngineError> {
        let g = parse_uuid(&target_group_uuid, "group")?;
        let inner = portable.take()?;
        self.with_engine_mut(|e| Ok(e.import_entry(inner, g)?.to_string()))
    }

    pub fn create_group(
        &self,
        parent_uuid: String,
        fields: NewGroupFields,
    ) -> Result<String, EngineError> {
        let p = parse_uuid(&parent_uuid, "group")?;
        let f: eng::NewGroupFields = fields.try_into()?;
        self.with_engine_mut(|e| Ok(e.create_group(p, f)?.to_string()))
    }

    pub fn update_group(&self, uuid: String, update: GroupUpdate) -> Result<(), EngineError> {
        let u = parse_uuid(&uuid, "group")?;
        let upd: eng::GroupUpdate = update.try_into()?;
        self.with_engine_mut(|e| Ok(e.update_group(u, upd)?))
    }

    pub fn recycle_group(&self, uuid: String) -> Result<(), EngineError> {
        let u = parse_uuid(&uuid, "group")?;
        self.with_engine_mut(|e| Ok(e.recycle_group(u)?))
    }

    /// Restore a group, with its subtree, out of the Recycle Bin: under
    /// `new_parent_uuid` when given; else a group directly in the bin goes
    /// back under the group it came from when that still exists outside the
    /// bin, and anything else (a group nested under a deleted group
    /// included) goes to the top level. With
    /// no parent given, a group not in the bin stays where it is. Returns
    /// where it went and why; say so when the placement is
    /// `TopLevelOriginalUnavailable`.
    pub fn restore_group(
        &self,
        uuid: String,
        new_parent_uuid: Option<String>,
    ) -> Result<GroupRestore, EngineError> {
        let u = parse_uuid(&uuid, "group")?;
        let p = new_parent_uuid
            .map(|p| parse_uuid(&p, "group"))
            .transpose()?;
        self.with_engine_mut(|e| Ok(e.restore_group(u, p)?.into()))
    }

    pub fn delete_group(&self, uuid: String) -> Result<(), EngineError> {
        let u = parse_uuid(&uuid, "group")?;
        self.with_engine_mut(|e| Ok(e.delete_group(u)?))
    }

    /// What `discard_group` would do to the group, without doing it: how
    /// many entries and subgroups go with it, and whether the group moves to
    /// the Recycle Bin or is deleted permanently. For the delete's
    /// confirmation. Fails as `discard_group` would, except that a permanent
    /// delete is the plan's `fate`, not an error.
    pub fn discard_group_plan(&self, uuid: String) -> Result<GroupDiscardPlan, EngineError> {
        let u = parse_uuid(&uuid, "group")?;
        self.with_engine(|e| Ok(e.discard_group_plan(u)?.into()))
    }

    /// The user's delete of a group, in one step, as `KeePass` does it: the
    /// group moves into the Recycle Bin whole, its subgroups and entries
    /// inside it, keeping the folder structure. With no bin, or for a group
    /// already in the bin, the group and everything under it are deleted
    /// permanently, if `permanent` allows it: pass `Refuse` when the plan
    /// promised the bin, and on `WouldDeletePermanently` read the plan and ask
    /// again. All or nothing. Returns what it did. Refuses with
    /// `RecycleBinInsideGroup` for the Recycle Bin or a group holding it,
    /// `CycleDetected` for the root, and `GroupTooDeep` when the group would
    /// nest too deep under the bin, writing nothing.
    pub fn discard_group(
        &self,
        uuid: String,
        permanent: PermanentDelete,
    ) -> Result<GroupDiscardPlan, EngineError> {
        let u = parse_uuid(&uuid, "group")?;
        self.with_engine_mut(|e| Ok(e.discard_group(u, permanent.into())?.into()))
    }

    pub fn move_group(&self, uuid: String, new_parent_uuid: String) -> Result<(), EngineError> {
        let u = parse_uuid(&uuid, "group")?;
        let p = parse_uuid(&new_parent_uuid, "group")?;
        self.with_engine_mut(|e| Ok(e.move_group(u, p)?))
    }

    /// Reorder a group among its siblings (same parent). `new_position`
    /// is the group's 0-based index in the sibling list *after* the move:
    /// the group is removed from its old slot, then inserted at
    /// `new_position` (values past the end clamp to last). With siblings
    /// `[A B C D E]`, moving `B` to 3 gives `[A C D B E]`. A caller holding
    /// a pre-removal insertion gap must subtract one for a downward move.
    pub fn reorder_group(&self, uuid: String, new_position: u32) -> Result<(), EngineError> {
        let u = parse_uuid(&uuid, "group")?;
        self.with_engine_mut(|e| Ok(e.reorder_group(u, new_position)?))
    }

    // ────────────────────────────────────────────────────────────────────
    // Slow ops (async — dispatched on tokio multi-thread runtime)
    // ────────────────────────────────────────────────────────────────────

    /// Ingest the KDBX file at `kdbx_path` (decrypted under `password`)
    /// into SQLite, replacing the mirror's contents.
    ///
    /// Slow: full vault walk + AES-GCM wrap per protected field. Runs
    /// on the tokio runtime; the FFI side `await`s.
    ///
    /// Returns [`EngineError::MirrorOwesWrite`] (touching nothing) when
    /// the mirror holds changes the file doesn't have yet — only after
    /// the file has decrypted, so that error also confirms the password.
    ///
    /// A held conflict doesn't refuse this. If the file no longer has its
    /// entry, the version held goes with it: call [`Self::sync_with_disk`]
    /// instead where one may be held.
    pub async fn ingest_from_kdbx(
        &self,
        kdbx_path: String,
        password: String,
    ) -> Result<(), EngineError> {
        self.ingest_from_kdbx_with_keyfile(kdbx_path, password, None, None)
            .await
    }

    /// Keyfile-aware [`Self::ingest_from_kdbx`]: builds the composite from the
    /// password plus `keyfile` (raw keyfile file content — 32-byte binary,
    /// hex, or an XML `.keyx`) when present, else password-only. A vault keyed
    /// with a keyfile is unreadable without it, so an absent or wrong keyfile
    /// fails closed at the unlock step.
    ///
    /// The file is derived only if its KDF settings pass the gate (see
    /// [`KdfSettings`]): equal to those this mirror recorded for it, or — none
    /// recorded — within this process's ceiling, or exactly `approved_kdf`.
    /// Otherwise [`EngineError::KdfApprovalRequired`], before deriving.
    #[uniffi::method(default(approved_kdf = None))]
    pub async fn ingest_from_kdbx_with_keyfile(
        &self,
        kdbx_path: String,
        password: String,
        keyfile: Option<Vec<u8>>,
        approved_kdf: Option<KdfSettings>,
    ) -> Result<(), EngineError> {
        self.ingest_secret(
            PathBuf::from(kdbx_path),
            SecretString::from(password),
            keyfile.map(Zeroizing::new),
            crate::kdf::approved_cost(approved_kdf)?,
        )
        .await
    }

    /// Project SQLite state into a KDBX at `kdbx_path` (the file at
    /// `kdbx_path` is used as the crypto envelope template — it must
    /// already exist and decrypt under `password`).
    ///
    /// `temp_dir`, when supplied, is used as the directory for the
    /// atomic-write tempfile instead of `kdbx_path`'s parent. macOS
    /// callers saving to iCloud Drive should pass
    /// `NSTemporaryDirectory()` here: the sandbox's security-scoped
    /// bookmark grants write to the kdbx file but not its surrounding
    /// folder, so the default sibling-tempfile path fails with EPERM.
    /// The override must live on the same filesystem volume as
    /// `kdbx_path` (rename is not cross-volume atomic). Pass `None`
    /// on non-sandboxed platforms to keep the historical behaviour.
    pub async fn save_to_kdbx(
        &self,
        kdbx_path: String,
        password: String,
        temp_dir: Option<String>,
    ) -> Result<(), EngineError> {
        self.save_to_kdbx_with_keyfile(kdbx_path, password, None, temp_dir)
            .await
    }

    /// Keyfile-aware [`Self::save_to_kdbx`]. The on-disk file is opened under
    /// the password plus `keyfile` (when present) as the crypto-envelope
    /// template, so a keyfile-keyed vault is re-saved under the same factors —
    /// the keyfile requirement is preserved across the save, never silently
    /// dropped to password-only.
    ///
    /// The opened file must still be **this** vault: if the file at
    /// `kdbx_path` is now a different vault (its identity — root-group UUID,
    /// stamped when nil: [`keys_engine::identity::file_identity`] — differs
    /// from the mirror's), the save is refused with
    /// [`EngineError::VaultIdentityMismatch`] before anything is written, so
    /// it can never overwrite another vault's file. Likewise, if that file is
    /// the other kind (a test vault vs an ordinary one, see
    /// [`keys_engine::test_vault`]), it is refused with
    /// [`EngineError::TestVaultMarkerMismatch`]. The gate lives in
    /// `save_secret`, which `sync_with_disk`'s write-back shares, so
    /// it covers that save too.
    ///
    /// Nor does it write over a file the mirror hasn't absorbed: if the file
    /// changed since the mirror last read, merged or wrote it, the save is
    /// refused with [`EngineError::VaultFileChanged`], nothing written (see
    /// [`keys_engine::Engine::save_to_kdbx`]). Reconcile with the file
    /// ([`Self::reconcile_with_disk_park_conflicts`] or
    /// [`Self::sync_with_disk`]) and save again.
    pub async fn save_to_kdbx_with_keyfile(
        &self,
        kdbx_path: String,
        password: String,
        keyfile: Option<Vec<u8>>,
        temp_dir: Option<String>,
    ) -> Result<(), EngineError> {
        self.save_secret(
            PathBuf::from(kdbx_path),
            SecretString::from(password),
            keyfile.map(Zeroizing::new),
            temp_dir,
        )
        .await
    }

    /// Write this vault to a **new** KDBX file at `kdbx_path` under
    /// `password` plus `keyfile` (when present) — for a vault whose file is
    /// gone, which [`Self::save_to_kdbx_with_keyfile`] can't write because it
    /// opens the existing file first. The new file is the same vault:
    /// identity, contents, history and KDF settings. See
    /// [`keys_engine::Engine::save_to_new_kdbx`].
    ///
    /// `becomes_vault_file` says what the new file is. `true`: the vault's
    /// file from now on, so the frontend re-points the vault at it. `false`:
    /// a copy, and the vault still belongs to its old file, which is owed
    /// whatever it was owed before.
    ///
    /// A file already at `kdbx_path` is refused ([`EngineError::Internal`]),
    /// never opened or replaced: check the path first to say so in your own
    /// words.
    ///
    /// The factors must be the vault's own, whichever it is, or the call is
    /// refused ([`EngineError::OtherKeyFactors`]) with nothing written: they
    /// are checked against those the mirror recorded, as there is no file to
    /// open. **A mirror that recorded none yet can't check them**: a frontend
    /// still verifies a typed password against one it already proved.
    ///
    /// `temp_dir` is as for [`Self::save_to_kdbx`].
    pub async fn save_to_new_kdbx(
        &self,
        kdbx_path: String,
        password: String,
        keyfile: Option<Vec<u8>>,
        becomes_vault_file: bool,
        temp_dir: Option<String>,
    ) -> Result<(), EngineError> {
        let password = SecretString::from(password);
        let keyfile = keyfile.map(Zeroizing::new);
        let role = if becomes_vault_file {
            eng::save::NewFileRole::VaultFile
        } else {
            eng::save::NewFileRole::Copy
        };
        let settings = self.with_engine(|e| Ok(e.new_envelope_settings()?))?;
        let mut envelope = tokio::task::spawn_blocking(move || {
            let key = crate::keyfile::composite_for_engine(
                password.expose_secret().as_bytes(),
                keyfile.as_ref(),
            )?;
            Ok::<_, EngineError>(settings.mint(&key)?)
        })
        .await
        .map_err(|e| EngineError::Internal(format!("join: {e}")))??;
        self.with_engine_mut(|e| {
            Ok(e.save_to_new_kdbx(
                Path::new(&kdbx_path),
                &mut envelope,
                role,
                temp_dir.as_deref().map(Path::new),
            )?)
        })
    }

    /// Rotate the vault's key material and re-encrypt the KDBX at
    /// `kdbx_path` so it opens **only** under `new_password`, contents
    /// preserved — the engine half of the vault re-key primitive.
    ///
    /// `current_password` must be the vault's present master password:
    /// the on-disk file is opened under it first (as the crypto-envelope
    /// template), so a wrong `current_password` makes the call **fail
    /// closed** at the open step and can never re-key the vault to the
    /// wrong material — the same open-then-reuse guard that protects
    /// [`Self::save_to_kdbx`]. `new_password` is the rotated master
    /// password the file is re-encrypted under.
    ///
    /// Keyfile-agnostic foundation: this entry point rotates a
    /// password-derived composite key (the only key factor the current
    /// stack uses). The underlying
    /// [`keys_engine::Engine::rekey_to_kdbx`] accepts a `CompositeKey`,
    /// so a future keyfile-aware entry point can rotate to a
    /// password-plus-keyfile composite over the *same* engine primitive
    /// without reworking it.
    ///
    /// `temp_dir` behaves exactly as for [`Self::save_to_kdbx`] — pass
    /// it on sandboxed macOS callers whose security-scoped bookmark
    /// covers only the kdbx file.
    ///
    /// Slow: pays the Argon2 unlock of the on-disk file plus a second
    /// Argon2 to re-derive the transformed key under the new material.
    /// Runs on the tokio runtime; the FFI side `await`s.
    pub async fn rekey_to_kdbx(
        &self,
        kdbx_path: String,
        current_password: String,
        new_password: String,
        temp_dir: Option<String>,
    ) -> Result<(), EngineError> {
        self.rekey_to_kdbx_with_keyfile(
            kdbx_path,
            current_password,
            None,
            new_password,
            None,
            temp_dir,
        )
        .await
    }

    /// Keyfile-aware [`Self::rekey_to_kdbx`]: rotate to a new
    /// password-plus-keyfile (or password-only) composite. The on-disk file is
    /// opened under the CURRENT password + `current_keyfile` first (the
    /// fail-closed guard — a wrong current factor can never rotate the vault),
    /// then re-encrypted under the NEW password + `new_keyfile`.
    ///
    /// All four factor transitions are expressible: add a keyfile to a
    /// password-only vault (`current_keyfile: None` → `new_keyfile: Some`),
    /// rotate to a fresh keyfile (`Some` → `Some`), or *remove* the keyfile
    /// requirement (`Some` → `None`) — the deliberate, authenticated downgrade
    /// (you must present the current keyfile to drop it).
    ///
    /// Refused with [`EngineError::VaultIdentityMismatch`], before anything is
    /// written, if the file at `kdbx_path` is a different vault, and with
    /// [`EngineError::TestVaultMarkerMismatch`] if it is the other kind, and
    /// with [`EngineError::VaultFileChanged`] if the mirror hasn't absorbed
    /// the file — exactly as [`Self::save_to_kdbx_with_keyfile`].
    pub async fn rekey_to_kdbx_with_keyfile(
        &self,
        kdbx_path: String,
        current_password: String,
        current_keyfile: Option<Vec<u8>>,
        new_password: String,
        new_keyfile: Option<Vec<u8>>,
        temp_dir: Option<String>,
    ) -> Result<(), EngineError> {
        self.rekey_opened_file(
            PathBuf::from(kdbx_path),
            KeyFactors::new(current_password, current_keyfile),
            KeyFactors::new(new_password, new_keyfile),
            temp_dir,
            RekeyTo::NewKey,
        )
        .await
    }

    /// Take a vault file that opens under another password or keyfile than
    /// this vault's: the way on from [`EngineError::OtherKeyFactors`]. Either
    /// the password was changed in another app, or an old copy was put back,
    /// and only the user knows which.
    ///
    /// `password` and `keyfile` open the file; `previous_password` and
    /// `previous_keyfile` are what the vault had. Both sets are needed: the
    /// file's alone is what someone with an old copy has. `keep` says which
    /// the vault keeps. Default to [`KeyToKeep::Previous`] and offer the other
    /// as a deliberate choice, so that one careless click can't undo a change.
    ///
    /// The file is merged like any that changed, whatever its size and date,
    /// and written where the mirror holds more than it or its key isn't the
    /// one kept. On success the vault opens under the set kept and no other,
    /// and nothing is owed. A client then stores that set.
    ///
    /// The file's KDF settings stay as they are, as in any merge: an old copy
    /// put back can bring back a lower cost its user has approved.
    ///
    /// Cut short, or failed after the merge, it can be called again with the
    /// same arguments, unless the file already opens with the set kept, when
    /// an ordinary unlock carries on. Once [`KeyToKeep::FromFile`] has merged
    /// the file, its set is the vault's: going back to the previous one is
    /// then a change of password like any other.
    ///
    /// Someone who can't give the previous set has only
    /// [`crate::rebuild_vault_local_data`], which drops what the file lacks.
    ///
    /// # Errors
    ///
    /// [`EngineError::OtherKeyFactors`] if the previous set isn't the vault's
    /// either, or, with [`KeyToKeep::Previous`], if the vault has no record of
    /// its set to check it against; nothing is merged or written. Otherwise as
    /// [`Self::sync_with_disk`] and [`Self::rekey_to_kdbx_with_keyfile`].
    #[uniffi::method(default(approved_kdf = None))]
    #[allow(clippy::too_many_arguments)] // two sets of key factors, flat like the other verbs'
    pub async fn sync_after_key_change(
        &self,
        kdbx_path: String,
        password: String,
        keyfile: Option<Vec<u8>>,
        previous_password: String,
        previous_keyfile: Option<Vec<u8>>,
        keep: KeyToKeep,
        temp_dir: Option<String>,
        approved_kdf: Option<KdfSettings>,
    ) -> Result<(), EngineError> {
        let path = PathBuf::from(kdbx_path);
        let opened = KeyFactors::new(password, keyfile);
        let previous = KeyFactors::new(previous_password, previous_keyfile);
        let approved = crate::kdf::approved_cost(approved_kdf)?;
        let (key, previous_key) = (opened.composite()?, previous.composite()?);
        let (key_changed, owes_write) = self.with_engine_mut(|e| {
            let (_, key_changed) = e.reconcile_after_key_change(
                &path,
                &key,
                chrono::Utc::now(),
                crate::kdf::policy(approved.as_ref()),
                eng::KeyChange {
                    previous: &previous_key,
                    end_on: keep.into(),
                },
            )?;
            Ok((key_changed, e.persistence_state()?.is_dirty()))
        })?;
        if key_changed && keep == KeyToKeep::Previous {
            self.rekey_opened_file(path, opened, previous, temp_dir, RekeyTo::RecordedKey)
                .await
        } else if owes_write {
            Ok(self
                .save_over_file(&path, &opened, temp_dir.as_deref())
                .await?)
        } else {
            Ok(())
        }
    }

    /// Reconcile SQLite against the on-disk KDBX at `kdbx_path`. See
    /// [`keys_engine::Engine::reconcile_with_disk_park_conflicts`].
    ///
    /// Returned `ParkConflictsResultFfi::Applied` carries the
    /// per-bucket stats AND a parked-conflicts summary the frontend
    /// reads to drive UX (e.g. "we parked 3 conflicts — review when
    /// ready"). No `Conflict` variant: this method never blocks.
    ///
    /// A file that is a different vault is refused with
    /// [`EngineError::VaultIdentityMismatch`], and one of the other kind (a
    /// test vault vs an ordinary one) with
    /// [`EngineError::TestVaultMarkerMismatch`] — both before anything merges,
    /// and neither worth retrying: the file at the path is not this mirror's.
    pub async fn reconcile_with_disk_park_conflicts(
        &self,
        kdbx_path: String,
        password: String,
    ) -> Result<ParkConflictsResultFfi, EngineError> {
        self.reconcile_with_disk_park_conflicts_with_keyfile(kdbx_path, password, None, None)
            .await
    }

    /// Keyfile-aware [`Self::reconcile_with_disk_park_conflicts`] — the
    /// disk-watcher reconcile path for a vault keyed with a keyfile. Opens the
    /// changed-on-disk KDBX under the password plus `keyfile`; an absent or
    /// wrong keyfile fails closed before any merge is applied.
    ///
    /// The file is derived only if its KDF settings pass the gate (see
    /// [`KdfSettings`]); a file whose settings changed since this mirror
    /// recorded them is [`EngineError::KdfApprovalRequired`] until the call
    /// is repeated with exactly those settings as `approved_kdf`, and the
    /// reconcile then records them as this vault's.
    #[uniffi::method(default(approved_kdf = None))]
    pub async fn reconcile_with_disk_park_conflicts_with_keyfile(
        &self,
        kdbx_path: String,
        password: String,
        keyfile: Option<Vec<u8>>,
        approved_kdf: Option<KdfSettings>,
    ) -> Result<ParkConflictsResultFfi, EngineError> {
        let path = PathBuf::from(kdbx_path);
        let pw = SecretString::from(password);
        let keyfile = keyfile.map(Zeroizing::new);
        let approved = crate::kdf::approved_cost(approved_kdf)?;
        let composite = tokio::task::spawn_blocking(move || {
            crate::keyfile::composite_for_engine(pw.expose_secret().as_bytes(), keyfile.as_ref())
        })
        .await
        .map_err(|e| EngineError::Internal(format!("join: {e}")))??;
        self.with_engine_mut(|e| {
            Ok(e.reconcile_with_disk_kdf_policy(
                &path,
                &composite,
                chrono::Utc::now(),
                crate::kdf::policy(approved.as_ref()),
            )?
            .into())
        })
    }

    /// Bring the mirror current against the vault file at `kdbx_path`,
    /// and persist back iff the merge advanced past disk — the one verb
    /// owning the open-time gate AND the sync write-back/loop-safety
    /// policy that clients previously re-derived per call site:
    ///
    /// - no recorded signature and nothing owed → fresh mirror → ingest +
    ///   record → [`SyncWithDiskFfi::FreshIngest`];
    /// - signature matches the file's `(mtime_ms, size)` → skip →
    ///   [`SyncWithDiskFfi::UpToDate`];
    /// - no recorded signature but the mirror owes a write → NOT fresh:
    ///   it holds content no file has seen, which an ingest would
    ///   destroy. It takes the reconcile below instead, like a changed
    ///   file;
    /// - signature differs → park-conflicts reconcile; on a merge that
    ///   advanced past disk the verb saves the projection back itself
    ///   ([`SyncWithDiskFfi::Applied`] `wrote_back: true`), on
    ///   digest-proven convergence it settles the correspondence
    ///   without writing (`wrote_back: false` — rewriting identical
    ///   bytes would churn the file's mtime for every other watcher:
    ///   the reconcile ping-pong seed), and on an adoption-free
    ///   reconcile it writes nothing ([`SyncWithDiskFfi::NoChange`]).
    ///
    /// `needs_write_back` never crosses the seam — there is no merge
    /// write-back decision left for the caller to make. A write the
    /// mirror owed *before* the reconcile (local-ahead content) is not
    /// part of that decision: it stays visible via
    /// [`Self::persistence_state`] for the caller's save orchestrator to
    /// flush, on every arm. `temp_dir` is threaded to the atomic-write
    /// tempfile exactly as in [`Self::save_to_kdbx`].
    ///
    /// The reconcile and the write-back refuse a file that is a different
    /// vault ([`EngineError::VaultIdentityMismatch`]) or the other kind of
    /// vault ([`EngineError::TestVaultMarkerMismatch`]); don't retry either —
    /// re-point the vault, or re-add it so its mirror is rebuilt.
    ///
    /// A mirror built before it kept every facet of the vault file refuses
    /// the write-back with [`EngineError::MirrorNeedsRebuild`], after the
    /// reconcile has merged the file into the mirror (which the rebuild then
    /// replaces). Call [`Self::ensure_facets_captured`] before this verb to
    /// rebuild first; this verb only reports it where a write-back is due.
    ///
    /// Both the fresh ingest and the reconcile derive the file only if its
    /// KDF settings pass the gate (see [`KdfSettings`]):
    /// [`EngineError::KdfApprovalRequired`] otherwise, until the call is
    /// repeated with exactly the file's settings as `approved_kdf`.
    #[uniffi::method(default(approved_kdf = None))]
    pub async fn sync_with_disk(
        &self,
        kdbx_path: String,
        password: String,
        keyfile: Option<Vec<u8>>,
        temp_dir: Option<String>,
        approved_kdf: Option<KdfSettings>,
    ) -> Result<SyncWithDiskFfi, EngineError> {
        self.sync_with_disk_secret(
            PathBuf::from(kdbx_path),
            SecretString::from(password),
            keyfile.map(Zeroizing::new),
            temp_dir,
            approved_kdf,
        )
        .await
    }

    /// Per-device-key sync transport: ingest a fetched peer KDBX blob (written
    /// to a temp path) under the peer's `owner_id` (its device id), so multi-
    /// peer divergences land in distinct owner rows. Sibling of
    /// [`Self::reconcile_with_disk_park_conflicts`], which keeps the vault
    /// file's own conflicts under an owner id of its own, `"file"`; a peer
    /// can't be given that id.
    ///
    /// `password` plus `keyfile` are the *peer file's* key factors. Replicas of
    /// one vault share its factors, so these are the same factors the local
    /// mirror was opened under; they are named per-call rather than remembered
    /// because this verb's input is a blob off the wire, not the local vault.
    /// A keyfile-keyed replica is unreadable without its keyfile: an absent or
    /// wrong `keyfile` fails closed at the unlock step, before any merge —
    /// there is no password-only fallback.
    ///
    /// A blob whose outer header demands a different KDF cost from this
    /// vault's file (its KDF parameters, salt aside, differ) is refused with
    /// [`EngineError::KdfParametersMismatch`] from the header alone, before
    /// any key derivation — so a blob can't make this call allocate or spin
    /// beyond what opening this vault already costs. A replica of a
    /// different vault is refused with
    /// [`EngineError::VaultIdentityMismatch`], and one whose test-vault
    /// marker differs from this vault's with
    /// [`EngineError::TestVaultMarkerMismatch`] — all before anything merges.
    ///
    /// The mirror remembers the exact bytes it last merged from each owner,
    /// so the same copy again is `NoChange` before any of those checks and
    /// without a key derivation, in this process or a later one. A client
    /// that re-reads every peer's copy at launch can hand them all over. A
    /// mirror rebuilt from the vault file has no such record and merges each
    /// copy again. A refused or failed ingest records nothing, nor does one
    /// that parked a conflict, which merges again until it's resolved.
    pub async fn ingest_peer_kdbx(
        &self,
        owner_id: String,
        kdbx_path: String,
        password: String,
        keyfile: Option<Vec<u8>>,
    ) -> Result<ParkConflictsResultFfi, EngineError> {
        let path = PathBuf::from(kdbx_path);
        let pw = SecretString::from(password);
        let keyfile = keyfile.map(Zeroizing::new);
        let composite = tokio::task::spawn_blocking(move || {
            crate::keyfile::composite_for_engine(pw.expose_secret().as_bytes(), keyfile.as_ref())
        })
        .await
        .map_err(|e| EngineError::Internal(format!("join: {e}")))??;
        self.with_engine_mut(|e| {
            Ok(e.ingest_peer_from_kdbx(&path, &composite, &owner_id)?
                .result
                .into())
        })
    }

    /// Adopt a peer's changed KDF settings: the deliberate path past
    /// [`Self::ingest_peer_kdbx`]'s [`EngineError::KdfParametersMismatch`],
    /// once the user has seen the peer blob's settings ([`read_kdbx_kdf`] on
    /// `peer_kdbx_path`) and approved them.
    ///
    /// First brings the mirror current with this vault's own file at
    /// `vault_kdbx_path` ([`Self::sync_with_disk`], gated as ever on the
    /// file's recorded KDF settings), since the adoption ends by saving over
    /// that file. Then the peer blob is derived only if its header demands
    /// exactly `approved_kdf` — an approval covers the settings the user saw
    /// and nothing else, so a peer that changed them again since is refused
    /// with [`EngineError::KdfParametersMismatch`] before deriving. It merges
    /// under `owner_id` like any peer replica (identity and kind gates
    /// included), and the merged mirror is saved to `vault_kdbx_path` in that
    /// file's own envelope with only its KDF settings replaced by the
    /// approved ones (fresh seeds), so this vault's file, and every replica
    /// it publishes, carries the adopted settings, and they become the ones
    /// this vault records. The approval covers the KDF settings and nothing
    /// else of the peer's envelope: the vault keeps its own KDBX version and
    /// ciphers. Approved settings the vault's format can't carry (Argon2 in
    /// a KDBX3 file) are refused with [`EngineError::Internal`] from the
    /// headers, before any derive, nothing merged or written.
    ///
    /// Whether the approved settings are weaker than the vault's is for the
    /// prompt to show beforehand ([`crate::kdf_weakenings`]).
    ///
    /// `password` / `keyfile` are the vault's key factors (shared by both
    /// files); `temp_dir` is as for [`Self::save_to_kdbx`].
    ///
    /// [`read_kdbx_kdf`]: crate::read_kdbx_kdf
    #[allow(clippy::too_many_arguments)]
    pub async fn adopt_peer_kdbx(
        &self,
        owner_id: String,
        peer_kdbx_path: String,
        vault_kdbx_path: String,
        password: String,
        keyfile: Option<Vec<u8>>,
        approved_kdf: KdfSettings,
        temp_dir: Option<String>,
    ) -> Result<ParkConflictsResultFfi, EngineError> {
        Ok(self
            .adopt_peer_copy(
                owner_id,
                peer_kdbx_path,
                vault_kdbx_path,
                SecretString::from(password),
                keyfile.map(Zeroizing::new),
                approved_kdf,
                temp_dir,
            )
            .await?
            .0
            .result
            .into())
    }

    /// The KDF settings this vault recorded for its file — the settings a
    /// derive of the file is held to (see [`KdfSettings`]) — or `None` when
    /// none are recorded yet (a mirror not yet ingested from its file). The
    /// "before" side of an approval prompt for a changed file.
    pub fn recorded_kdf(&self) -> Result<Option<KdfSummary>, EngineError> {
        self.with_engine(|e| {
            e.recorded_kdf_cost()?
                .as_ref()
                .map(crate::kdf::summary)
                .transpose()
        })
    }

    /// Build the rich conflict payload for the currently **held** (parked)
    /// conflicts and stash a context so they can be resolved through the
    /// [`Self::apply_conflict_resolution`] entry point.
    ///
    /// This is the resolver-open companion to
    /// [`Self::entries_with_parked_conflict`] (which only drives the badge):
    /// it returns the same icon-aware [`ConflictPayloadFfi`] the live path
    /// produces — per-entry field / icon / attachment deltas plus the stash
    /// `id` to echo back to [`Self::apply_conflict_resolution`]. The badge
    /// survives relaunch but the rich payload does not, so Keys-Mac calls
    /// this when the user opens the resolver. Returns `None` when no conflict
    /// remains (e.g. a peer resolved it and the resolution record has synced
    /// in). Fails with `ResolutionMismatch` when other writers kept the
    /// mirror moving while the held rows were being settled; nothing was
    /// lost, so the client should open the resolver again rather than treat
    /// it as fatal. See [`keys_engine::Engine::held_conflict_payload`].
    pub async fn held_conflict_payload(
        &self,
        kdbx_path: String,
        password: String,
        entry_uuid: Option<String>,
    ) -> Result<Option<ConflictPayloadFfi>, EngineError> {
        let path = PathBuf::from(kdbx_path);
        let pw = SecretString::from(password);
        // Scope the resolution session to one entry (one-at-a-time resolver):
        // `None` lets the engine pick the first held entry. See
        // `keys_engine::Engine::held_conflict_payload`.
        let entry_filter = entry_uuid
            .as_deref()
            .map(|u| parse_uuid(u, "entry"))
            .transpose()?;
        let composite = tokio::task::spawn_blocking(move || {
            CompositeKey::from_password(pw.expose_secret().as_bytes())
        })
        .await
        .map_err(|e| EngineError::Internal(format!("join: {e}")))?;
        self.with_engine_mut(|e| {
            match e.held_conflict_payload(&path, &composite, entry_filter)? {
                Some(payload) => Ok(build_conflict_payload_ffi(e, payload.id)),
                None => Ok(None),
            }
        })
    }

    /// Return the UUIDs of every entry currently **held** in an unresolved
    /// sync conflict. Drives Keys-Mac's vault-tile warning triangle and the
    /// per-entry conflict badge. Reads the engine's derived held-conflict set
    /// (refreshed on each park reconcile); see
    /// [`keys_engine::Engine::entries_with_parked_conflict`].
    pub fn entries_with_parked_conflict(&self) -> Result<Vec<String>, EngineError> {
        self.with_engine(|e| {
            Ok(e.entries_with_parked_conflict()?
                .into_iter()
                .map(|u| u.to_string())
                .collect())
        })
    }

    /// Return the distinct peer owner ids currently holding a parked conflict
    /// row for `entry_uuid`, sorted — empty if the entry carries no parked
    /// conflict. The per-owner companion to
    /// [`Self::entries_with_parked_conflict`] (which only answers "is this
    /// entry badged?"): this answers "which peers does it still diverge
    /// from?", letting a caller distinguish states that share one badge count
    /// — e.g. confirming the post-ingest dissolve sweep dropped exactly the
    /// converged owner's row. See
    /// [`keys_engine::Engine::conflict_owners`].
    pub fn conflict_owners(&self, entry_uuid: String) -> Result<Vec<String>, EngineError> {
        let u = parse_uuid(&entry_uuid, "entry")?;
        self.with_engine(|e| Ok(e.conflict_owners(u)?))
    }

    /// Dismiss the held-conflict badge on `entry_uuid` locally by dropping its
    /// peers' stored `conflict_*` owner rows. A version held from the vault's
    /// own file stays, and the badge with it, as it may be nowhere else.
    /// Cross-peer convergence is driven by
    /// the resolution record [`Self::apply_conflict_resolution`] writes — not
    /// by this call. See
    /// [`keys_engine::Engine::clear_parked_conflict_marker`].
    pub fn clear_parked_conflict_marker(&self, entry_uuid: String) -> Result<u32, EngineError> {
        let u = parse_uuid(&entry_uuid, "entry")?;
        self.with_engine_mut(|e| Ok(e.clear_parked_conflict_marker(u, chrono::Utc::now())?))
    }

    /// Peek the stashed [`ConflictPayloadFfi`] for `id` without
    /// consuming it.
    ///
    /// The frontend calls this after [`Self::held_conflict_payload`]
    /// minted the id on resolver-open, to render the resolver UI. The
    /// payload is a clone — repeated calls with the same `id` return
    /// the same data until [`Self::apply_conflict_resolution`]
    /// consumes the matching context, at which point this returns
    /// `None` for that id.
    ///
    /// Per-side parent group resolution: local-side wins on
    /// disagreement; either side fills in if the other can't find the
    /// entry under a known parent (in-flight group-tree change). When
    /// neither side can find the entry — a contract violation we don't
    /// expect in practice — the parent uuid falls back to the nil UUID.
    pub fn pending_conflict(&self, id: i64) -> Result<Option<ConflictPayloadFfi>, EngineError> {
        self.with_engine(|e| Ok(build_conflict_payload_ffi(e, id)))
    }

    /// Apply a user-resolved conflict.
    ///
    /// Refused with [`EngineError::ResolutionMismatch`] if the vault has changed
    /// since the resolver opened, and the entry in conflict, or the version held
    /// against it, is no longer as shown: nothing is applied and the conflict
    /// stays held. Reopen the resolver with [`Self::held_conflict_payload`] and
    /// ask again. A change to anything else in the vault is kept, and the choice
    /// applied over it. A newer version held, with the vault unchanged, stays
    /// held as a conflict of its own.
    ///
    /// Marked `async` for symmetry with the other slow ops even though
    /// the body is currently sync — the validation pass + apply walk
    /// run in-thread. If a future refactor pushes the apply onto a
    /// blocking pool, this signature is already ready.
    ///
    /// Both allows are the same statement: the `async` here is part of
    /// the *exported* signature, not an implementation detail, so the
    /// lints' suggested `-> impl Future` rewrite is not available — it
    /// would change what consumers see across the FFI boundary. The
    /// `_trait_impl` variant is the newer toolchain's spelling of the
    /// same lint for `#[uniffi::export]`-generated impls; keep both
    /// while the supported toolchain range spans the rename.
    #[allow(clippy::unused_async)]
    #[allow(unknown_lints, clippy::unused_async_trait_impl)]
    pub async fn apply_conflict_resolution(
        &self,
        id: i64,
        resolution: ResolutionFfi,
    ) -> Result<(), EngineError> {
        let km_resolution =
            resolution_ffi_to_km(&resolution).map_err(|e| EngineError::ResolutionMismatch {
                reason: e.to_string(),
            })?;
        self.with_engine_mut(|e| Ok(e.apply_conflict_resolution(id, &km_resolution)?))
    }

    /// Discard a stashed conflict by `id` without resolving it.
    ///
    /// The resolver-open path ([`Self::held_conflict_payload`])
    /// stashes a rich payload plus a context (two in-memory vaults — sizeable on a big vault)
    /// keyed by `id`. [`Self::apply_conflict_resolution`] consumes that
    /// stash, but a resolver the user dismisses with "Resolve Later"
    /// never resolves — so Keys-Mac calls this on dismiss to drop the
    /// otherwise-orphaned stash (repeated open/dismiss would leak one
    /// per round until vault lock).
    ///
    /// Idempotent: an unknown / already-consumed `id` is a no-op. The
    /// held-conflict badge ([`Self::entries_with_parked_conflict`])
    /// stays put — the conflict is still real, just not open in a
    /// resolver, and a fresh `held_conflict_payload` rebuilds the stash.
    /// See [`keys_engine::Engine::discard_conflict`].
    ///
    /// # Errors
    ///
    /// [`EngineError::NotFound`] (`entity = "engine"`) if the vault is
    /// already locked — in which case the stash is gone anyway.
    pub fn discard_conflict(&self, id: i64) -> Result<(), EngineError> {
        self.with_engine(|e| {
            e.discard_conflict(id);
            Ok(())
        })
    }

    // ────────────────────────────────────────────────────────────────────
    // Internals
    // ────────────────────────────────────────────────────────────────────
}

/// What [`Engine::rekey_opened_file`] re-keys the file to.
#[derive(Clone, Copy)]
enum RekeyTo {
    /// A key new to the vault. The file must open under the vault's.
    NewKey,
    /// The vault's own, for a merged file that opens under another.
    RecordedKey,
}

impl Engine {
    /// Open the vault's file at `path` under `from`, off the engine's lock,
    /// and save the mirror over it under `to`. A wrong `from` fails here, so
    /// it can never re-key the vault.
    async fn rekey_opened_file(
        &self,
        path: PathBuf,
        from: KeyFactors,
        to: KeyFactors,
        temp_dir: Option<String>,
        rekey_to: RekeyTo,
    ) -> Result<(), EngineError> {
        let path_for_open = path.clone();
        let recorded = self.with_engine(|e| Ok(e.recorded_kdf_cost()?))?;
        let (mut kdbx, _read_signature) = tokio::task::spawn_blocking(move || {
            crate::kdf::open_vault_file(
                &path_for_open,
                &from.password,
                from.keyfile.as_ref(),
                recorded.as_ref(),
                None,
            )
        })
        .await
        .map_err(|e| EngineError::Internal(format!("join: {e}")))??;
        // Cheap (SHA-256 chain); the expensive KDF runs inside the engine
        // primitive against this composite.
        let key = to.composite()?;
        let temp_dir = temp_dir.map(PathBuf::from);
        self.with_engine_mut(|e| {
            // As for `save_to_kdbx_with_keyfile`: never re-key a different
            // vault's file with this mirror's contents.
            e.ensure_same_replica(
                keys_engine::identity::file_identity(&kdbx),
                &kdbx.vault().meta.custom_data,
            )?;
            Ok(match rekey_to {
                RekeyTo::NewKey => e.rekey_to_kdbx(&path, &mut kdbx, &key, temp_dir.as_deref()),
                RekeyTo::RecordedKey => {
                    e.restore_recorded_key(&path, &mut kdbx, &key, temp_dir.as_deref())
                }
            }?)
        })
    }

    /// [`Self::ingest_from_kdbx_with_keyfile`] over an already-wrapped
    /// password, so a caller that may need it again (`sync_with_disk`)
    /// lends a zeroising clone instead of copying the raw `String`.
    ///
    /// Lives outside the `#[uniffi::export]` impl block for the same
    /// reason as [`Self::open_inner`].
    async fn ingest_secret(
        &self,
        path: PathBuf,
        pw: SecretString,
        keyfile: Option<KeyfileBytes>,
        approved: Option<KdfCost>,
    ) -> Result<(), EngineError> {
        let path_for_open = path.clone();
        let recorded = self.with_engine(|e| Ok(e.recorded_kdf_cost()?))?;
        let key =
            crate::keyfile::composite_for_engine(pw.expose_secret().as_bytes(), keyfile.as_ref())?;
        let (kdbx, read_signature) = tokio::task::spawn_blocking(move || {
            crate::kdf::open_vault_file(
                &path_for_open,
                &pw,
                keyfile.as_ref(),
                recorded.as_ref(),
                approved.as_ref(),
            )
        })
        .await
        .map_err(|e| EngineError::Internal(format!("join: {e}")))??;
        self.with_engine_mut(|e| Ok(e.ingest_vault_file(&kdbx, read_signature, &key)?))
    }

    /// [`Self::sync_with_disk`] over key factors already in zeroising
    /// storage, so a caller holding them as secrets (peer KDF adoption)
    /// lends zeroising clones instead of copying them out into plain
    /// buffers. Every clone made along the way is wiped on drop.
    async fn sync_with_disk_secret(
        &self,
        path: PathBuf,
        pw: SecretString,
        keyfile: Option<KeyfileBytes>,
        temp_dir: Option<String>,
        approved_kdf: Option<KdfSettings>,
    ) -> Result<SyncWithDiskFfi, EngineError> {
        let approved = crate::kdf::approved_cost(approved_kdf)?;

        // Read as one pair under one lock: a mutation landing between two
        // separate reads would skew the fresh-mirror decision.
        let (recorded, owes_write) = self
            .with_engine(|e| Ok((e.kdbx_state_signature()?, e.persistence_state()?.is_dirty())))?;
        match recorded {
            // Fresh mirror → ingest is the correspondence point. An
            // unsigned mirror that owes a write is NOT fresh: it holds
            // content no file has seen, which an ingest would replace —
            // it falls through to the reconcile below instead.
            None if !owes_write => {
                match self
                    .ingest_secret(path.clone(), pw.clone(), keyfile.clone(), approved.clone())
                    .await
                {
                    Ok(()) => return Ok(SyncWithDiskFfi::FreshIngest),
                    // A mutation landed after the check above, so the
                    // engine refused to wipe it: reconcile instead, as
                    // for any unsigned mirror that owes a write.
                    Err(EngineError::MirrorOwesWrite) => {}
                    Err(other) => return Err(other),
                }
            }
            // Warm mirror, unchanged file → nothing to do.
            Some(recorded) if recorded == eng::KdbxStateSignature::from_path(&path)? => {
                return Ok(SyncWithDiskFfi::UpToDate);
            }
            _ => {}
        }

        // The file changed underneath the mirror (or an unsigned mirror
        // owes a write) → reconcile (merges, parks divergences, never
        // blocks). The engine settles the watermark itself on
        // digest-proven convergence.
        let pw_for_composite = pw.clone();
        let keyfile_for_composite = keyfile.clone();
        let composite = tokio::task::spawn_blocking(move || {
            crate::keyfile::composite_for_engine(
                pw_for_composite.expose_secret().as_bytes(),
                keyfile_for_composite.as_ref(),
            )
        })
        .await
        .map_err(|e| EngineError::Internal(format!("join: {e}")))??;
        let outcome = self.with_engine_mut(|e| {
            Ok(e.reconcile_with_disk_kdf_policy(
                &path,
                &composite,
                chrono::Utc::now(),
                crate::kdf::policy(approved.as_ref()),
            )?)
        })?;

        match outcome {
            eng::ParkConflictsResult::NoChange => Ok(SyncWithDiskFfi::NoChange),
            eng::ParkConflictsResult::Applied {
                applied,
                parked,
                needs_write_back,
            } => {
                if needs_write_back {
                    // Merged mirror holds content the file lacks —
                    // write the projection back. The save records the
                    // correspondence (signature + watermark) itself.
                    self.save_secret(path, pw, keyfile, temp_dir).await?;
                }
                Ok(SyncWithDiskFfi::Applied {
                    applied: applied.into(),
                    parked: parked.into(),
                    wrote_back: needs_write_back,
                })
            }
            other => {
                let _ = other;
                Ok(SyncWithDiskFfi::NoChange)
            }
        }
    }

    /// [`Self::save_to_kdbx_with_keyfile`] over key factors already in
    /// zeroising storage (see [`Self::sync_with_disk_secret`]).
    async fn save_secret(
        &self,
        path: PathBuf,
        pw: SecretString,
        keyfile: Option<KeyfileBytes>,
        temp_dir: Option<String>,
    ) -> Result<(), EngineError> {
        let factors = KeyFactors {
            password: pw,
            keyfile,
        };
        self.save_over_file(&path, &factors, temp_dir.as_deref())
            .await?;
        Ok(())
    }

    /// Shared core of the three constructors: bridge the foreign
    /// key-provider / protector / watcher, open the underlying engine,
    /// and wrap it. `pinned` carries `(clock_ms, uuid_seed)` for the
    /// test-scaffolding constructors — `uuid_seed: None` pins the clock
    /// only (random ids), `Some` seeds ids too. `None` is the production
    /// path (system clock, random ids).
    ///
    /// Lives outside the `#[uniffi::export]` impl block — uniffi only
    /// supports exported methods/constructors there.
    fn open_inner(
        path: String,
        key_provider: Arc<dyn VaultDbKeyProvider>,
        field_protector: Arc<dyn VaultFieldProtector>,
        file_watcher: Option<Arc<dyn VaultFileWatcher>>,
        pinned: Option<(i64, Option<u64>)>,
    ) -> Result<Arc<Self>, EngineError> {
        let path_buf = PathBuf::from(path);
        let kp = BridgeDbKeyProvider::new(key_provider);
        let fp: Arc<dyn keepass_core::protector::FieldProtector> =
            Arc::new(BridgeProtector::new(field_protector));
        let watcher = engine_file_watcher::bridge(file_watcher);
        let inner = match pinned {
            None => eng::Engine::open(&path_buf, &kp, fp, watcher)?,
            Some((clock_ms, uuid_seed)) => {
                let fixed = chrono::DateTime::from_timestamp_millis(clock_ms).ok_or_else(|| {
                    EngineError::Internal(format!(
                        "clock_ms {clock_ms} is not a representable UTC instant"
                    ))
                })?;
                let clock: Arc<dyn keepass_core::model::Clock> =
                    Arc::new(keepass_core::model::FixedClock(fixed));
                let uuids: Arc<dyn eng::uuid_source::UuidSource> = match uuid_seed {
                    None => Arc::new(eng::uuid_source::RandomUuids),
                    Some(seed) => Arc::new(eng::uuid_source::SeededUuids::new(seed)),
                };
                eng::Engine::open_with_clock(&path_buf, &kp, fp, watcher, clock, uuids)?
            }
        };
        Ok(Arc::new(Self {
            inner: Mutex::new(Some(inner)),
        }))
    }

    pub(crate) fn with_engine<R>(
        &self,
        f: impl FnOnce(&eng::Engine) -> Result<R, EngineError>,
    ) -> Result<R, EngineError> {
        let guard = self.inner.lock().expect("Engine mutex poisoned");
        let eng = guard.as_ref().ok_or(EngineError::NotFound {
            entity: "engine".to_owned(),
        })?;
        f(eng)
    }

    pub(crate) fn with_engine_mut<R>(
        &self,
        f: impl FnOnce(&mut eng::Engine) -> Result<R, EngineError>,
    ) -> Result<R, EngineError> {
        let mut guard = self.inner.lock().expect("Engine mutex poisoned");
        let eng = guard.as_mut().ok_or(EngineError::NotFound {
            entity: "engine".to_owned(),
        })?;
        f(eng)
    }
}

/// Test scaffolding for the headless driver (feature `mirror-test-hooks`);
/// not exported to clients.
#[cfg(feature = "mirror-test-hooks")]
impl Engine {
    /// Forget that the mirror captured its vault file's facets, so it
    /// stands in for one built before the bundle existed
    /// ([`keys_engine::Engine::forget_facet_capture`]).
    ///
    /// # Errors
    ///
    /// [`EngineError::NotFound`] for a closed engine; the engine's errors.
    pub fn forget_facet_capture(&self) -> Result<(), EngineError> {
        self.with_engine_mut(|e| Ok(e.forget_facet_capture()?))
    }
}

// Silence the unused-import warning for IconRef — re-exported via
// engine_types.
#[allow(dead_code)]
fn _icon_ref_keepalive(_: IconRef) {}

/// Translate a peek of [`keys_engine::Engine::pending_conflict`] +
/// [`keys_engine::Engine::pending_conflict_parent_groups`] into the
/// wire-friendly [`ConflictPayloadFfi`]. `None` propagates from the
/// engine — either id is unknown or the matching context was already
/// consumed.
fn build_conflict_payload_ffi(engine: &eng::Engine, id: i64) -> Option<ConflictPayloadFfi> {
    use keepass_core::model::GroupId;

    let payload = engine.pending_conflict(id)?;
    // Both maps are populated atomically by the reconcile path; if the
    // payload is present, the parent-groups map is too. Defensive
    // fallback to an empty map keeps the FFI surface total even if a
    // future engine change drops that invariant.
    let parents = engine
        .pending_conflict_parent_groups(id)
        .unwrap_or_default();
    let nil_group = GroupId(uuid::Uuid::nil());

    let entry_conflicts = payload
        .entry_conflicts
        .iter()
        .map(|c| {
            let p = parents.get(&c.entry_id);
            let local_pid = p.and_then(|p| p.local.or(p.remote)).unwrap_or(nil_group);
            let remote_pid = p.and_then(|p| p.remote.or(p.local)).unwrap_or(nil_group);
            EntryConflictFfi {
                entry_uuid: c.entry_id.0.to_string(),
                local: crate::merge::ConflictEntrySnapshotFfi::from_model(
                    &c.local, &c.remote, local_pid,
                ),
                remote: crate::merge::ConflictEntrySnapshotFfi::from_model(
                    &c.remote, &c.local, remote_pid,
                ),
                field_deltas: c
                    .field_deltas
                    .iter()
                    .map(|d| FieldDeltaFfi {
                        key: d.key.clone(),
                        kind: FieldDeltaKindFfi::from(d.kind),
                    })
                    .collect(),
                attachment_deltas: c
                    .attachment_deltas
                    .iter()
                    .map(|d| AttachmentDeltaFfi {
                        name: d.name.clone(),
                        kind: AttachmentDeltaKindFfi::from(d.kind),
                        local_sha256_hex: d.local_sha256.map(hex_encode),
                        remote_sha256_hex: d.remote_sha256.map(hex_encode),
                        local_size_bytes: d.local_size,
                        remote_size_bytes: d.remote_size,
                    })
                    .collect(),
                icon_delta: c.icon_delta.as_ref().map(|d| IconDeltaFfi {
                    local_custom_icon_uuid: d.local_custom_icon_uuid.map(|u| u.to_string()),
                    remote_custom_icon_uuid: d.remote_custom_icon_uuid.map(|u| u.to_string()),
                }),
                settled: c.settled.iter().map(SettledPartFfi::from).collect(),
            }
        })
        .collect();

    let delete_edit_conflicts = payload
        .delete_edit_conflicts
        .iter()
        .map(|entry_id| DeleteEditConflictFfi {
            entry_uuid: entry_id.0.to_string(),
            // The engine path surfaces the uuid only; the frontend
            // pulls the entry via `Self::entry` when it wants title
            // context. Plumbing a local-side snapshot through inline
            // would require a third engine accessor — future work if
            // the resolver UI flow turns out to need it.
            local: None,
        })
        .collect();
    let _ = nil_group; // silence unused when delete_edit branch is empty.

    Some(ConflictPayloadFfi {
        id: payload.id,
        entry_conflicts,
        delete_edit_conflicts,
    })
}

/// Lowercase-hex a 32-byte digest (content digest, attachment SHA-256).
/// The single hex encoder for the crate's fixed-width digests.
fn hex_encode(bytes: [u8; 32]) -> String {
    use std::fmt::Write;
    let mut s = String::with_capacity(64);
    for b in bytes {
        write!(&mut s, "{b:02x}").expect("writing to a String never fails");
    }
    s
}

/// Destroy a vault's local-device data: remove the database key from the
/// platform keystore via `key_provider` **and** delete the `SQLCipher`
/// `SQLite` mirror sidecar files at `db_path`.
///
/// The teardown counterpart to [`Engine::open`] — the engine-owned
/// operation a client drives when a vault is *removed* from the device,
/// so its encrypted local copy and key don't linger recoverable. The
/// engine owns the *sequence* (destroy the key first, then unlink the
/// mirror's DB file + its `-wal`/`-shm`/`-journal` siblings, whose layout
/// it knows); the platform owns the *mechanism* (the keystore delete
/// behind [`VaultDbKeyProvider::delete_db_key`]). Only the **local
/// mirror** is destroyed — the canonical KDBX the mirror was ingested
/// from is never touched.
///
/// A free function rather than an [`Engine`] method on purpose: teardown
/// happens after the vault is closed, so callers reach it with no live
/// engine, and `db_path` is the same path they passed to [`Engine::open`].
///
/// Returns the number of sidecar files actually unlinked. A
/// **zero** return means `db_path` resolved to nothing on disk
/// (already-purged, or a wrong/stale path). Because purge is
/// absent-tolerant this is reported as success, so the CONSUMER MUST
/// treat zero as a signal that `db_path` was wrong/stale/already-purged
/// (log / telemetry), never as confirmation that a populated mirror was
/// destroyed. A non-zero return is NOT proof the path was correct — only
/// that some file at that prefix existed.
///
/// ## Consumer contract
///
/// - Before calling, ensure no engine is open over `db_path` AND that
///   nothing can re-open it: remove the vault from every consumer
///   registry that could re-open it — including any auxiliary consumer
///   such as an extension sharing the container — because [`Engine::open`]
///   is create-and-ingest and will re-materialise the mirror from the
///   untouched KDBX if anything opens the path during or after purge.
/// - Derive `db_path` and construct `key_provider` from the **same vault
///   identity, at a single call site**: this seam cannot cross-check that
///   the path and the provider's key target the same vault, so a
///   right-path/wrong-key mis-pairing is a caller-construction bug it
///   cannot detect.
/// - Purge is **crypto-shredding**: durability rests on the key being
///   genuinely destroyed and never re-minted (see
///   [`VaultDbKeyProvider::acquire_db_key`] /
///   [`VaultDbKeyProvider::delete_db_key`]); the unlinked ciphertext is
///   not byte-scrubbed.
///
/// Resilient: every step is attempted even if an earlier one fails,
/// absent sidecar files are not an error, and the first error encountered
/// is returned (so a caller can surface and retry it). Idempotent, so a
/// re-run of a partially-failed purge converges.
///
/// # Errors
///
/// - [`EngineError::KeyProvider`] if the keystore refused the key
///   deletion (including the fail-closed default of a provider that
///   doesn't implement `delete_db_key`).
/// - [`EngineError::Internal`] if a sidecar file existed but couldn't be
///   removed.
#[uniffi::export]
pub fn purge_vault_local_data(
    db_path: String,
    key_provider: Arc<dyn VaultDbKeyProvider>,
) -> Result<u32, EngineError> {
    let kp = BridgeDbKeyProvider::new(key_provider);
    Ok(eng::Engine::purge_local_data(&PathBuf::from(db_path), &kp)?)
}

/// Why [`open_vault_self_healing`] had to discard the sidecar and rebuild
/// it from the KDBX.
///
/// Both arms mean the same thing to the data — the sidecar is a
/// disposable derived cache and the KDBX is authoritative — but they name
/// *which* key went stale, which is what a client needs to say something
/// truthful to its user.
#[derive(uniffi::Enum, Debug, Clone, Copy, PartialEq, Eq)]
pub enum SidecarRebuildReason {
    /// The sidecar's cached `SQLCipher` mirror key no longer decrypts it,
    /// so the open itself failed. Observable at open by construction.
    StaleDbKey,
    /// The sidecar opened, but its sealed protected fields no longer open
    /// under the session key the field protector produced — the key was
    /// rotated out from under a populated sidecar.
    RotatedSessionKey,
}

/// What discarding the sidecar did to the conflicts with the vault file that
/// nobody had resolved. The file's version in one may have been nowhere else,
/// and the rebuilt sidecar has no conflict to show. Conflicts with other
/// devices come back when they next sync, so they aren't counted.
#[derive(uniffi::Enum, Debug, Clone, Copy, PartialEq, Eq)]
pub enum LostConflicts {
    /// There were none, or nothing was discarded.
    NothingLost,
    /// The conflicts of this many entries went with the sidecar.
    Lost { entries: u32 },
    /// The sidecar couldn't be read to tell. A client says that some may have
    /// been lost, never that none were.
    MayHaveBeenLost,
}

/// The outcome of [`open_vault_self_healing`]: the opened engine, plus
/// why the open had to self-heal a stale sidecar, if it did.
#[derive(uniffi::Record, Debug)]
pub struct SelfHealingOpen {
    /// The opened, ready-to-use engine.
    pub engine: Arc<Engine>,
    /// `Some(reason)` iff the sidecar was discarded + rebuilt from the
    /// KDBX before this open returned; `None` on an ordinary open.
    ///
    /// A client SHOULD log this loudly. A one-off is the expected recovery
    /// from a keystore reset; a *recurring* rebuild is a red flag that the
    /// key material is being lost repeatedly — a deeper problem the
    /// self-heal would otherwise paper over.
    pub rebuilt: Option<SidecarRebuildReason>,
    /// The unresolved conflicts the rebuild lost. A client tells its user of
    /// anything but [`LostConflicts::NothingLost`]. A repair that fails gives
    /// an error and no count, and the next open may find nothing left to count.
    pub lost_conflicts: LostConflicts,
}

/// Open the vault's `SQLCipher` sidecar at `db_path`, self-healing a stale
/// sidecar if necessary.
///
/// Tries an ordinary [`Engine::open`]. If — and only if — that fails
/// because the sidecar's cached key material no longer decrypts it
/// ([`keys_engine::EngineError::is_recoverable_sidecar_failure`]; at open
/// that is exclusively a wrong `SQLCipher` mirror key, never a wrong master
/// password, which this call never sees), the sidecar is treated as the
/// disposable derived cache it is: replaced by one rebuilt from the KDBX at
/// `kdbx_path` under `password` (+ optional `keyfile`). The keystore DB key
/// is preserved across the rebuild (the fresh sidecar is sealed under it).
///
/// Any *other* open failure is surfaced unchanged. A wrong password or
/// corrupt KDBX surfaced by the rebuild's own re-ingest is likewise
/// surfaced — the re-ingest re-gates on the password, so the self-heal can
/// never be an auth bypass. **At most one rebuild per call:** if the
/// post-rebuild open or ingest fails, the real error is returned, never a
/// loop.
/// Nothing else may have `db_path` open, or open it, while a rebuild runs.
///
/// On the happy path (the sidecar opened cleanly) this does NOT ingest —
/// the caller keeps its own skip-vs-ingest decision (the
/// kdbx-state-signature fast path). Only the heal path re-ingests, because
/// a freshly-rebuilt sidecar is empty; it then records the post-ingest
/// signature so the caller's next open still takes the fast path. If that
/// signature write fails *after* a successful rebuild, the call surfaces
/// the error even though the rebuilt sidecar is durable on disk — a soft,
/// self-correcting state: the rebuild's ingest settled the watermark in
/// its own transaction, so the caller's next open finds a clean, unsigned
/// mirror and re-ingests (the same posture as the main `ingest_from_kdbx`
/// path). A nil-root file's rebuild instead leaves the mirror owing its
/// stamped identity, so that next open reconciles with the file — whose
/// identity it already carries — and the owed write lands as usual.
///
/// A rebuild holds the KDBX to the KDF settings the discarded mirror
/// recorded, when it could still read them (a rotated session key); with
/// none readable (a stale database key) only to this process's ceiling. At
/// exactly `approved_kdf` (see [`KdfSettings`]) it derives either way;
/// otherwise [`EngineError::KdfApprovalRequired`], before deriving.
#[uniffi::export(async_runtime = "tokio", default(approved_kdf = None))]
#[allow(clippy::too_many_arguments)]
pub async fn open_vault_self_healing(
    db_path: String,
    kdbx_path: String,
    password: String,
    keyfile: Option<Vec<u8>>,
    key_provider: Arc<dyn VaultDbKeyProvider>,
    field_protector: Arc<dyn VaultFieldProtector>,
    file_watcher: Option<Arc<dyn VaultFileWatcher>>,
    approved_kdf: Option<KdfSettings>,
) -> Result<SelfHealingOpen, EngineError> {
    let pw = SecretString::from(password);
    let keyfile = keyfile.map(Zeroizing::new);
    let approved = crate::kdf::approved_cost(approved_kdf)?;
    tokio::task::spawn_blocking(move || {
        let db = PathBuf::from(&db_path);
        let kdbx = PathBuf::from(&kdbx_path);
        let kp = BridgeDbKeyProvider::new(key_provider);
        // A fresh bridged protector per open (the engine takes it by value).
        let bridged_protector = || -> Arc<dyn keepass_core::protector::FieldProtector> {
            Arc::new(BridgeProtector::new(Arc::clone(&field_protector)))
        };
        // The rebuild half, shared by both stale-key arms: re-gate on the
        // password by unlocking the KDBX first, so a wrong password /
        // corrupt KDBX fails closed HERE and is surfaced as the genuine
        // error, never masked as a heal.
        // `recorded` is the KDF cost the discarded mirror recorded, when it
        // could still be read: the rebuild holds the file to it, as any open
        // would.
        let heal = |reason: SidecarRebuildReason,
                    recorded: Option<eng::KdfCost>,
                    lost_conflicts: LostConflicts|
         -> Result<SelfHealingOpen, EngineError> {
            let (unlocked, read_signature) = crate::kdf::open_vault_file(
                &kdbx,
                &pw,
                keyfile.as_ref(),
                recorded.as_ref(),
                approved.as_ref(),
            )?;
            let (mut inner, _discarded) = eng::Engine::rebuild_local_data(
                &db,
                &kp,
                bridged_protector(),
                engine_file_watcher::bridge(file_watcher.clone()),
                &unlocked,
            )?;
            inner.record_ingested_kdbx_signature(read_signature, &unlocked)?;
            Ok(SelfHealingOpen {
                engine: wrap_engine(inner),
                rebuilt: Some(reason),
                lost_conflicts,
            })
        };

        match eng::Engine::open(
            &db,
            &kp,
            bridged_protector(),
            engine_file_watcher::bridge(file_watcher.clone()),
        ) {
            Ok(inner) => {
                // The sidecar opened, which only proves the `SQLCipher`
                // mirror key is good. Probe the *session* key too, before
                // handing the engine back: a rotated session key leaves
                // every sealed protected field unreadable while the mirror
                // still opens and still carries a matching kdbx-state
                // signature, so a caller's skip-ingest fast path would
                // happily engage on a sidecar it can no longer read. That
                // is the seam where the failure has to be caught — the
                // caller cannot see it, and by the time a reveal or a save
                // surfaces it the caller has already told its user the
                // vault is open.
                //
                // Only `Rotated` heals. A protector that could not produce
                // a key at all is an `Err` here and is surfaced unchanged:
                // "the keystore was momentarily unavailable" must never be
                // answered by discarding the sidecar.
                match inner.session_key_status()? {
                    eng::SessionKeyStatus::Rotated => {
                        let recorded = inner.recorded_kdf_cost()?;
                        let lost = match inner.entries_with_file_conflict().map(u32::try_from) {
                            Ok(Ok(0)) => LostConflicts::NothingLost,
                            Ok(Ok(entries)) => LostConflicts::Lost { entries },
                            Ok(Err(_)) | Err(_) => LostConflicts::MayHaveBeenLost,
                        };
                        drop(inner);
                        heal(SidecarRebuildReason::RotatedSessionKey, recorded, lost)
                    }
                    eng::SessionKeyStatus::Matches | eng::SessionKeyStatus::NoProtectedData => {
                        Ok(SelfHealingOpen {
                            engine: wrap_engine(inner),
                            rebuilt: None,
                            lost_conflicts: LostConflicts::NothingLost,
                        })
                    }
                }
            }
            // The mirror can't be read, nor its recorded cost, nor what it held.
            Err(e) if e.is_recoverable_sidecar_failure() => heal(
                SidecarRebuildReason::StaleDbKey,
                None,
                LostConflicts::MayHaveBeenLost,
            ),
            Err(e) => Err(e.into()),
        }
    })
    .await
    .map_err(|e| EngineError::Internal(format!("join: {e}")))?
}

/// Replace a vault's stale local sidecar with one rebuilt from the canonical
/// KDBX, **keeping** the keystore DB key — the post-open counterpart to
/// [`open_vault_self_healing`].
///
/// A client drives this when it observes — *after* a successful open — that
/// its field-protection (session) key has been rotated out and protected
/// reads have begun to fail (the Secure-Enclave session-key case, which is
/// not observable at open). Like the open-time heal it re-gates on the
/// master password via the KDBX unlock, so a wrong password fails closed.
///
/// Returns the count of stale sidecar files discarded (`>= 1` confirms a
/// populated sidecar was actually torn down, not a no-op on a stale path).
/// The rebuilt sidecar is flushed to disk as the engine handle is dropped.
/// A rebuild that fails before the new sidecar is complete leaves the old one
/// as it was. Nothing else may have `db_path` open, or open it, meanwhile.
///
/// Caller note: this rebuilds from the KDBX, so any local mutation not yet
/// saved back to the KDBX is dropped. That is intrinsic to "re-ingest from
/// the source of truth" and is acceptable for the mid-session SE-failure
/// case (the session was already unusable for protected fields).
/// So is the other version of every held conflict, which may be nowhere else
/// ([`Engine::entries_with_parked_conflict`]): where the mirror can still be
/// read, have those resolved first.
///
/// The rebuild starts from no recorded KDF settings, so it derives the KDBX
/// only within this process's ceiling or at exactly `approved_kdf`. A client
/// can read its engine's `Engine::recorded_kdf` settings before closing it and
/// pass them here, so the rebuild keeps to them.
#[uniffi::export(async_runtime = "tokio", default(approved_kdf = None))]
#[allow(clippy::too_many_arguments)]
pub async fn rebuild_vault_local_data(
    db_path: String,
    kdbx_path: String,
    password: String,
    keyfile: Option<Vec<u8>>,
    key_provider: Arc<dyn VaultDbKeyProvider>,
    field_protector: Arc<dyn VaultFieldProtector>,
    file_watcher: Option<Arc<dyn VaultFileWatcher>>,
    approved_kdf: Option<KdfSettings>,
) -> Result<u32, EngineError> {
    let pw = SecretString::from(password);
    let keyfile = keyfile.map(Zeroizing::new);
    let approved = crate::kdf::approved_cost(approved_kdf)?;
    tokio::task::spawn_blocking(move || {
        let db = PathBuf::from(&db_path);
        let kdbx = PathBuf::from(&kdbx_path);
        let kp = BridgeDbKeyProvider::new(key_provider);
        let fp: Arc<dyn keepass_core::protector::FieldProtector> =
            Arc::new(BridgeProtector::new(field_protector));
        let (unlocked, read_signature) =
            crate::kdf::open_vault_file(&kdbx, &pw, keyfile.as_ref(), None, approved.as_ref())?;
        let (mut inner, discarded) = eng::Engine::rebuild_local_data(
            &db,
            &kp,
            fp,
            engine_file_watcher::bridge(file_watcher),
            &unlocked,
        )?;
        inner.record_ingested_kdbx_signature(read_signature, &unlocked)?;
        drop(inner);
        Ok(discarded)
    })
    .await
    .map_err(|e| EngineError::Internal(format!("join: {e}")))?
}

/// Wrap an opened [`keys_engine::Engine`] in the FFI handle.
fn wrap_engine(inner: eng::Engine) -> Arc<Engine> {
    Arc::new(Engine {
        inner: Mutex::new(Some(inner)),
    })
}

impl Engine {
    /// [`Self::adopt_peer_kdbx`], with whether the copy is settled
    /// ([`keys_engine::PeerCopyIngest`]), and how the engine stood right
    /// after.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn adopt_peer_copy(
        &self,
        owner_id: String,
        peer_kdbx_path: String,
        vault_kdbx_path: String,
        pw: SecretString,
        keyfile: Option<KeyfileBytes>,
        approved_kdf: KdfSettings,
        temp_dir: Option<String>,
    ) -> Result<(eng::PeerCopyIngest, eng::PersistenceState), EngineError> {
        let approved = crate::kdf::cost_of_settings(&approved_kdf)?;
        // The approval covers the vault's own file too, should it already
        // carry the same settings (re-keyed by the same change). The key
        // factors it is lent are zeroising clones.
        self.sync_with_disk_secret(
            PathBuf::from(&vault_kdbx_path),
            pw.clone(),
            keyfile.clone(),
            temp_dir.clone(),
            Some(approved_kdf),
        )
        .await?;
        let composite = tokio::task::spawn_blocking(move || {
            crate::keyfile::composite_for_engine(pw.expose_secret().as_bytes(), keyfile.as_ref())
        })
        .await
        .map_err(|e| EngineError::Internal(format!("join: {e}")))??;
        let peer = PathBuf::from(peer_kdbx_path);
        let vault = PathBuf::from(vault_kdbx_path);
        let temp_dir = temp_dir.map(PathBuf::from);
        self.with_engine_mut(|e| {
            let adopted = e.adopt_peer_kdf(
                &peer,
                &composite,
                &owner_id,
                &approved,
                crate::kdf::ceiling(),
                &vault,
                temp_dir.as_deref(),
            )?;
            // Before anything else can change the mirror or save it.
            Ok((adopted, e.persistence_state()?))
        })
    }
}
