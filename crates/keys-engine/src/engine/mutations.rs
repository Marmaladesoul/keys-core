//! `Engine` mutation methods — entry / group / smart-folder / settings /
//! attachment CRUD plus the history operations. Every method runs inside
//! a transaction, refreshes the relevant `modified_at`, maintains
//! derived columns, and on commit invokes [`Engine::emit`] with a
//! [`ChangeEvent`] so observers see events only for successful
//! mutations.

use keepass_core::crypto::compression::DEFAULT_LIMIT_BYTES;
use secrecy::SecretString;
use uuid::Uuid;

use crate::error::EngineError;
use crate::events::{ChangeEvent, EntryDeletionInfo, EntryMove, GroupDeletionInfo, GroupMove};
use crate::history_version::HistoryVersionId;
use crate::model::{
    AttachmentEdits, CreatedEntry, EntryRevision, EntrySave, EntryUpdate, GroupDiscardFate,
    GroupDiscardPlan, GroupRestore, GroupRestorePlacement, GroupUpdate, HistoricEntry,
    NewEntryFields, NewGroupFields, PermanentDelete, SaveOutcome,
};
use crate::mutations::{self, RecycleEntryOutcome};
use crate::portable::PortableEntry;

use super::Engine;

impl Engine {
    // ────────────────────────────────────────────────────────────────────
    // Mutation API — Phase 4 tasks 4.1 / 4.3.
    //
    // Every mutation runs inside a single transaction, refreshes the
    // relevant `modified_at`, and maintains derived columns. After the
    // commit returns, each method invokes [`Engine::emit`] with the
    // appropriate [`ChangeEvent`]; observers see events only for
    // successful mutations (failed mutations roll back and never emit).
    // ────────────────────────────────────────────────────────────────────

    /// Create a new entry in `group_uuid`. Returns the new entry's
    /// freshly-generated UUID.
    ///
    /// `created_at`, `modified_at`, and `accessed_at` are all set to the
    /// current wall-clock time. The canonical Password slot is
    /// AES-GCM-sealed under a fresh session key from the configured
    /// [`keepass_core::protector::FieldProtector`] and stored in `entry_protected`. Protected
    /// custom fields take the same path; non-protected ones land in
    /// `entry_custom_field`. Tags are trimmed + de-duplicated before
    /// insert.
    ///
    /// # Errors
    ///
    /// - [`EngineError::ReservedFieldName`] if a custom field takes a
    ///   standard field's name or one a KDBX file can't hold; nothing is
    ///   written.
    /// - [`EngineError::NotFound`] (`entity = "group"`) if no group with
    ///   `group_uuid` exists.
    /// - [`EngineError::Wrap`] / [`EngineError::SessionKey`] on wrap
    ///   failure.
    /// - [`EngineError::Sqlite`] on insert failure.
    pub fn create_entry(
        &mut self,
        group_uuid: Uuid,
        fields: NewEntryFields,
    ) -> Result<Uuid, EngineError> {
        let now = self.now_ms();
        let new_uuid = self.next_uuid();
        let result = mutations::create_entry(
            &mut self.conn,
            &self.fingerprint_key,
            &*self.field_protector,
            group_uuid,
            fields,
            now,
            new_uuid,
        )?;
        self.emit(ChangeEvent::EntriesAdded(vec![result]));
        Ok(result)
    }

    /// Create a new entry in `group_uuid` together with an initial set of
    /// attachments, in ONE transaction: the entry and its files land
    /// together, or nothing does. Returns the new entry's UUID and its
    /// [`EntryRevision`], so the caller's next save bases on the revision
    /// without a re-read.
    ///
    /// Fields are written exactly as [`Engine::create_entry`] writes them,
    /// then each `attachments.put` file is added (upsert by name). A new
    /// entry holds nothing to remove.
    ///
    /// Emits [`ChangeEvent::EntriesAdded`] for the new uuid.
    ///
    /// # Errors
    ///
    /// - [`EngineError::ReservedFieldName`] if a custom field takes a
    ///   standard field's name; nothing is written.
    /// - [`EngineError::AttachmentNotFound`] if `attachments.remove` is
    ///   non-empty (a new entry holds no files to remove).
    /// - [`EngineError::ConflictingAttachmentEdit`] if a name is repeated
    ///   in `attachments.put`.
    /// - [`EngineError::UnstorableAttachmentName`] if a `put` name has a
    ///   character a vault file can't store; nothing is written.
    /// - [`EngineError::VaultTooLarge`] if the files don't fit; nothing is
    ///   written and no entry is created.
    /// - [`EngineError::NotFound`] (`entity = "group"`) if no group matches.
    /// - [`EngineError::Wrap`] / [`EngineError::SessionKey`] on wrap failure.
    /// - [`EngineError::Sqlite`] on insert failure.
    pub fn create_entry_with_attachments(
        &mut self,
        group_uuid: Uuid,
        fields: NewEntryFields,
        attachments: AttachmentEdits,
    ) -> Result<CreatedEntry, EngineError> {
        let now = self.now_ms();
        let new_uuid = self.next_uuid();
        let (uuid, revision, _) = mutations::create_entry_with_attachments(
            &mut self.conn,
            &self.fingerprint_key,
            &*self.field_protector,
            group_uuid,
            fields,
            None,
            attachments,
            now,
            new_uuid,
            false,
            None,
            DEFAULT_LIMIT_BYTES,
        )?;
        self.emit(ChangeEvent::EntriesAdded(vec![uuid]));
        Ok(CreatedEntry { uuid, revision })
    }

    /// Serialise an entry into a [`PortableEntry`] suitable for
    /// importing into a different (or the same) database via
    /// [`Engine::import_entry`].
    ///
    /// Read-only on the source: reveals every protected field through
    /// this engine's [`keepass_core::protector::FieldProtector`], copies attachment bytes out of
    /// the content-addressed pool, and — when the entry references a
    /// custom icon — pulls the icon's PNG bytes so the target can
    /// rehome it under its own UUID rather than inheriting a dangling
    /// reference into a pool it doesn't share.
    ///
    /// The carrier is **in-process only**: it isn't serialised across
    /// the wire and the protected-field plaintext sits in
    /// [`SecretString`]s that zero on drop. The
    /// expected flow is
    /// `source.export_entry(uuid)` → `target.import_entry(carrier, …)` →
    /// `source.delete_entry(uuid)` in one breath.
    ///
    /// # Errors
    ///
    /// - [`EngineError::NotFound`] (`entity = "entry"`) if no row
    ///   matches.
    /// - [`EngineError::Reveal`] if any protected-field unwrap fails.
    /// - [`EngineError::Sqlite`] on query failure.
    pub fn export_entry(&self, entry_uuid: Uuid) -> Result<PortableEntry, EngineError> {
        crate::portable::export_entry(&self.conn, &*self.field_protector, entry_uuid)
    }

    /// Insert a [`PortableEntry`] (produced by [`Engine::export_entry`])
    /// under `target_group_uuid` as a brand new entry. Returns the
    /// freshly-minted UUID.
    ///
    /// Reuses the same atomic core as [`Engine::create_entry`] so the
    /// fields, expiry and every attachment land in one transaction —
    /// all of it or none of it. Derived columns (URL host, password
    /// strength, fingerprint, `has_totp`) are recomputed against the
    /// target's per-vault fingerprint key and every protected slot is
    /// re-sealed under the target's
    /// [`keepass_core::protector::FieldProtector`].
    ///
    /// Attachment names ride through verbatim, including any a fresh add
    /// would refuse as unstorable: a move must not drop a file the
    /// source vault already holds (same exemption as history restore and
    /// peer ingest). Field keys are still validated, so a reserved key
    /// refuses the move before any entry data is written.
    ///
    /// **Custom-icon rehoming.** If the carrier ferries
    /// `custom_icon_png` bytes, they land in the target's icon pool
    /// via SHA-256 dedup ([`Engine::add_custom_icon`]); the resulting
    /// entry's `icon_custom_uuid` points at the target's pool. A
    /// carrier with `IconRef::Custom` but no PNG is rejected with
    /// [`EngineError::NotFound`] (`entity = "custom_icon"`) — silently
    /// downgrading would corrupt the user's intent.
    ///
    /// **Timestamps.** `created_at` / `modified_at` / `accessed_at`
    /// stamp `now` (matching `create_entry`'s usual semantics);
    /// `expires_at` is preserved when present.
    ///
    /// Emits [`ChangeEvent::EntriesAdded`] for the new uuid (via
    /// `create_entry_with_attachments`), and — when the icon pool grew —
    /// [`ChangeEvent::MetaUpdated`] for `meta.custom_icons`.
    ///
    /// # Errors
    ///
    /// - [`EngineError::NotFound`] (`entity = "group"`) if
    ///   `target_group_uuid` doesn't match a group row in the target.
    /// - [`EngineError::NotFound`] (`entity = "custom_icon"`) if the
    ///   carrier promised a custom icon but didn't supply its bytes.
    /// - [`EngineError::ReservedFieldName`] if a carried field key is one
    ///   the model reserves; the move is refused before anything is written
    ///   (the custom icon is rehomed inside the create transaction).
    /// - [`EngineError::ConflictingAttachmentEdit`] if the carrier names
    ///   the same attachment twice.
    /// - [`EngineError::VaultTooLarge`] if its attachments don't fit;
    ///   nothing is written.
    /// - [`EngineError::Wrap`] / [`EngineError::SessionKey`] on wrap
    ///   failure.
    /// - [`EngineError::Sqlite`] on insert failure.
    pub fn import_entry(
        &mut self,
        portable: PortableEntry,
        target_group_uuid: Uuid,
    ) -> Result<Uuid, EngineError> {
        let now = self.now_ms();
        let entry_uuid = self.next_uuid();
        let (new_uuid, icon_inserted) = crate::portable::import_entry(
            &mut self.conn,
            &self.fingerprint_key,
            &*self.field_protector,
            target_group_uuid,
            portable,
            now,
            entry_uuid,
            DEFAULT_LIMIT_BYTES,
        )?;
        self.emit(ChangeEvent::EntriesAdded(vec![new_uuid]));
        if icon_inserted {
            self.emit(ChangeEvent::MetaUpdated {
                keys: vec![crate::meta::KEY_CUSTOM_ICONS.to_string()],
            });
        }
        Ok(new_uuid)
    }

    /// Update an existing entry. Each field of `update` is `Option`:
    /// `None` leaves it alone, `Some(value)` writes it.
    ///
    /// Setting `password` re-wraps the canonical Password slot and
    /// refreshes `password_strength_bucket`, `password_entropy`, and
    /// `password_fingerprint`. Setting `url` refreshes `url_host`.
    /// A patch that changes something archives ONE history snapshot and
    /// bumps `modified_at`; a patch that changes nothing (every field it
    /// sets already holds that value) is a no-op — no snapshot, no bump, no
    /// event, and the vault owes no write.
    ///
    /// # Errors
    ///
    /// - [`EngineError::NotFound`] (`entity = "entry"`) if no row matches.
    /// - [`EngineError::Wrap`] / [`EngineError::SessionKey`] on wrap
    ///   failure (only when `password` is updated).
    /// - [`EngineError::Sqlite`] on update failure.
    pub fn update_entry(&mut self, uuid: Uuid, update: EntryUpdate) -> Result<(), EngineError> {
        let now = self.now_ms();
        let changed = mutations::update_entry(
            &mut self.conn,
            &self.fingerprint_key,
            &*self.field_protector,
            uuid,
            update,
            now,
        )?;
        if changed {
            crate::reconcile::sweep_conflict_rows_after_commit(self, uuid);
            self.emit(ChangeEvent::EntriesUpdated(vec![uuid]));
        }
        Ok(())
    }

    /// Save the full desired state of an entry in ONE transaction with
    /// AT MOST ONE history snapshot.
    ///
    /// The single funnel for the entry editor's "Save": it replaces the
    /// old sequence of per-field engine mutations (each of which pushed
    /// its own `<History>` snapshot) so one logical save archives one
    /// history record regardless of how many custom fields the entry
    /// carries. Standard fields, icon, expiry, the canonical Password
    /// slot, the full custom-field set (replace-all), and tags
    /// (set-semantics) are all applied; `password_strength_bucket`,
    /// `password_entropy`, `password_fingerprint`, `url_host`, and
    /// `has_totp` are recomputed. `modified_at` is bumped.
    ///
    /// A save that changes the entry archives exactly one snapshot of its
    /// pre-save state and bumps `modified_at`. A save whose content equals
    /// the entry's current content is a no-op: no snapshot, no bump, no
    /// event, and the vault owes no write. See [`crate::EntrySave`] for the
    /// field contract.
    ///
    /// Emits [`ChangeEvent::EntriesUpdated`] for `uuid` when the save
    /// changed it.
    ///
    /// # Errors
    ///
    /// - [`EngineError::ReservedFieldName`] if a custom field takes a
    ///   standard field's name or one a KDBX file can't hold; nothing is
    ///   written.
    /// - [`EngineError::EntryChangedSinceRead`] if the entry's revision is
    ///   no longer `save.base_revision`; nothing is written.
    /// - [`EngineError::NotFound`] (`entity = "entry"`) if no row matches.
    /// - [`EngineError::Wrap`] / [`EngineError::SessionKey`] on wrap
    ///   failure.
    /// - [`EngineError::Sqlite`] on storage failure.
    pub fn save_entry(&mut self, uuid: Uuid, save: EntrySave) -> Result<(), EngineError> {
        let now = self.now_ms();
        let changed = mutations::save_entry(
            &mut self.conn,
            &self.fingerprint_key,
            &*self.field_protector,
            uuid,
            save,
            now,
        )?;
        if changed {
            crate::reconcile::sweep_conflict_rows_after_commit(self, uuid);
            self.emit(ChangeEvent::EntriesUpdated(vec![uuid]));
        }
        Ok(())
    }

    /// Save an entry's fields and a set of attachment edits in ONE
    /// transaction, under AT MOST ONE history snapshot — the all-or-none
    /// funnel the editor drives when a save touches attachments too.
    /// Returns a [`SaveOutcome`]. Its `revision` is of exactly what this
    /// call saved, computed inside the save's transaction (so it predates
    /// any conflict this save then dissolves), usable as the next save's
    /// `base_revision` without a re-read; a no-op save returns the unchanged
    /// revision. If a post-save sweep adopts a peer's other, non-clashing
    /// change, the next save on this revision is correctly refused rather
    /// than silently overwriting the adopted value. Its `conflicts_unsettled`
    /// is `true` only when the save committed but the post-save conflict
    /// sweep could not finish; the save is durable regardless and the sweep
    /// retries on the next reconcile pass (see [`SaveOutcome`]).
    ///
    /// The field edits are applied exactly as [`Engine::save_entry`]
    /// applies them; `attachments.put` files are added-or-replaced by name
    /// and `attachments.remove` files are unlinked, all before the single
    /// snapshot — so one logical save archives one history record whether
    /// it changed fields, files, or both. The pre-save snapshot captures
    /// the entry's old attachments, so a `put` that replaces a file keeps
    /// the replaced original in history.
    ///
    /// `save.base_revision` already covers the entry's attachments, so a
    /// file another device changed under the same name since the read is
    /// refused by the revision check, not overwritten.
    ///
    /// Emits [`ChangeEvent::EntriesUpdated`] for `uuid` when the save
    /// changed it, and [`ChangeEvent::AttachmentsChanged`] when it also
    /// carried attachment edits.
    ///
    /// # Errors
    ///
    /// - [`EngineError::ReservedFieldName`] if a custom field takes a
    ///   standard field's name; nothing is written.
    /// - [`EngineError::EntryChangedSinceRead`] if the entry's revision is
    ///   no longer `save.base_revision`; nothing is written.
    /// - [`EngineError::AttachmentNotFound`] if a `remove` names a file the
    ///   entry doesn't hold; nothing is written.
    /// - [`EngineError::ConflictingAttachmentEdit`] if a name is repeated
    ///   in `put`, or appears in both `put` and `remove`; nothing is
    ///   written.
    /// - [`EngineError::UnstorableAttachmentName`] if a `put` name has a
    ///   character a vault file can't store; nothing is written.
    /// - [`EngineError::VaultTooLarge`] if the files don't fit; nothing is
    ///   written.
    /// - [`EngineError::NotFound`] (`entity = "entry"`) if no row matches.
    /// - [`EngineError::Wrap`] / [`EngineError::SessionKey`] on wrap failure.
    /// - [`EngineError::Sqlite`] on storage failure.
    pub fn save_entry_with_attachments(
        &mut self,
        uuid: Uuid,
        save: EntrySave,
        attachments: AttachmentEdits,
    ) -> Result<SaveOutcome, EngineError> {
        let now = self.now_ms();
        let touched_attachments = !attachments.put.is_empty() || !attachments.remove.is_empty();
        // `revision` is computed inside the save's transaction — of exactly
        // what this call saved, read before `reconcile_conflict_rows` could
        // adopt a peer's other, non-clashing change. Returning this (not a
        // fresh read) stops the next save basing on an adopted value the
        // caller never saw and silently overwriting it.
        let (changed, revision) = mutations::save_entry_with_attachments(
            &mut self.conn,
            &self.fingerprint_key,
            &*self.field_protector,
            uuid,
            save,
            attachments,
            now,
            DEFAULT_LIMIT_BYTES,
        )?;
        let mut conflicts_unsettled = false;
        if changed {
            // The save has committed. The post-save conflict sweep is a
            // separate, best-effort step: if it can't finish, the save still
            // stands and the still-held conflict is swept by a later
            // reconcile pass. Report that in the outcome rather than failing
            // a committed save — and don't swallow it. "Could not finish"
            // is either an error, or an abandoned settle (another connection
            // moved the mirror mid-settle, leaving rows parked); both set
            // the flag.
            conflicts_unsettled =
                crate::reconcile::reconcile_conflict_rows(self, uuid).unwrap_or(true);
            self.emit(ChangeEvent::EntriesUpdated(vec![uuid]));
            if touched_attachments {
                self.emit(ChangeEvent::AttachmentsChanged(vec![uuid]));
            }
        }
        Ok(SaveOutcome {
            revision,
            conflicts_unsettled,
        })
    }

    /// The entry's current [`EntryRevision`], to pass as a save's
    /// `base_revision`. Read it *before* the state an editor shows: a
    /// change landing between the reads then gets the save refused, where
    /// the other order would let the save overwrite it.
    ///
    /// # Errors
    ///
    /// - [`EngineError::NotFound`] (`entity = "entry"`) if no row matches.
    /// - [`EngineError::SessionKey`] / [`EngineError::Sqlite`] on failure.
    pub fn entry_revision(&mut self, uuid: Uuid) -> Result<EntryRevision, EngineError> {
        mutations::entry_revision(
            &mut self.conn,
            &self.fingerprint_key,
            &*self.field_protector,
            uuid,
        )
    }

    /// Soft-delete an entry: set `is_recycled = 1` and move to the
    /// recycle bin group. When the bin is enabled but none is designated,
    /// the bin group is minted first and announced with
    /// [`ChangeEvent::GroupsAdded`] ahead of
    /// [`ChangeEvent::EntriesRecycled`].
    ///
    /// With no bin and none kept, the entry can only be deleted permanently.
    /// `permanent` says whether that may happen: [`PermanentDelete::Allow`]
    /// deletes it as [`Engine::delete_entry`] does, announced with
    /// [`ChangeEvent::EntriesDeleted`].
    ///
    /// # Errors
    ///
    /// - [`EngineError::WouldDeletePermanently`] if the vault has no bin and
    ///   keeps none, and `permanent` is [`PermanentDelete::Refuse`]. Nothing
    ///   was written.
    /// - [`EngineError::NotFound`] (`entity = "entry"`) if no row matches.
    /// - [`EngineError::Sqlite`] on update failure.
    pub fn recycle_entry(
        &mut self,
        uuid: Uuid,
        permanent: PermanentDelete,
    ) -> Result<(), EngineError> {
        let bin_before = self.recycle_bin_uuid()?;
        let now = self.now_ms();
        let outcome = mutations::recycle_entry(&mut self.conn, uuid, permanent, now)?;
        crate::reconcile::sweep_conflict_rows_after_commit(self, uuid);
        match outcome {
            RecycleEntryOutcome::InRecycleBin => {
                self.announce_minted_bin(bin_before.as_deref())?;
                self.emit(ChangeEvent::EntriesRecycled(vec![uuid]));
            }
            RecycleEntryOutcome::DeletedPermanently(deleted) => {
                self.emit(ChangeEvent::EntriesDeleted(vec![EntryDeletionInfo {
                    uuid,
                    previous_group: deleted.previous_group,
                }]));
            }
        }
        Ok(())
    }

    /// Ensure a recycle bin group exists when the bin is enabled but none
    /// is designated — call this once when a vault is first added so Keys
    /// never carries an enabled-but-binless vault into use or sync. Replicas
    /// of a vault in the same state mint the same bin group (its uuid derives
    /// from the root group's), so devices that each add the vault before
    /// pairing end up with one bin. Idempotent: a no-op when a bin is
    /// designated or the bin is disabled. Returns the bin uuid if one
    /// exists/was created.
    ///
    /// # Errors
    ///
    /// - [`EngineError::Sqlite`] on insert/update failure.
    pub fn ensure_recycle_bin(&mut self) -> Result<Option<String>, EngineError> {
        let bin_before = self.recycle_bin_uuid()?;
        let now = self.now_ms();
        let bin = mutations::ensure_recycle_bin(&mut self.conn, now)?;
        self.announce_minted_bin(bin_before.as_deref())?;
        Ok(bin)
    }

    /// Emit [`ChangeEvent::GroupsAdded`] for the recycle bin when a mutation
    /// just minted it: the vault had no designated bin before (`bin_before`)
    /// and has one now.
    fn announce_minted_bin(&mut self, bin_before: Option<&str>) -> Result<(), EngineError> {
        if bin_before.is_some() {
            return Ok(());
        }
        if let Some(uuid) = self
            .recycle_bin_uuid()?
            .as_deref()
            .and_then(|s| Uuid::parse_str(s).ok())
        {
            self.emit(ChangeEvent::GroupsAdded(vec![uuid]));
        }
        Ok(())
    }

    /// Restore a recycled entry: clear `is_recycled` AND move it out of
    /// the Trash, back to its recorded previous parent (KDBX 4.1
    /// `<PreviousParentGroup>`) when that group still exists outside the
    /// bin subtree, else to the vault root — `KeePassXC`'s semantics. A
    /// no-op (bar clearing a stale flag) on an entry that is not in the
    /// Trash: restoring a live entry must never relocate it.
    ///
    /// # Errors
    ///
    /// - [`EngineError::NotFound`] (`entity = "entry"`) if no row matches.
    /// - [`EngineError::Sqlite`] on update failure.
    pub fn restore_entry(&mut self, uuid: Uuid) -> Result<(), EngineError> {
        let now = self.now_ms();
        mutations::restore_entry(&mut self.conn, uuid, now)?;
        self.emit(ChangeEvent::EntriesRestored(vec![uuid]));
        Ok(())
    }

    /// Hard-delete an entry. Cascades remove all `entry_protected`,
    /// `entry_attachment`, `entry_custom_field`, `entry_history`, and
    /// `entry_tag` rows (per schema FK `ON DELETE CASCADE`).
    /// Attachment blobs in `attachment_blob` are content-addressed and
    /// shared; they're not garbage-collected here.
    ///
    /// # Errors
    ///
    /// - [`EngineError::NotFound`] (`entity = "entry"`) if no row matches.
    /// - [`EngineError::Sqlite`] on delete failure.
    pub fn delete_entry(&mut self, uuid: Uuid) -> Result<(), EngineError> {
        let now = self.now_ms();
        let outcome = mutations::delete_entry(&mut self.conn, uuid, now)?;
        // Entry gone → its parked conflict rows are orphans (Finding #11);
        // reconcile drops them so the badge doesn't haunt a deleted entry.
        crate::reconcile::sweep_conflict_rows_after_commit(self, uuid);
        self.emit(ChangeEvent::EntriesDeleted(vec![EntryDeletionInfo {
            uuid,
            previous_group: outcome.previous_group,
        }]));
        Ok(())
    }

    /// Move an entry to a different group.
    ///
    /// # Errors
    ///
    /// - [`EngineError::NotFound`] (`entity = "entry"` or `"group"`).
    /// - [`EngineError::Sqlite`] on update failure.
    pub fn move_entry(&mut self, uuid: Uuid, new_group_uuid: Uuid) -> Result<(), EngineError> {
        let now = self.now_ms();
        let outcome = mutations::move_entry(&mut self.conn, uuid, new_group_uuid, now)?;
        self.emit(ChangeEvent::EntriesMoved(vec![EntryMove {
            uuid,
            from_group: outcome.from_group,
            to_group: outcome.to_group,
        }]));
        Ok(())
    }

    /// Set the value of a protected field (canonical `Password` slot
    /// or a named protected custom field). UPSERTs `entry_protected`.
    /// When `field_name == "Password"`, refreshes strength / entropy /
    /// fingerprint columns.
    ///
    /// # Errors
    ///
    /// - [`EngineError::ReservedFieldName`] for `Title`, `UserName`, `URL`
    ///   or `Notes`, which are not protected custom fields, or a name a KDBX
    ///   file can't hold.
    /// - [`EngineError::NotFound`] (`entity = "entry"`).
    /// - [`EngineError::Wrap`] / [`EngineError::SessionKey`].
    pub fn set_protected_field(
        &mut self,
        uuid: Uuid,
        field_name: &str,
        plaintext: SecretString,
    ) -> Result<(), EngineError> {
        let now = self.now_ms();
        mutations::set_protected_field(
            &mut self.conn,
            &self.fingerprint_key,
            &*self.field_protector,
            uuid,
            field_name,
            plaintext,
            now,
        )?;
        crate::reconcile::sweep_conflict_rows_after_commit(self, uuid);
        self.emit(ChangeEvent::ProtectedFieldChanged {
            entry_uuid: uuid,
            field_name: field_name.to_owned(),
        });
        Ok(())
    }

    /// Set the value of a non-protected custom field. UPSERTs
    /// `entry_custom_field`.
    ///
    /// # Errors
    ///
    /// - [`EngineError::ReservedFieldName`] for a standard field's name or
    ///   one a KDBX file can't hold.
    /// - [`EngineError::NotFound`] (`entity = "entry"`).
    /// - [`EngineError::Sqlite`].
    pub fn set_non_protected_custom_field(
        &mut self,
        uuid: Uuid,
        field_name: &str,
        value: &str,
    ) -> Result<(), EngineError> {
        let now = self.now_ms();
        mutations::set_non_protected_custom_field(&mut self.conn, uuid, field_name, value, now)?;
        crate::reconcile::sweep_conflict_rows_after_commit(self, uuid);
        self.emit(ChangeEvent::EntriesUpdated(vec![uuid]));
        Ok(())
    }

    /// Remove a custom field by name. Deletes from whichever of
    /// `entry_protected` / `entry_custom_field` the field lives in.
    /// No error if the field doesn't exist (idempotent removal).
    ///
    /// Refuses to delete the canonical `Password` slot — that would
    /// leave reveal callers with no row to read.
    ///
    /// # Errors
    ///
    /// - [`EngineError::NotFound`] (`entity = "entry"`) if no row matches,
    ///   or `entity = "custom_field"` if `field_name == "Password"`.
    /// - [`EngineError::Sqlite`].
    pub fn remove_custom_field(&mut self, uuid: Uuid, field_name: &str) -> Result<(), EngineError> {
        let now = self.now_ms();
        mutations::remove_custom_field(&mut self.conn, uuid, field_name, now)?;
        crate::reconcile::sweep_conflict_rows_after_commit(self, uuid);
        self.emit(ChangeEvent::EntriesUpdated(vec![uuid]));
        Ok(())
    }

    /// Replace the entry's tags wholesale. Inputs are trimmed and
    /// de-duplicated.
    ///
    /// # Errors
    ///
    /// - [`EngineError::NotFound`] (`entity = "entry"`).
    /// - [`EngineError::Sqlite`].
    pub fn set_tags(&mut self, uuid: Uuid, tags: Vec<String>) -> Result<(), EngineError> {
        let now = self.now_ms();
        mutations::set_tags(&mut self.conn, uuid, tags, now)?;
        crate::reconcile::sweep_conflict_rows_after_commit(self, uuid);
        // Two events: the tag set changed (`TagsChanged`), and the
        // entry's `modified_at` was bumped (`EntriesUpdated`). Frontends
        // that only care about tag indices subscribe to the first;
        // entry-row observers subscribe to the second. Cheap to fire
        // both, no need to make the observer reason about overlap.
        self.emit(ChangeEvent::TagsChanged(vec![uuid]));
        self.emit(ChangeEvent::EntriesUpdated(vec![uuid]));
        Ok(())
    }

    /// Attach a file: [`Self::set_attachment`], taking the bytes.
    ///
    /// # Errors
    ///
    /// As [`Self::set_attachment`].
    #[allow(clippy::needless_pass_by_value)]
    pub fn attach_file(
        &mut self,
        uuid: Uuid,
        name: &str,
        bytes: Vec<u8>,
    ) -> Result<(), EngineError> {
        self.set_attachment(uuid, name, &bytes)
    }

    /// Add or replace an attachment by name. The blob lands in the
    /// content-addressed pool (dedup'd by SHA-256); re-using a name
    /// re-points the link at the new bytes. History snapshots first,
    /// like every entry mutation.
    ///
    /// # Errors
    ///
    /// - [`EngineError::NotFound`] (`entity = "entry"`).
    /// - [`EngineError::UnstorableAttachmentName`] if `name` has a character a
    ///   vault file can't store; nothing is written.
    /// - [`EngineError::VaultTooLarge`] if the vault's attachments, those
    ///   only old versions hold included, would be more than a vault file
    ///   can hold. Nothing is written.
    /// - [`EngineError::Sqlite`].
    pub fn set_attachment(
        &mut self,
        uuid: Uuid,
        name: &str,
        bytes: &[u8],
    ) -> Result<(), EngineError> {
        let now = self.now_ms();
        mutations::set_attachment(&mut self.conn, uuid, name, bytes, now, DEFAULT_LIMIT_BYTES)?;
        crate::reconcile::sweep_conflict_rows_after_commit(self, uuid);
        self.emit(ChangeEvent::AttachmentsChanged(vec![uuid]));
        Ok(())
    }

    /// Remove an attachment by name. The underlying `attachment_blob`
    /// row is left in place (content-addressed and potentially shared).
    ///
    /// # Errors
    ///
    /// - [`EngineError::NotFound`] (`entity = "entry"`).
    /// - [`EngineError::Sqlite`].
    pub fn remove_attachment(&mut self, uuid: Uuid, name: &str) -> Result<(), EngineError> {
        let now = self.now_ms();
        mutations::remove_attachment(&mut self.conn, uuid, name, now)?;
        crate::reconcile::sweep_conflict_rows_after_commit(self, uuid);
        self.emit(ChangeEvent::AttachmentsChanged(vec![uuid]));
        Ok(())
    }

    /// Create a new group under `parent_uuid`. Returns the new uuid.
    ///
    /// # Errors
    ///
    /// - [`EngineError::NotFound`] (`entity = "group"`) if the parent
    ///   doesn't exist.
    /// - [`EngineError::GroupTooDeep`] if the parent already sits at the
    ///   deepest level a vault file can hold; nothing is written.
    /// - [`EngineError::Projection`] (`SchemaInvariant`) if the parent's
    ///   ancestors loop without reaching the root (a damaged mirror).
    /// - [`EngineError::Sqlite`].
    pub fn create_group(
        &mut self,
        parent_uuid: Uuid,
        fields: NewGroupFields,
    ) -> Result<Uuid, EngineError> {
        let now = self.now_ms();
        let new_uuid = self.next_uuid();
        let uuid = mutations::create_group(&mut self.conn, parent_uuid, fields, now, new_uuid)?;
        self.emit(ChangeEvent::GroupsAdded(vec![uuid]));
        Ok(uuid)
    }

    /// Update an existing group. Patch shape: `None` leaves alone,
    /// `Some(value)` writes.
    ///
    /// # Errors
    ///
    /// - [`EngineError::NotFound`] (`entity = "group"`).
    /// - [`EngineError::Sqlite`].
    pub fn update_group(&mut self, uuid: Uuid, update: GroupUpdate) -> Result<(), EngineError> {
        let now = self.now_ms();
        mutations::update_group(&mut self.conn, uuid, update, now)?;
        self.emit(ChangeEvent::GroupsUpdated(vec![uuid]));
        Ok(())
    }

    /// Soft-recycle a group: move it under the database's recycle bin
    /// group. KDBX UX is "move, not delete"; this matches that.
    ///
    /// If no recycle-bin group exists, returns
    /// [`EngineError::NotFound`] (`entity = "recycle_bin"`). The engine
    /// deliberately does not auto-create a bin — that's a frontend
    /// decision. Callers wanting hard removal use [`Engine::delete_group`].
    ///
    /// Direct child entries of this group are not touched; they're
    /// implicitly recycled by virtue of having a recycled ancestor.
    ///
    /// # Errors
    ///
    /// - [`EngineError::NotFound`] (`entity = "group"` or
    ///   `"recycle_bin"`).
    /// - [`EngineError::CycleDetected`] for the bin itself, the root, or
    ///   any group that contains the bin: a recycle is a
    ///   [`Engine::move_group`] into the bin, under the same rules, and is
    ///   stamped as a move (`location_changed_at`) the same way.
    /// - [`EngineError::GroupTooDeep`] if the group's subtree under the bin
    ///   would nest deeper than a vault file can hold.
    /// - [`EngineError::Projection`] (`SchemaInvariant`) if the bin's
    ///   ancestors loop without reaching the root (a damaged mirror).
    /// - [`EngineError::Sqlite`].
    pub fn recycle_group(&mut self, uuid: Uuid) -> Result<(), EngineError> {
        let now = self.now_ms();
        mutations::recycle_group(&mut self.conn, uuid, now)?;
        // Only the group event fires — descendant entries and groups
        // are implicitly recycled by sitting under a recycled ancestor.
        // Frontends listening on group events know to re-query their
        // subtree views; emitting per-descendant events would force
        // every observer to consume them even when they don't care.
        self.emit(ChangeEvent::GroupsRecycled(vec![uuid]));
        Ok(())
    }

    /// Restore a group, with its subtree, out of the Recycle Bin. Under
    /// `new_parent_uuid` when the caller chooses one; otherwise a group
    /// directly in the bin goes back under the group it came from (its
    /// recorded KDBX 4.1 `<PreviousParentGroup>`) when that still exists
    /// outside the bin, and anything else (a group nested under a deleted
    /// group included) goes to the top level. With no parent chosen, a group
    /// not inside the bin (the bin itself included) stays where it is and
    /// nothing is written.
    ///
    /// Returns where the group went and why, so a client can say so: in
    /// particular [`GroupRestorePlacement::TopLevelOriginalUnavailable`] when
    /// the original was gone or in the bin.
    ///
    /// Emits [`ChangeEvent::GroupsRestored`] unless nothing moved.
    ///
    /// # Errors
    ///
    /// - [`EngineError::NotFound`] (`entity = "group"`).
    /// - [`EngineError::CycleDetected`] for the root, or if the destination
    ///   is the group itself or a descendant.
    /// - [`EngineError::GroupTooDeep`] if the group's subtree under the
    ///   destination would nest deeper than a vault file can hold.
    /// - [`EngineError::Sqlite`].
    pub fn restore_group(
        &mut self,
        uuid: Uuid,
        new_parent_uuid: Option<Uuid>,
    ) -> Result<GroupRestore, EngineError> {
        let now = self.now_ms();
        let restore = mutations::restore_group(&mut self.conn, uuid, new_parent_uuid, now)?;
        // Same shape as recycle — emit only the group event. Descendant
        // recycle status is determined by ancestor walk, not a column,
        // so there's nothing to fan out per row.
        if restore.placement != GroupRestorePlacement::NotInBin {
            self.emit(ChangeEvent::GroupsRestored(vec![uuid]));
        }
        Ok(restore)
    }

    /// Hard-delete a group and every descendant group + entry.
    ///
    /// The schema does not declare `ON DELETE CASCADE` on the group
    /// self-FK or on `entry.group_uuid`, so the engine walks the
    /// subtree itself. Entry child tables cascade off `entry`.
    ///
    /// Reconciles each cascade-deleted entry's parked conflict rows like
    /// [`Engine::delete_entry`] / [`Engine::empty_recycle_bin`] so a
    /// now-orphaned conflict can't leave a ghost badge: `conflict_entry`
    /// has no FK to `entry`, so the cascade removes the entry's own child
    /// tables but not its parked conflict rows (Finding #11).
    ///
    /// # Errors
    ///
    /// - [`EngineError::NotFound`] (`entity = "group"`).
    /// - [`EngineError::Sqlite`].
    pub fn delete_group(&mut self, uuid: Uuid) -> Result<(), EngineError> {
        let now = self.now_ms();
        let outcome = mutations::delete_group(&mut self.conn, uuid, now)?;
        // Each cascade-deleted entry's parked conflict rows are now orphans;
        // drop them so the badge doesn't haunt a deleted entry (mirrors
        // `delete_entry` / `empty_recycle_bin`). Cheap when an entry has no
        // parked rows (the common case).
        for uuid in self.emit_delete_cascade(outcome) {
            crate::reconcile::sweep_conflict_rows_after_commit(self, uuid);
        }
        Ok(())
    }

    /// Emit a group-delete cascade's events and return the deleted entries'
    /// uuids. One combined `EntriesDeleted` and one combined `GroupsDeleted`
    /// covering the whole cascade, each only when it has something: entries
    /// first, then groups, leaves-up, mirroring the delete order inside the
    /// transaction.
    fn emit_delete_cascade(&mut self, outcome: mutations::DeleteGroupOutcome) -> Vec<Uuid> {
        let purged_entries: Vec<Uuid> = outcome.deleted_entries.iter().map(|(u, _)| *u).collect();
        if !outcome.deleted_entries.is_empty() {
            let entries = outcome
                .deleted_entries
                .into_iter()
                .map(|(uuid, previous_group)| EntryDeletionInfo {
                    uuid,
                    previous_group,
                })
                .collect();
            self.emit(ChangeEvent::EntriesDeleted(entries));
        }
        if !outcome.deleted_groups.is_empty() {
            let groups = outcome
                .deleted_groups
                .into_iter()
                .map(|(uuid, previous_parent)| GroupDeletionInfo {
                    uuid,
                    previous_parent,
                })
                .collect();
            self.emit(ChangeEvent::GroupsDeleted(groups));
        }
        purged_entries
    }

    /// What [`Engine::discard_group`] would do to group `uuid`, without
    /// doing it: how many entries and subgroups go with it, and whether the
    /// group moves to the Recycle Bin or is deleted permanently. For the
    /// confirmation a client shows before the delete.
    ///
    /// # Errors
    ///
    /// As [`Engine::discard_group`], from the same checks, except
    /// [`EngineError::WouldDeletePermanently`]: the plan's fate says that.
    pub fn discard_group_plan(&self, uuid: Uuid) -> Result<GroupDiscardPlan, EngineError> {
        mutations::discard_group_plan(&self.conn, uuid)
    }

    /// A user's delete of group `uuid`, as one transaction, with `KeePass`'s
    /// semantics: the group moves into the Recycle Bin whole, its subgroups
    /// and entries still inside it, so the folder structure is kept (minting
    /// the bin when it is enabled but has no group). Everything under it
    /// then reads as recycled, by ancestry. With no bin and none kept, or
    /// with the group already inside the bin, the group and everything under
    /// it are deleted permanently as [`Engine::delete_group`] deletes them, if
    /// `permanent` allows it. Either all of it happens or none.
    ///
    /// Returns what it did, in [`Engine::discard_group_plan`]'s terms. A
    /// client reads the plan for its confirmation, then calls this with
    /// [`PermanentDelete::Refuse`] if the plan promised the bin. If the vault
    /// has changed in between (a sync, say) so that the group can't be kept,
    /// that refuses; any other change shows in the result.
    ///
    /// A move to the bin emits `GroupsRecycled` (after `GroupsAdded` for a
    /// minted bin), as [`Engine::recycle_group`] does. A permanent delete
    /// emits `delete_group`'s `EntriesDeleted` / `GroupsDeleted` pair and
    /// reconciles every deleted entry's parked conflict rows.
    ///
    /// # Errors
    ///
    /// Every error below comes before anything is written; a delete that has
    /// committed is never undone by a later error. Reconciling a permanently
    /// deleted entry's parked conflict rows runs after the commit as a best
    /// effort — a failure there is logged (by kind) and swallowed, not
    /// returned, so at worst the badge over-reports until the next settle.
    /// - [`EngineError::WouldDeletePermanently`] if the group can't go to the
    ///   bin and `permanent` is [`PermanentDelete::Refuse`].
    /// - [`EngineError::RecycleBinInsideGroup`] if the group is the Recycle
    ///   Bin or the bin sits inside it: the delete would take the bin and
    ///   everything in it.
    /// - [`EngineError::CycleDetected`] for the root group.
    /// - [`EngineError::GroupTooDeep`] if the group's subtree would nest
    ///   deeper under the bin than a vault file can hold.
    /// - [`EngineError::NotFound`] (`entity = "group"`).
    /// - [`EngineError::Projection`] (`SchemaInvariant`) if the bin's
    ///   ancestors loop without reaching the root (a damaged mirror).
    /// - [`EngineError::Sqlite`].
    pub fn discard_group(
        &mut self,
        uuid: Uuid,
        permanent: PermanentDelete,
    ) -> Result<GroupDiscardPlan, EngineError> {
        let bin_before = self.recycle_bin_uuid()?;
        let now = self.now_ms();
        let outcome = mutations::discard_group(&mut self.conn, uuid, permanent, now)?;
        match outcome.plan.fate {
            GroupDiscardFate::MovedToRecycleBin => {
                self.announce_minted_bin(bin_before.as_deref())?;
                self.emit(ChangeEvent::GroupsRecycled(vec![uuid]));
            }
            GroupDiscardFate::DeletedPermanently => {
                for entry in self.emit_delete_cascade(outcome.deleted) {
                    crate::reconcile::sweep_conflict_rows_after_commit(self, entry);
                }
            }
        }
        Ok(outcome.plan)
    }

    /// Permanently purge the recycle bin's contents — hard-delete every entry
    /// and subgroup inside the bin, recording a `<DeletedObjects>` tombstone
    /// for each so the purge propagates cross-peer exactly as the
    /// permanent-delete path does, while keeping the bin group itself. A no-op
    /// on a vault with no recycle bin group.
    ///
    /// Verb-only convenience: composes the existing tombstone+delete
    /// primitives (`delete_entry` / the `delete_group` cascade), adding no new
    /// merge or tombstone policy. Emits the same two-event shape as
    /// [`Engine::delete_group`] (entries, then groups), and reconciles each
    /// purged entry's parked conflict rows like [`Engine::delete_entry`] so a
    /// now-orphaned conflict can't leave a ghost badge (Finding #11).
    ///
    /// # Errors
    ///
    /// - [`EngineError::Sqlite`] on delete failure.
    pub fn empty_recycle_bin(&mut self) -> Result<(), EngineError> {
        let now = self.now_ms();
        let outcome = mutations::empty_recycle_bin(&mut self.conn, now)?;
        // Each purged entry's parked conflict rows are now orphans; drop them
        // so the badge doesn't haunt a deleted entry (mirrors `delete_entry`).
        for uuid in self.emit_delete_cascade(outcome) {
            crate::reconcile::sweep_conflict_rows_after_commit(self, uuid);
        }
        Ok(())
    }

    /// Move a group to a new parent. Rejects cycles: the new parent
    /// cannot be the group itself or any descendant, and the root can't
    /// move.
    ///
    /// # Errors
    ///
    /// - [`EngineError::NotFound`] (`entity = "group"`).
    /// - [`EngineError::CycleDetected`].
    /// - [`EngineError::GroupTooDeep`] if the group's subtree under the new
    ///   parent would nest deeper than a vault file can hold; nothing is
    ///   written.
    /// - [`EngineError::Projection`] (`SchemaInvariant`) if the new
    ///   parent's ancestors loop without reaching the root (a damaged
    ///   mirror).
    /// - [`EngineError::Sqlite`].
    pub fn move_group(&mut self, uuid: Uuid, new_parent_uuid: Uuid) -> Result<(), EngineError> {
        let now = self.now_ms();
        let outcome = mutations::move_group(&mut self.conn, uuid, new_parent_uuid, now)?;
        self.emit(ChangeEvent::GroupsMoved(vec![GroupMove {
            uuid,
            from_parent: outcome.from_parent,
            to_parent: outcome.to_parent,
        }]));
        Ok(())
    }

    /// Reorder `uuid` within its current parent's child list.
    /// `new_position` is the 0-based final index in the sibling
    /// sequence; values past the last index clamp to the end.
    ///
    /// Cross-parent moves use [`Engine::move_group`] instead — that
    /// path appends to the new parent. `reorder_group` only rewrites
    /// `sort_order` values; it never changes parentage.
    ///
    /// Emits [`ChangeEvent::GroupsReordered`] carrying the full ordered
    /// sibling list under the parent.
    ///
    /// # Errors
    ///
    /// - [`EngineError::NotFound`] (`entity = "group"`) if no group
    ///   with that UUID exists or the target is the root group.
    /// - [`EngineError::Sqlite`].
    pub fn reorder_group(&mut self, uuid: Uuid, new_position: u32) -> Result<(), EngineError> {
        let now = self.now_ms();
        let outcome = mutations::reorder_group(&mut self.conn, uuid, new_position, now)?;
        self.emit(ChangeEvent::GroupsReordered(outcome.siblings_in_order));
        Ok(())
    }

    /// Return the historical snapshots of an entry.
    ///
    /// Ordered oldest-first (`history_index` ascending). Empty vector
    /// for entries that exist but have no history snapshots. Protected
    /// values and login-code secrets are not included
    /// ([`crate::HistoricCustomField`]); fetch via
    /// [`Engine::reveal_history_field`], with the snapshot's `id`.
    ///
    /// Identifying the snapshots means unwrapping them, so an entry that
    /// has any costs one session-key fetch, however many it has. Without the
    /// key there are no ids, and so no listing.
    ///
    /// # Errors
    ///
    /// - [`EngineError::NotFound`] (`entity = "entry"`) if no entry
    ///   with that UUID exists.
    /// - [`EngineError::Projection`] if the session key can't be had, or a
    ///   snapshot can't be read or unwrapped.
    /// - [`EngineError::Sqlite`] for query failure.
    pub fn history(&self, uuid: Uuid) -> Result<Vec<HistoricEntry>, EngineError> {
        let versions = self.history_versions(uuid)?.versions;
        crate::reads::history(&self.conn, uuid, versions)
    }

    /// Delete an old version of an entry without touching the live entry,
    /// and record the deletion so that it reaches every other copy of the
    /// vault: a merge keeps every version it isn't told was deleted.
    ///
    /// If several versions share `version`'s identity, all of them go, as
    /// they will on every other copy. Surviving versions are renumbered so
    /// `history_index` stays a dense `0..N` sequence.
    ///
    /// The live entry's `modified_at` is **not** bumped (deleting a history
    /// record is metadata, not a content edit). Emits
    /// [`ChangeEvent::EntriesUpdated`] so detail views re-pull the
    /// history listing.
    ///
    /// # Errors
    ///
    /// Nothing is written on any of them.
    ///
    /// - [`EngineError::NotFound`] (`entity = "entry"`) if no entry
    ///   with that uuid exists.
    /// - [`EngineError::HistoryVersionGone`] if the entry no longer has
    ///   `version`.
    /// - [`EngineError::HistoryTombstonesUnreadable`] if the entry's
    ///   tombstone list can't be read.
    /// - [`EngineError::Projection`] if the session key can't be had, or a
    ///   version can't be read or unwrapped.
    /// - [`EngineError::Sqlite`] on storage failure.
    pub fn delete_history_version(
        &mut self,
        entry_uuid: Uuid,
        version: &HistoryVersionId,
    ) -> Result<(), EngineError> {
        // Capture the mirror's seq before listing the versions, so the free
        // fn can refuse under the lock if the history shifted meanwhile (a
        // permanent delete must not fall on a version a concurrent prune
        // renumbered — see `delete_history_versions`).
        let projected_at_seq = self.persistence_state()?.mutation_seq;
        let versions = self.history_versions(entry_uuid)?;
        let record = &versions.newest(version)?.record;
        let indices: Vec<u32> = versions.matching(version).iter().map(|v| v.index).collect();

        let now =
            chrono::DateTime::from_timestamp_millis(self.now_ms()).unwrap_or_else(chrono::Utc::now);
        // Holds only the entry's tombstone list, for the merge crate to add
        // to.
        let mut holder = keepass_core::model::Entry::empty(record.id);
        holder
            .custom_data
            .extend(crate::reads::entry_custom_data_item(
                &self.conn,
                entry_uuid,
                keepass_merge::TOMBSTONE_CUSTOM_DATA_KEY,
            )?);
        keepass_merge::add_history_tombstone(
            &mut holder,
            record,
            &versions.binaries,
            keepass_merge::TombstoneReason::UserDelete,
            None,
            now,
        )
        .map_err(|keepass_merge::TombstoneError::Parse(_)| {
            EngineError::HistoryTombstonesUnreadable
        })?;
        mutations::delete_history_versions(
            &mut self.conn,
            entry_uuid,
            projected_at_seq,
            &indices,
            &holder.custom_data,
        )?;
        self.emit(ChangeEvent::EntriesUpdated(vec![entry_uuid]));
        Ok(())
    }

    /// Restore an entry to the state captured in one of its history
    /// snapshots, preserving the snapshot in the history list and
    /// pushing the pre-restore live state as a new snapshot at the
    /// tail.
    ///
    /// Semantics match the legacy
    /// `Vault::restore_entry_from_history` /
    /// `keepass_core::Kdbx::restore_entry_from_history` contract under
    /// `HistoryPolicy::Snapshot`: the snapshot `version` names is
    /// **not consumed** — the entry's history grows by one record, the
    /// targeted snapshot stays at its original index, and a fresh
    /// snapshot of the pre-restore live state is appended so the
    /// restore is itself reversible via a subsequent call. If several
    /// snapshots share `version`'s identity, the newest is restored.
    ///
    /// `entry.modified_at` is bumped past the old one (the restore is a real
    /// content edit). `created_at`, `accessed_at`, `last_used_at`, and
    /// `expires_at` are restored verbatim from the snapshot, and
    /// derived columns (`password_strength_bucket`, `password_entropy`,
    /// `password_fingerprint`, `url_host`, `has_totp`) are recomputed
    /// from the restored content. Tags, attachments (resolved via the
    /// snapshot's `sha256_hex`), custom fields, and protected fields
    /// are replaced wholesale, with one exception: a restore never
    /// weakens protection. A restored custom field is protected if the
    /// snapshot OR the live entry protects it at restore time (the
    /// union), where keepass-core's own restore takes the snapshot's
    /// flags as they are. The snapshot itself stays in history as it was.
    ///
    /// If the resulting history list exceeds the vault's
    /// `meta.history_max_items` budget, the oldest snapshots are
    /// dropped inline (matching the item-budget pass of
    /// `keepass_core::truncate_history`). The `history_max_size` byte
    /// budget is left to the next save round-trip through keepass-core.
    ///
    /// Emits [`ChangeEvent::EntriesUpdated`] for `entry_uuid`.
    ///
    /// # Errors
    ///
    /// - [`EngineError::NotFound`] (`entity = "entry"`) if no entry
    ///   with that uuid exists.
    /// - [`EngineError::HistoryVersionGone`] if the entry no longer has
    ///   `version`. Nothing was written.
    /// - [`EngineError::Projection`] / [`EngineError::Reveal`] / [`EngineError::Wrap`] /
    ///   [`EngineError::SessionKey`] on protector failure.
    /// - [`EngineError::Sqlite`] on storage failure.
    pub fn restore_history_version(
        &mut self,
        entry_uuid: Uuid,
        version: &HistoryVersionId,
    ) -> Result<(), EngineError> {
        // Capture the mirror's seq before resolving the version to an index,
        // so the free fn can refuse under the lock if the history shifted
        // meanwhile and the index now names a different snapshot (see
        // `restore_entry_from_history`).
        let projected_at_seq = self.persistence_state()?.mutation_seq;
        let history_index = self.history_versions(entry_uuid)?.newest(version)?.index;
        let max_items = crate::meta::read_history_max_items(&self.conn)?;
        let now = self.now_ms();
        mutations::restore_entry_from_history(
            &mut self.conn,
            &self.fingerprint_key,
            &*self.field_protector,
            entry_uuid,
            projected_at_seq,
            history_index,
            max_items,
            now,
        )?;
        crate::reconcile::sweep_conflict_rows_after_commit(self, entry_uuid);
        self.emit(ChangeEvent::EntriesUpdated(vec![entry_uuid]));
        Ok(())
    }
}
