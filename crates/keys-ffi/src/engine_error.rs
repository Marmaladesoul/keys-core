//! [`EngineError`] — the FFI-facing error type for the [`crate::Engine`]
//! surface.
//!
//! Mirrors the actionable variants of [`keys_engine::EngineError`]
//! one-to-one (`WrongKey`, `NotFound`, `NotEvaluable`, …) and folds the
//! rest (`Sqlite`, `Random`, `Migration`, `Reveal`, `Wrap`, …) into a
//! single `Internal(String)` catch-all. The flat-rich shape was the maintainer's
//! 2026-05-16 call: variants that the frontend can act on (retry vs.
//! prompt for a new key vs. surface a generic error toast) get their own
//! arm; everything else is opaque.
//!
//! `flat_error` keeps the wire shape simple — Swift/Kotlin sees the
//! variant plus a stringified message from `Display`. No nested
//! payloads cross the FFI; the variant discriminator IS the actionable
//! signal.

#![allow(clippy::doc_markdown)]

use crate::db_key_provider::VaultDbKeyProviderError;
use crate::protector::VaultProtectorError;

/// Errors surfaced across the FFI by every [`crate::Engine`] method.
///
/// See the module-level docs for the actionable-vs-internal split.
#[derive(Debug, thiserror::Error, uniffi::Error)]
#[uniffi(flat_error)]
#[non_exhaustive]
pub enum EngineError {
    /// The supplied [`crate::VaultDbKeyProvider`] key does not decrypt
    /// the SQLite database. Frontends should re-prompt for keychain
    /// auth or surface a "wrong key" message — distinct from a
    /// generic backend failure.
    #[error("wrong key")]
    WrongKey,

    /// The persisted schema is at a version this binary doesn't know
    /// how to read. Frontends should surface "please update the app"
    /// rather than retrying.
    #[error("schema too new: binary supports {binary_max}, file is at {file_current}")]
    SchemaTooNew {
        /// Highest schema version this binary can read.
        binary_max: u32,
        /// Schema version currently persisted in the file.
        file_current: u32,
    },

    /// A save started from a state of the entry that is no longer current:
    /// the entry changed after the caller read it (another device's edit
    /// synced in, say). Nothing was written. Keep the user's draft, show
    /// them the current entry, and save again only with the revision they
    /// were shown.
    #[error("the entry changed since this save's state was read")]
    EntryChangedSinceRead,

    /// `EntrySave.base_revision` isn't an entry revision (32 bytes, from
    /// `entry_revision`). Nothing was written.
    #[error("not an entry revision")]
    InvalidEntryRevision,

    /// The requested entity (entry, group, smart folder, attachment,
    /// custom field, history snapshot, conflict payload, …) doesn't
    /// exist. `entity` carries the short label the engine uses
    /// internally — useful for error messages, not intended as a
    /// machine-readable taxonomy.
    #[error("not found: {entity}")]
    NotFound {
        /// Short label naming the missing entity kind.
        entity: String,
    },

    /// The supplied predicate (or the predicate persisted in a smart
    /// folder) cannot be compiled to SQL — typically because it
    /// contains an `Unknown` node written by a newer client this
    /// binary doesn't know how to evaluate. Frontends should surface
    /// "this smart folder needs a newer app".
    #[error("predicate is not evaluable by this binary")]
    NotEvaluable,

    /// A user-supplied conflict resolution didn't line up with the
    /// stashed conflict payload (unknown entry, unknown field, missing
    /// per-entry decision, `KeepBoth` on a single-sided attachment).
    /// Carries the upstream `keepass-merge` validation message.
    #[error("resolution does not match stashed conflict: {reason}")]
    ResolutionMismatch {
        /// Validation diagnostic from `keepass-merge`.
        reason: String,
    },

    /// A group move would create a cycle (the new parent is the group
    /// itself, or one of its descendants).
    #[error("group move would create a cycle")]
    CycleDetected,

    /// The vault's local mirror holds changes the vault file doesn't have
    /// yet, so a full re-ingest from the file would destroy them; the
    /// ingest was refused and the mirror left untouched.
    ///
    /// Contract: the ingest verbs return this only AFTER the file has
    /// decrypted under the supplied key factors — a wrong password or
    /// keyfile fails first, as [`Self::VaultKeyRefused`]. So a caller that receives it also
    /// knows the key factors are correct. Bring the mirror current with a
    /// reconcile, or persist it with a save, instead of re-ingesting.
    #[error("mirror owes the vault file a write; refusing to re-ingest over it")]
    MirrorOwesWrite,

    /// The [`crate::VaultDbKeyProvider`] failed to materialise the
    /// database key — e.g. Keychain auth was declined or the entry
    /// was missing. Distinct from [`Self::WrongKey`] (which is "key
    /// supplied but wrong"); this is "couldn't get a key at all".
    #[error("key provider error: {0}")]
    KeyProvider(String),

    /// The [`crate::VaultFieldProtector`] failed to materialise a
    /// session key while a reveal / wrap call needed one.
    #[error("field protector error: {0}")]
    FieldProtector(String),

    /// The KDBX file a reconcile, peer ingest, save or re-key was pointed
    /// at is a **different vault** from the one this engine's mirror holds
    /// (its root-group UUID — the vault's identity — differs). The refused
    /// step is all-or-nothing: it merged nothing and wrote no file. (A
    /// `sync_with_disk` whose reconcile against the genuine file already
    /// applied, and whose write-back then found a different vault swapped
    /// in, keeps that reconcile — the mirror stays dirty, owing the right
    /// file the write.)
    ///
    /// Contract: returned only AFTER the file has decrypted under the
    /// supplied key factors — a wrong password or keyfile fails first, as
    /// [`Self::VaultKeyRefused`]. The actionable reading is "the file at this path is not
    /// this vault any more": surface it and let the user re-point the
    /// vault (e.g. a Locate flow gated on `verify_vault_identity`); don't
    /// retry. Saves to that path keep refusing until it is re-pointed, so
    /// the other vault's file can't be overwritten.
    ///
    /// Carries the offered file's identity only. This vault's own root-group
    /// UUID is deliberately absent: a frontend shows this message to whoever
    /// picked the file, who need not have unlocked this vault.
    #[error("the vault file is a different vault (root group {found}); refusing to touch it")]
    VaultIdentityMismatch {
        /// The root-group UUID of the file (or peer blob) offered.
        found: String,
    },

    /// A replica on the other side of the mirror↔file boundary — a peer
    /// blob, the file on disk at reconcile, or the file a save / re-key would
    /// overwrite — is the same vault but a different **kind**: exactly one of
    /// it and this vault carries the test-vault marker (Meta `CustomData`
    /// `KeysTestVault` = `1`, see [`keys_engine::test_vault`]). A test vault
    /// and an ordinary vault never merge, and neither is written over the
    /// other; the step merged nothing and wrote no file.
    ///
    /// Contract: returned only AFTER the replica has decrypted and passed
    /// the identity check. The actionable reading is "these two are not
    /// meant to sync": don't retry. Stop syncing the pair; or, when the file
    /// on disk changed kind, re-add the vault so its mirror is rebuilt from
    /// the file (a mirror's kind never changes in place).
    #[error("{}", keys_engine::test_vault::mismatch_message(*local_is_test, *replica_is_test))]
    TestVaultMarkerMismatch {
        /// Whether this vault is a test vault.
        local_is_test: bool,
        /// Whether the replica offered is a test vault.
        replica_is_test: bool,
    },

    /// A peer blob offered to `ingest_peer_kdbx` demands a different **KDF
    /// cost** from this vault's file: its KDF parameters, salt aside, differ
    /// (`local` and `peer` are display forms, e.g.
    /// `"Argon2id (64 MB · 2 iter · 4 threads)"`). Replicas of one vault
    /// share their KDF parameters, so this is either a re-key that changed
    /// them or a blob crafted to make its reader allocate or spin without
    /// bound. Refused from the blob's header alone, before any key
    /// derivation; nothing merged, nothing written.
    ///
    /// Contract: raised ahead of the password, identity and kind checks,
    /// which need the decrypted blob. The actionable reading is "this
    /// peer's copy is keyed differently": don't retry the same blob, and
    /// don't treat it as a wrong password. Adopting a peer's changed KDF
    /// parameters is the deliberate path `Engine::adopt_peer_kdbx`, once the
    /// user has approved them.
    #[error("the peer replica's KDF ({peer}) differs from this vault's ({local}); refusing it")]
    KdfParametersMismatch {
        /// This vault's KDF cost (display form).
        local: String,
        /// The KDF cost the peer blob's header demands (display form).
        peer: String,
    },

    /// The vault's own file demands KDF settings this process won't derive
    /// without the user's approval: they differ from the settings this vault
    /// recorded for it (changed in another client, or by a peer this vault
    /// hasn't adopted), or — with none recorded, as on a first open — they go
    /// past this process's ceiling (`set_kdf_ceiling`). `recorded` and `file`
    /// are display forms. Refused from the file's header alone, before any
    /// key derivation; nothing derived, nothing written.
    ///
    /// Contract: not a wrong password, and not worth retrying unchanged.
    /// Show the user what the file demands (`read_kdbx_kdf`) and what the
    /// vault had (`Engine::recorded_kdf`); on their yes, repeat the call
    /// with those exact settings as `approved_kdf`.
    #[error(
        "the vault file's KDF ({file}) needs approval before deriving{}",
        keys_engine::error::recorded_kdf_suffix(.recorded.as_deref())
    )]
    KdfApprovalRequired {
        /// This vault's recorded KDF settings, if any (display form).
        recorded: Option<String>,
        /// The KDF settings the file's header demands (display form).
        file: String,
    },

    /// The vault file a write was about to replace changed after the mirror
    /// last read, merged or wrote it (checked from its stat signature), so it
    /// wasn't written over: nothing written. Any save or re-key can meet it.
    ///
    /// Contract: bring the vault current with its file (`sync_with_disk`, or
    /// `reconcile_with_disk_park_conflicts`) and retry; not a wrong password.
    #[error("the vault file changed since this vault was brought current with it")]
    VaultFileChanged,

    /// Catch-all for internal engine errors that aren't user-actionable.
    /// SQLite errors, migration runner failures, RNG failures, IO,
    /// projection, serialise, reveal-decode, file-watcher-init —
    /// everything that boils down to "something broke; reopen and
    /// retry" — collapses to this variant.
    #[error("internal engine error: {0}")]
    Internal(String),

    /// The vault file, or a peer's copy of it, didn't open under the
    /// password and keyfile given: they're wrong, or the part of the file
    /// that proves the key is damaged (one failure, by design, so the error
    /// says nothing about the key). Distinct from [`Self::WrongKey`], the
    /// SQLite key. Last in the enum so no earlier variant's wire index moves.
    ///
    /// Contract: for the vault file, ask for the password again; if the
    /// right password keeps being refused, the file itself may be damaged.
    /// For a peer's copy, nothing a retry of the same bytes can fix.
    #[error("the password or keyfile doesn't open this vault file, or the file is corrupt")]
    VaultKeyRefused,

    /// A custom field was given a name it can't take: the name of a standard
    /// KeePass field (`Title`, `UserName`, `Password`, `URL`, `Notes`), which
    /// would replace the real field when the vault file is next read, or a
    /// name holding a character a vault file can't (most control
    /// characters, such as a pasted vertical tab or carriage return):
    /// nothing written. The entry's own password is still set under `Password`
    /// through `set_protected_field`. Last in the enum so no earlier
    /// variant's wire index moves.
    ///
    /// Contract: ask the user for a different name.
    #[error(
        "{name:?} can't be used for a custom field: it is a standard field name or holds characters a vault file can't"
    )]
    ReservedFieldName {
        /// The refused field name.
        name: String,
    },

    /// The vault's mirror was built before it kept every facet of the
    /// vault file, so writing the file from it would drop what other
    /// KeePass clients stored there. Saves, write-backs and attaching the
    /// vault to sync all refuse with this; nothing was written.
    ///
    /// Contract: tell the user the vault's local data needs rebuilding,
    /// then rebuild it from the vault file ([`crate::rebuild_vault_local_data`],
    /// or delete the mirror and open the vault again). Retrying without a
    /// rebuild fails the same way. Edits made since the vault opened that
    /// no save could write are lost by the rebuild, so check
    /// `Engine::ensure_facets_captured` as the vault opens, before
    /// `Engine::sync_with_disk` and any edit; `sync_with_disk` itself returns
    /// this where its reconcile owes the file a write-back.
    #[error("this vault's local data predates facet capture; rebuild it from the vault file")]
    MirrorNeedsRebuild,

    /// Creating or moving a group would nest groups deeper than a vault
    /// file can hold: `max` levels, the root counting as the first. Nothing
    /// was written. Last in the enum so no earlier variant's wire index
    /// moves.
    ///
    /// Contract: tell the user the group can't go that deep, and offer a
    /// shallower place.
    #[error("groups can nest at most {max} levels deep, counting the root")]
    GroupTooDeep {
        /// The deepest level a group may sit at.
        max: u32,
    },

    /// A group delete (`Engine::discard_group`) was asked to delete the
    /// Recycle Bin or a group holding it: that would delete the bin and
    /// everything in it.
    /// Nothing was written. Last in the enum so no earlier variant's wire
    /// index moves.
    ///
    /// Contract: tell the user the group is or holds the Recycle Bin. A group
    /// holding it can be deleted once the bin is moved out; the bin itself is
    /// emptied, or turned off, instead.
    #[error(
        "the group is or holds the Recycle Bin, so deleting it would delete the bin and everything in it"
    )]
    RecycleBinInsideGroup,

    /// An old version of an entry can't be deleted
    /// (`Engine::delete_history_version`) because the entry's record of deleted
    /// versions can't be read: it is damaged, or a newer build wrote it in a
    /// form this one can't parse. The deletion must be recorded there, or
    /// another copy of the vault would bring the version back. Nothing was
    /// written.
    ///
    /// Contract: tell the user the version is still there, and that this
    /// build can't delete versions from this entry; a newer one may be able
    /// to. Retrying fails the same way.
    #[error(
        "the entry's record of deleted versions can't be read, so no version can be deleted from it"
    )]
    HistoryTombstonesUnreadable,

    /// The entry has no version with the `id` asked for: it was deleted or
    /// trimmed, here or by a sync, after the caller listed it. Nothing was
    /// read or written. Last in the enum so no earlier variant's wire index
    /// moves.
    ///
    /// Contract: for a delete, what the user asked for has happened. For
    /// anything else, say the version is gone. Either way, list again.
    #[error("the entry's history no longer has that version")]
    HistoryVersionGone,

    /// The vault holds more than a vault file can, attachments above all.
    /// The message says by how much where that is known.
    ///
    /// Contract: from adding an attachment, or an entry with some, nothing
    /// was written: say the vault has no room for it. From a save, the file
    /// is as it was and every change is safe in the mirror, but each later
    /// save is refused too until enough is removed: say so, and that an
    /// entry's old versions keep the attachments they had, so removing one
    /// from the entry isn't enough.
    #[error("the vault is too large to save: {detail}")]
    VaultTooLarge {
        /// Which limit the vault is over, and its size where known.
        detail: String,
    },

    /// A delete that was to go to the Recycle Bin
    /// (`PermanentDelete::Refuse`) can only be permanent now: the vault no
    /// longer has a bin, or the group is already inside it. Nothing was
    /// written.
    ///
    /// Contract: ask the user again, saying the delete is permanent, and pass
    /// `PermanentDelete::Allow` if they agree.
    #[error("the delete would be permanent, not a move to the Recycle Bin")]
    WouldDeletePermanently,

    /// An atomic save's `remove` named an attachment the entry doesn't
    /// hold. Nothing was written. Reconcile the editor's view of the
    /// entry's attachments against the engine and retry. The name is not
    /// carried in the message (a file name can be personal and may reach a
    /// log).
    #[error("the entry has no attachment by that name to remove")]
    AttachmentNotFound,

    /// An atomic save's attachment edits contradict themselves: one name
    /// appears twice in `put`, or in both `put` and `remove`. Nothing was
    /// written — a client planning bug. The name is not carried in the
    /// message.
    #[error("an attachment name has conflicting edits")]
    ConflictingAttachmentEdit,

    /// A read-then-write operation found the vault had changed under it while
    /// it was being prepared: another process committed a change between the
    /// read the operation planned on and the write lock it then took, so
    /// nothing of it was written (though a merge may have settled a held
    /// conflict first).
    ///
    /// Contract: re-read the current state and retry the operation (for a
    /// history restore/delete, re-list the versions and re-pick).
    #[error("the vault changed while this operation was being prepared; re-read and retry")]
    MirrorChangedMeanwhile,

    /// An attachment being added or replaced has a name a KDBX file can't
    /// store verbatim (a character outside the KDBX text rule: most C0
    /// controls, a carriage return, U+FFFE, U+FFFF). Nothing was written.
    /// Flat like the other attachment errors — the name is not carried across
    /// the FFI (the enum is `flat_error`), nor in the message. A client adding
    /// one file already knows the name it passed; a multi-file atomic save
    /// cannot tell from this error alone which name was refused, the same
    /// limitation `AttachmentNotFound` and `ConflictingAttachmentEdit` have.
    /// Last in the enum so no earlier variant's wire index moves.
    ///
    /// Contract: tell the user that one of the files being added has a name
    /// with a character a vault file can't store, and let them rename it.
    #[error("an attachment name holds a character a vault file can't store")]
    UnstorableAttachmentName,

    /// The vault file's bytes were written durably to disk, but recording
    /// the write afterwards — reading the written file's signature, or the
    /// mirror↔file correspondence — did not complete. The data IS on disk:
    /// the file at the path holds this save's bytes (under whatever new key
    /// a re-key applied), unless another writer has since replaced the file
    /// at that path. Only the bookkeeping failed.
    ///
    /// A client MUST treat this as the save (or re-key) HAVING TAKEN EFFECT,
    /// not as a failure: after a re-key the file now opens only under the new
    /// factors, so keep the new ones, never the old — treating it as failed
    /// and keeping the old factors is refused at every later save and can
    /// lock the vault out.
    ///
    /// Recovery depends on WHERE the recording failed, but in every case the
    /// file already holds this save:
    ///
    /// - The recording INSIDE the save (the correspondence itself): the
    ///   correspondence was not committed, so the mirror still owes the file.
    ///   A plain re-key or save heals it (the merged-file mark lets that one
    ///   write through); a save that changed the vault's KDF settings
    ///   (adopting a peer's KDF) set no mark, so this engine refuses the next
    ///   direct save with [`Self::VaultFileChanged`] and the heal is a
    ///   reconcile on a fresh engine.
    /// - A settle step AFTER the correspondence was recorded (a new file's
    ///   registration, the KDF-adoption finish): the correspondence IS
    ///   committed, so this engine's recorded signature already is the file —
    ///   there is no [`Self::VaultFileChanged`]. For a new file the next
    ///   ordinary save records the rest. For a KDF adoption the recorded cost
    ///   is left stale, so the next direct save is refused
    ///   [`Self::KdfApprovalRequired`] and a reconcile returns unchanged;
    ///   the heal is the account re-adopting the peer copy.
    ///
    /// Either way, don't treat the save as failed and don't ask again at
    /// once: the file carries this save's bytes.
    ///
    /// Surfaced by the direct verbs — `save_to_kdbx`, `rekey_to_kdbx`,
    /// `save_to_new_kdbx`, `sync_with_disk`'s write-back, and a peer-KDF
    /// adoption. The owed-save path reports the same outcome as
    /// [`crate::SaveOwedError::WrittenNotRecorded`].
    ///
    #[error("the vault file was written, but recording the save did not complete")]
    SaveWrittenNotRecorded,

    /// The file opened, but under key factors (password + keyfile) other
    /// than the ones that last opened this vault: it's an older copy, from
    /// before they were changed, or they were changed in another app. Nothing
    /// was merged and nothing written.
    ///
    /// Contract: ask for the ones the vault had and call
    /// [`crate::Engine::sync_after_key_change`].
    ///
    /// Last in the enum so no earlier variant's wire index moves.
    #[error("this vault file opens under another password or keyfile than the vault last had")]
    OtherKeyFactors,
}

impl From<keys_engine::EngineError> for EngineError {
    fn from(err: keys_engine::EngineError) -> Self {
        use keys_engine::EngineError as E;
        match err {
            E::WrongKey => Self::WrongKey,
            E::VaultKeyRefused => Self::VaultKeyRefused,
            E::NotFound { entity } => Self::NotFound {
                entity: entity.to_owned(),
            },
            E::EntryChangedSinceRead => Self::EntryChangedSinceRead,
            E::AttachmentNotFound { .. } => Self::AttachmentNotFound,
            E::ConflictingAttachmentEdit { .. } => Self::ConflictingAttachmentEdit,
            E::NotEvaluable => Self::NotEvaluable,
            E::ResolutionMismatch { reason } => Self::ResolutionMismatch { reason },
            E::CycleDetected => Self::CycleDetected,
            E::MirrorOwesWrite { .. } => Self::MirrorOwesWrite,
            E::KeyProvider(e) => Self::KeyProvider(e.to_string()),
            E::Migration(ref _e) => {
                // Migration's `SchemaTooNew` variant could be unpacked
                // here once it carries the binary/file pair. Until then
                // it collapses to Internal — the Display message is
                // still informative.
                Self::Internal(err.to_string())
            }
            E::VaultIdentityMismatch { expected: _, found } => Self::VaultIdentityMismatch {
                found: found.to_string(),
            },
            E::TestVaultMarkerMismatch {
                local_is_test,
                replica_is_test,
            } => Self::TestVaultMarkerMismatch {
                local_is_test,
                replica_is_test,
            },
            E::KdfApprovalRequired { recorded, file } => Self::KdfApprovalRequired {
                recorded: recorded.as_ref().map(ToString::to_string),
                file: file.to_string(),
            },
            E::KdfParametersMismatch { local, peer } => Self::KdfParametersMismatch {
                local: local.to_string(),
                peer: peer.to_string(),
            },
            E::VaultFileChanged => Self::VaultFileChanged,
            E::ReservedFieldName { name } => Self::ReservedFieldName { name },
            E::MirrorNeedsRebuild => Self::MirrorNeedsRebuild,
            E::GroupTooDeep { max } => Self::GroupTooDeep { max },
            E::RecycleBinInsideGroup => Self::RecycleBinInsideGroup,
            E::HistoryTombstonesUnreadable => Self::HistoryTombstonesUnreadable,
            E::HistoryVersionGone => Self::HistoryVersionGone,
            E::WouldDeletePermanently => Self::WouldDeletePermanently,
            E::VaultTooLarge(too_large) => Self::VaultTooLarge {
                detail: too_large.to_string(),
            },
            E::MirrorChangedMeanwhile => Self::MirrorChangedMeanwhile,
            E::UnstorableAttachmentName { .. } => Self::UnstorableAttachmentName,
            // The file's bytes landed; only recording the save failed. Kept
            // typed (not collapsed to Internal) so a direct verb's caller —
            // a re-key above all — knows the write took effect and must adopt
            // the new factors rather than treat it as a failure.
            E::SaveWrittenNotRecorded(_) => Self::SaveWrittenNotRecorded,
            // An older copy that opens only under a superseded password/
            // keyfile — kept typed so a client can say "this copy is out of
            // date" rather than a bare internal error.
            E::OtherKeyFactors => Self::OtherKeyFactors,
            // Everything else — Sqlite, Io, Random, Ingest, Projection,
            // Reveal, Serialise, Wrap, SessionKey, FileWatcher —
            // collapses to Internal. Sealed by `#[non_exhaustive]` on
            // the engine side; the catch-all guards against future
            // variants we haven't classified.
            other => Self::Internal(other.to_string()),
        }
    }
}

impl From<VaultDbKeyProviderError> for EngineError {
    fn from(err: VaultDbKeyProviderError) -> Self {
        match err {
            VaultDbKeyProviderError::KeyUnavailable(msg) => Self::KeyProvider(msg),
        }
    }
}

impl From<VaultProtectorError> for EngineError {
    fn from(err: VaultProtectorError) -> Self {
        match err {
            VaultProtectorError::KeyUnavailable(msg) => Self::FieldProtector(msg),
        }
    }
}
