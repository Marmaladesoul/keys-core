//! Error type for [`Engine`](crate::Engine) operations.

use crate::key_provider::KeyProviderError;
use crate::migrations::MigrationError;

/// Errors surfaced specifically by [`crate::Engine::ingest_from_kdbx`].
///
/// Most ingest failures funnel through one of [`EngineError`]'s pre-
/// existing variants (`Sqlite` for transaction / INSERT failures,
/// `Random` for nonce generation hiccups). This enum names the few
/// failure modes that are specific to ingest: the
/// `vault_with_unwrapped_protected` call's [`keepass_core::Error`],
/// AES-GCM seal failures during the wrap pass, and JSON serialisation
/// of history snapshots.
#[derive(thiserror::Error, Debug)]
#[non_exhaustive]
pub enum IngestError {
    /// `keepass-core` refused to expose a plaintext-protected vault.
    /// Usually surfaces a [`keepass_core::protector::FieldProtector`]
    /// failure inside the unwrap pass (Secure-Enclave auth, blob
    /// corruption, …).
    #[error("kdbx unwrap failed: {0}")]
    Kdbx(String),

    /// AES-GCM seal of a protected field failed under the supplied
    /// session key. Either the key length was wrong (cannot happen
    /// for a 32-byte [`keepass_core::protector::SessionKey`]) or the
    /// AEAD primitive itself rejected the operation.
    #[error("protected field wrap failed: {0}")]
    Wrap(String),

    /// The configured [`keepass_core::protector::FieldProtector`] could
    /// not produce the session key needed to wrap protected fields.
    #[error("session key unavailable: {0}")]
    SessionKey(String),

    /// `serde_json` failed to serialise a history snapshot into the
    /// `entry_history.snapshot_json` column. Practically impossible
    /// for the snapshot shape this crate writes, but plumbed through
    /// rather than panicking.
    #[error("history snapshot serialisation failed: {0}")]
    Json(#[from] serde_json::Error),

    /// The vault gives two groups the same UUID. Group UUIDs key the group
    /// tree, so a repeat (a nested group carrying the root's UUID included)
    /// can't be mirrored or merged faithfully: the vault is refused whole,
    /// before any write. The decoder already gives a repeat written in the
    /// file a derived UUID, so from a file or peer copy this needs a root with
    /// no UUID whose stamped one a nested group carries.
    #[error("vault repeats group uuid {0}")]
    DuplicateGroupId(uuid::Uuid),
}

/// Errors surfaced by the engine.
#[derive(thiserror::Error, Debug)]
#[non_exhaustive]
pub enum EngineError {
    /// The supplied key did not decrypt the database. `SQLCipher` reports
    /// this as `SQLITE_NOTADB` ("file is not a database") on the first
    /// query that touches the encrypted header.
    #[error("wrong database key — supplied key does not decrypt this database")]
    WrongKey,

    /// A KDBX file (the vault file, or a peer's copy of it) did not open
    /// under the supplied composite key: the password or keyfile is wrong,
    /// or the part of the file that proves the key is damaged — a KDBX4
    /// file's keyed header HMAC, or a KDBX3 file's payload up to and
    /// including its block-hash verification. `keepass-core` reports these
    /// as one decryption failure and so does this: the message is fixed and
    /// carries nothing about which. Other damage (a KDBX4 header failing its
    /// unkeyed hash, a KDBX4 payload past the HMAC) is a format error, not
    /// this. Distinct from [`Self::WrongKey`], which is the
    /// mirror's own key.
    #[error("the password or keyfile doesn't open this vault file, or the file is corrupt")]
    VaultKeyRefused,

    /// The [`KeyProvider`](crate::KeyProvider) failed to materialise the
    /// database key.
    #[error("db key provider failed: {0}")]
    KeyProvider(#[from] KeyProviderError),

    /// An I/O error occurred (e.g. creating the parent directory).
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    /// A SQLite-level error from `rusqlite` that isn't a wrong-key
    /// signal.
    #[error("sqlite error: {0}")]
    Sqlite(#[from] rusqlite::Error),

    /// A schema-migration error: the migration runner failed, or the
    /// database is at a schema version this binary doesn't know.
    #[error("migration error: {0}")]
    Migration(#[from] MigrationError),

    /// The OS RNG refused to produce randomness while the engine was
    /// trying to seed the per-vault fingerprint key. This is a hard
    /// failure on every platform we ship to and should be treated as
    /// fatal by callers.
    #[error("os rng failed: {0}")]
    Random(#[from] getrandom::Error),

    /// An ingest-pass failure — see [`IngestError`] for the specific
    /// failure mode.
    #[error("ingest failed: {0}")]
    Ingest(#[from] IngestError),

    /// The mirror holds content the KDBX file has not been handed yet —
    /// its persistence watermark is dirty — so replacing it with the
    /// file's contents would destroy that content. Returned by
    /// [`crate::Engine::ingest_from_kdbx`], which refuses rather than
    /// wipe it. Bring the mirror current non-destructively with a
    /// reconcile, or persist it with a save; discarding local data
    /// outright stays the explicit [`crate::Engine::rebuild_local_data`].
    #[error(
        "mirror owes the vault file a write (mutation_seq {mutation_seq} > \
         persisted_seq {persisted_seq}); refusing to replace it from the file"
    )]
    MirrorOwesWrite {
        /// The mirror's content-change counter.
        mutation_seq: i64,
        /// The counter's value at the last persist / correspondence point.
        persisted_seq: i64,
    },

    /// A projection-pass failure — see [`ProjectionError`] for the
    /// specific failure mode.
    #[error("projection failed: {0}")]
    Projection(#[from] ProjectionError),

    /// A reveal-pass failure — see [`RevealError`] for the specific
    /// failure mode.
    #[error("reveal failed: {0}")]
    Reveal(#[from] RevealError),

    /// A save started from a state of the entry that is no longer
    /// current: the entry changed after the caller read it (another
    /// device's edit synced in, say). Nothing was written.
    #[error("the entry changed since this save's state was read")]
    EntryChangedSinceRead,

    /// An atomic save's `remove` named an attachment the entry doesn't
    /// hold. Nothing was written. A client that plans removals by exact,
    /// byte-for-byte names against a state matching its `base_revision`
    /// never triggers this; it catches a client that compares names some
    /// other way (e.g. Unicode-insensitively), which a silent no-op would
    /// leave in the vault while the editor shows the file gone.
    #[error("the entry has no attachment by that name to remove")]
    AttachmentNotFound {
        /// The name the removal asked for, as given. Kept engine-side for
        /// callers that inspect it; deliberately NOT in the message, which
        /// is the only thing a flat FFI error carries to a client (a file
        /// name can be personal and may reach a log).
        name: String,
    },

    /// An atomic save's attachment edits contradict themselves: one name
    /// appears twice in `put`, or in both `put` and `remove`. Nothing was
    /// written. The intended bytes for such a name can't be known, so the
    /// save is refused rather than resolved by a hidden precedence rule.
    #[error("an attachment name has conflicting edits")]
    ConflictingAttachmentEdit {
        /// The name named by two conflicting edits. Kept engine-side only;
        /// deliberately not in the message (see `AttachmentNotFound`).
        name: String,
    },

    /// An attachment being added or replaced has a name a KDBX file can't
    /// store verbatim — a character outside `keepass_core::model::is_kdbx_text`
    /// (most C0 controls, a carriage return, U+FFFE, U+FFFF). Nothing was
    /// written. Refused rather than cleaned, because keepass-core would strip
    /// the character silently on save and two names differing only by such a
    /// character would then collapse onto one. Checked only where a caller
    /// supplies the name — adding a new attachment or replacing one, including
    /// replacing the bytes under a name already held. Carry-forward and removal
    /// paths are exempt (history restore, peer ingest, cross-vault import,
    /// removal), so an entry that already holds such a name still saves, can
    /// have the attachment removed, and can be moved to another vault.
    #[error("an attachment name holds a character a vault file can't store")]
    UnstorableAttachmentName {
        /// The refused name, as given. Available to Rust-side callers (keyhole,
        /// tests) that show which file; NOT carried across the FFI (the FFI
        /// error is flat) and deliberately NOT in the message (see
        /// `AttachmentNotFound` — a file name can be personal and may reach a
        /// log).
        name: String,
    },

    /// The requested entity (entry, field, attachment, …) does
    /// not exist. Used by reveal paths and other lookup methods that
    /// have a "not found" failure mode distinct from a SQL-level error.
    ///
    /// `entity` is a short static label like `"password"`,
    /// `"custom_field"`, `"attachment"`, or `"history_field"`
    /// — useful for telemetry / debug messages but not intended as a
    /// machine-readable taxonomy.
    #[error("not found: {entity}")]
    NotFound {
        /// Short static label naming the missing entity kind.
        entity: &'static str,
    },

    /// `keepass-core`'s
    /// [`save_to_bytes`](keepass_core::kdbx::Kdbx::save_to_bytes)
    /// rejected the spliced vault — e.g. KDBX3 was asked for a
    /// KDBX4-only cipher, the inner-header parameters are missing, or
    /// the outer cipher isn't supported by the writer. Surfaces as a
    /// stringified message because [`keepass_core::Error`] isn't
    /// re-exported in a `From`-friendly shape.
    #[error("kdbx serialise failed: {0}")]
    Serialise(String),

    /// The bytes of a KDBX file (the vault file, or a peer's copy) aren't a
    /// whole file this build can read: truncated, damaged, or in a format it
    /// doesn't know. Distinct from [`Self::VaultKeyRefused`], a file the key
    /// didn't open.
    #[error("the kdbx file can't be read: {0}")]
    KdbxUnreadable(String),

    /// The supplied predicate (or the predicate persisted in a smart
    /// folder) cannot be compiled to SQL — typically because it
    /// contains a [`Predicate::Unknown`](crate::Predicate::Unknown)
    /// node written by a newer client this binary doesn't know how
    /// to evaluate. Smart-folder read paths refuse to run rather than
    /// silently returning an empty or partial result.
    #[error("predicate is not evaluable by this binary")]
    NotEvaluable,

    /// A protected-field wrap failed during a mutation. AES-GCM seal
    /// rejected the call, typically because the session-key provider
    /// produced a key of the wrong length or the AEAD primitive itself
    /// errored.
    #[error("protected field wrap failed: {0}")]
    Wrap(String),

    /// The session-key provider refused to release a session key while
    /// a mutation needed to (un)wrap a protected blob.
    #[error("session key unavailable: {0}")]
    SessionKey(String),

    /// A group move would create a cycle (the new parent is the group
    /// itself, or one of its descendants).
    #[error("group move would create a cycle")]
    CycleDetected,

    /// Creating or moving a group would nest groups deeper than a vault file
    /// can hold: `max` levels, the root counting as the first
    /// ([`keepass_core::xml::MAX_GROUP_DEPTH`]). Nothing was written.
    /// (A peer merge never returns this: it re-roots what would nest too
    /// deep instead.)
    #[error("groups can nest at most {max} levels deep, counting the root")]
    GroupTooDeep {
        /// The deepest level a group may sit at.
        max: u32,
    },

    /// A [`FileWatcher`](crate::FileWatcher) failed to initialise or run.
    /// Only produced on the explicit `NotifyFileWatcher::new` path; the
    /// engine itself never instantiates a watcher.
    #[error("file watcher error: {0}")]
    FileWatcher(#[from] crate::file_watcher::FileWatcherError),

    /// The caller-supplied [`keepass_merge::Resolution`] passed to
    /// [`crate::Engine::apply_conflict_resolution`] doesn't line up
    /// with the stashed [`crate::events::ConflictPayload`]: an unknown
    /// entry, an unknown field, a missing per-entry decision, or a
    /// `KeepBoth` on an attachment that isn't `BothDiffer`. The exact
    /// `keepass-merge` validation message is carried verbatim.
    ///
    /// Also raised when the mirror has changed since the resolver opened, and
    /// the entry in conflict, or the version held against it, is no longer as
    /// shown, as the choice was made without seeing that; or when the mirror
    /// kept changing while the choice was applied. Nothing was applied and the conflict
    /// stays held: rebuild the resolver with
    /// [`crate::Engine::held_conflict_payload`] and ask again. And raised by
    /// that call itself if the mirror kept changing while it settled the held
    /// rows: open it again.
    #[error("resolution does not match stashed conflict: {reason}")]
    ResolutionMismatch {
        /// What didn't match.
        reason: String,
    },

    /// A vault offered across the mirror↔file boundary is a **different
    /// vault** from the one this mirror holds — its root-group UUID, the
    /// vault's identity (see [`crate::identity`]), differs from the
    /// mirror's. Raised by [`crate::Engine::ensure_same_vault`]: on every
    /// peer ingest (merging would fold a stranger's entries into this
    /// vault) and by writers about to overwrite a file (saving would
    /// replace the stranger's vault with this one). Refused before
    /// anything is written: the mirror and the file are untouched.
    ///
    /// Raised only after the file has decrypted under the supplied key
    /// factors — a wrong password or keyfile fails first, as
    /// [`Self::VaultKeyRefused`].
    ///
    /// The message names only the file's own root group. `expected` is this
    /// vault's identity, which whoever offered the file need not know, so it
    /// is never rendered: it is here for callers in this process to compare.
    #[error("the vault file is a different vault (root group {found}); refusing to touch it")]
    VaultIdentityMismatch {
        /// The mirror's root-group UUID — the vault it was ingested from.
        expected: uuid::Uuid,
        /// The root-group UUID of the file (or peer vault) offered.
        found: uuid::Uuid,
    },

    /// A replica on the other side of the mirror↔file boundary is the same
    /// vault but a different **kind**: one side carries the test-vault
    /// marker ([`crate::test_vault`]) and the other doesn't. Raised by
    /// [`crate::Engine::ensure_same_replica`]: on every peer ingest and
    /// every reconcile against the file on disk (merging would mix the two
    /// kinds), and by writers about to overwrite a file (saving would put
    /// one kind's contents over the other's). Refused before anything is
    /// written: the mirror and the file are untouched.
    ///
    /// Raised only after the replica has decrypted under the supplied key
    /// factors and passed the identity gate.
    #[error("{}", crate::test_vault::mismatch_message(*local_is_test, *replica_is_test))]
    TestVaultMarkerMismatch {
        /// Whether this mirror is a test vault.
        local_is_test: bool,
        /// Whether the replica offered is a test vault.
        replica_is_test: bool,
    },

    /// A peer replica's KDBX envelope demands a different **KDF cost** from
    /// the vault file this mirror was ingested from: its KDF parameters,
    /// salt aside, differ (see [`crate::kdf_cost`]). Replicas of one vault
    /// share their KDF parameters, so a differing cost is either a re-key
    /// that changed them — which needs its own deliberate path — or a file
    /// crafted to make its reader allocate or spin without bound. Raised by
    /// [`crate::Engine::ingest_peer_from_kdbx`] from the peer's outer header
    /// alone, **before** any key derivation: the refusal costs no KDF work
    /// and writes nothing.
    ///
    /// Raised ahead of the identity and kind gates, which need the
    /// decrypted replica.
    #[error(
        "the peer replica's KDF ({peer}) differs from this vault's ({local}); \
         refusing it before deriving"
    )]
    KdfParametersMismatch {
        /// The KDF cost of this mirror's vault file.
        local: crate::kdf_cost::KdfCost,
        /// The KDF cost the peer replica's header demands.
        peer: crate::kdf_cost::KdfCost,
    },

    /// The mirror holds no readable record of its vault file's KDF
    /// parameters — no outer-header fact row (a mirror never ingested from
    /// its file since they were first recorded), or one that no longer
    /// decodes — so a peer replica's KDF cost has nothing to be checked
    /// against and the peer ingest is refused. Any ingest or reconcile of the
    /// vault's file records them.
    #[error(
        "this vault's mirror records no KDF parameters to check a peer replica \
         against; re-ingest or reconcile it from the vault file"
    )]
    MirrorKdfUnknown,

    /// The vault's own file demands a KDF cost this process won't derive
    /// without the user's say-so (see [`crate::kdf_cost::check_vault_file`]):
    /// its cost differs from the one `recorded` for it (its KDF settings
    /// were changed, perhaps in another client), or nothing is recorded and
    /// it goes past the [`crate::kdf_cost::KdfCeiling`]. Raised from the
    /// file's outer header alone, before any key derivation; nothing is
    /// derived or written. Show the user `file`, and on their yes pass it
    /// back as [`crate::kdf_cost::KdfPolicy::approved`].
    #[error(
        "the vault file's KDF ({file}) needs approval before deriving{}",
        recorded_kdf_suffix(.recorded.as_ref())
    )]
    KdfApprovalRequired {
        /// The cost the mirror recorded for the vault's file, if any.
        recorded: Option<crate::kdf_cost::KdfCost>,
        /// The cost the file's header demands.
        file: crate::kdf_cost::KdfCost,
    },

    /// The vault file a write was about to replace is no longer the one
    /// this mirror last corresponded with: it changed after the mirror was
    /// brought current with it, so writing over it could discard that
    /// change — or another vault moved into its place. Checked from the
    /// file's stat signature; nothing written. Bring the mirror current
    /// with the file and retry.
    #[error("the vault file changed since this mirror was brought current with it")]
    VaultFileChanged,

    /// The file opened, but not under the key factors (password + keyfile)
    /// the mirror last recorded as opening this vault: it is an older copy,
    /// brought back after they were changed, or they were changed in another
    /// app. Taking the first would bring the old password back, so nothing is
    /// merged and nothing written until the caller shows it holds the recorded
    /// ones too ([`crate::Engine::reconcile_after_key_change`]). A mirror that
    /// recorded none takes whatever opens.
    #[error(
        "the file opened under different key factors than the ones that last opened this vault"
    )]
    OtherKeyFactors,

    /// A save's durable file write **succeeded** — the projected bytes ARE on
    /// disk at the save path — but a post-write bookkeeping step then failed.
    /// The underlying cause is carried inside. Two kinds of step raise it, and
    /// the mirror is left in a different state by each:
    ///
    /// - **The recording inside the save** — reading the written file's
    ///   signature, or recording the mirror↔file correspondence. That
    ///   did not commit, so `persisted_seq` / `kdbx_state_signature` stay
    ///   stale and the mirror still counts the write as owed. Save again on
    ///   this engine, whose merged-file mark lets that through, or reconcile
    ///   on a new one; after a save that changed the vault's KDF settings no
    ///   mark is set, so this engine refuses the next save with
    ///   [`Self::VaultFileChanged`] and the reconcile is the only heal.
    /// - **A settle tail that runs after the correspondence was recorded** —
    ///   `settle_new_file` for a new vault file or a KDF-cost adoption. The
    ///   correspondence IS committed, so the recorded signature already is
    ///   the file and [`Self::VaultFileChanged`] does NOT arise. For a new
    ///   file the next ordinary save records what settling would have. For a
    ///   KDF adoption the recorded cost is left stale, so the next direct
    ///   save is refused [`Self::KdfApprovalRequired`] and a reconcile
    ///   returns unchanged; the heal is re-adopting the peer copy. (The
    ///   adoption path's later sync-head record raises the same outcome, but
    ///   by then the cost is settled, so the next save simply succeeds.)
    ///
    /// Either way, callers must **not** treat this as a "nothing written"
    /// failure: unlike a pre-write refusal (facets, attachment size,
    /// projection, serialise, `VaultFileChanged`, or the atomic write
    /// itself), the file at the path now holds this mirror's projection.
    #[error("the vault file was written but recording the correspondence did not complete: {0}")]
    SaveWrittenNotRecorded(Box<EngineError>),

    /// This mirror was built before it kept every facet of its vault file
    /// ([`crate::FacetCapture::PredatesBundle`]): what the file holds
    /// beyond the mirror's own fields was never read into it, so a file
    /// written from it would drop that. It refuses to write the vault file
    /// and to serve the vault to sync peers; nothing was written. Rebuild
    /// the mirror from the vault file ([`crate::Engine::rebuild_local_data`]),
    /// which captures every facet.
    #[error("this mirror predates facet capture; rebuild it from the vault file")]
    MirrorNeedsRebuild,

    /// Approved KDF settings the vault file's format can't carry — Argon2
    /// for a KDBX3 file, whose outer header holds AES-KDF rounds only. An
    /// approval covers the KDF settings, not a change of format, so the
    /// adoption ([`crate::Engine::adopt_peer_kdf`]) is refused from the
    /// headers alone, before any key derivation; nothing merged or written.
    #[error("this vault's KDBX3 file can't carry the approved KDF ({kdf}); only AES-KDF")]
    KdfUnsupportedByFormat {
        /// The approved cost the file's format can't carry.
        kdf: crate::kdf_cost::KdfCost,
    },

    /// A custom field was given a name it can't take. Either the name of one
    /// of the five standard KDBX entry strings (`Title`, `UserName`,
    /// `Password`, `URL`, `Notes`): the KDBX format keys standard and custom
    /// strings alike by name, so such a field would replace the real one
    /// when the file is next read. Or a name holding a character a KDBX file
    /// can't (most C0 controls, a carriage return, U+FFFE, U+FFFF), which
    /// keepass-core refuses to save. Nothing was written. (The entry's own
    /// password is set under `Password` through
    /// [`crate::Engine::set_protected_field`], which stays allowed.)
    #[error(
        "{name:?} can't be used for a custom field: it is a standard field name or holds characters a vault file can't"
    )]
    ReservedFieldName {
        /// The refused field name.
        name: String,
    },

    /// A user's group delete ([`crate::Engine::discard_group`]) was asked to
    /// delete the Recycle Bin or a group holding it: that would delete the
    /// bin and everything in it, including the entries the delete would have
    /// put there. Nothing was written.
    #[error(
        "the group is or holds the Recycle Bin, so deleting it would delete the bin and everything in it"
    )]
    RecycleBinInsideGroup,

    /// An old version of an entry can't be deleted
    /// ([`crate::Engine::delete_history_version`]) because the entry's list of
    /// deleted versions ([`keepass_merge::TOMBSTONE_CUSTOM_DATA_KEY`]) can't
    /// be read. The deletion must be recorded there, or another copy of the
    /// vault would bring the version back, and replacing the list would drop
    /// the deletions it records. Nothing was written. The message carries
    /// nothing from the list, whose contents are unknown.
    #[error(
        "the entry's record of deleted versions can't be read, so no version can be deleted from it"
    )]
    HistoryTombstonesUnreadable,

    /// The entry has no version with the [`crate::HistoryVersionId`] asked
    /// for: it was deleted or trimmed, here or by a merge, after the caller
    /// listed it. Nothing was read or written.
    #[error("the entry's history no longer has that version")]
    HistoryVersionGone,

    /// The vault holds more than its file can: `keepass-core` reads no
    /// larger file, so none is written. From a save, the file is as it was
    /// and the mirror keeps every change, still owed to it; every later save
    /// is refused too until enough is removed. From adding an attachment,
    /// nothing was written.
    ///
    /// Attachments are the likely cause, and an old version keeps those it
    /// had: removing one from its entry frees no room while history holds it.
    #[error("the vault is too large to save: {0}")]
    VaultTooLarge(#[from] keepass_core::error::SaveTooLarge),

    /// A peer's copy was offered under the owner id that stands for the
    /// vault's own file, so its conflicts would replace the file's. Nothing
    /// was read or written.
    #[error("a peer's copy can't be ingested under the vault file's own owner id")]
    ReservedOwner,

    /// A delete that may not be permanent ([`crate::PermanentDelete::Refuse`])
    /// can't be kept: the vault has no Recycle Bin and keeps none, or the
    /// group is already inside the bin. Nothing was written.
    #[error("the delete would be permanent, not a move to the Recycle Bin")]
    WouldDeletePermanently,
    /// A read-then-write operation found the mirror had changed under it: its
    /// `mutation_seq` moved between the projection (or history read) the
    /// operation was planned on and the write lock it then took, so another
    /// connection committed a mutation meanwhile. Acting on the stale plan
    /// could overwrite that change or act on a row that has since shifted, so
    /// nothing of it was written (though a merge may have settled a held
    /// conflict first). Re-read the current state and retry.
    #[error("the vault changed while this operation was being prepared; re-read and retry")]
    MirrorChangedMeanwhile,
}

/// True when a `keepass-core` unlock failed because the composite key
/// didn't open the file (`keepass-core` reports a wrong key and a damaged
/// key check as one decryption failure), as opposed to a KDF, I/O or
/// structural failure. The one test for [`EngineError::VaultKeyRefused`],
/// shared with the FFI.
#[must_use]
pub fn is_key_refusal(err: &keepass_core::Error) -> bool {
    matches!(
        err,
        keepass_core::Error::Crypto(keepass_core::crypto::CryptoError::Decrypt)
    )
}

/// What a failed `unlock` of a KDBX file means: [`EngineError::VaultKeyRefused`]
/// when the key didn't open it ([`is_key_refusal`]), otherwise
/// [`EngineError::KdbxUnreadable`] naming `context` and the cause. A derivation
/// that couldn't run (too little memory) or a field protector with no key says
/// nothing about the file, so those are [`EngineError::Serialise`].
pub(crate) fn unlock_failure(context: &str, err: &keepass_core::Error) -> EngineError {
    use keepass_core::{Error, crypto::CryptoError};

    if is_key_refusal(err) {
        return EngineError::VaultKeyRefused;
    }
    let message = format!("{context}: {err}");
    match err {
        Error::Crypto(CryptoError::Kdf) | Error::Protector(_) => EngineError::Serialise(message),
        _ => EngineError::KdbxUnreadable(message),
    }
}

/// What a failed `save_to_bytes` means: [`EngineError::VaultTooLarge`] when
/// the vault has outgrown its file, otherwise [`EngineError::Serialise`].
pub(crate) fn save_failure(err: &keepass_core::Error) -> EngineError {
    match err {
        keepass_core::Error::SaveTooLarge(too_large) => (*too_large).into(),
        other => EngineError::Serialise(other.to_string()),
    }
}

/// The " (this vault's is …)" tail of a `KdfApprovalRequired` message,
/// when a cost is recorded — shared with the FFI's display-string variant.
pub fn recorded_kdf_suffix<T: std::fmt::Display + ?Sized>(recorded: Option<&T>) -> String {
    recorded.map_or_else(String::new, |r| format!(" (this vault's is {r})"))
}

impl EngineError {
    /// Whether this is a disk with no room left (or a quota reached), met
    /// writing a file or the mirror itself.
    #[must_use]
    pub fn is_storage_full(&self) -> bool {
        match self {
            Self::Io(e) => matches!(
                e.kind(),
                std::io::ErrorKind::StorageFull | std::io::ErrorKind::QuotaExceeded
            ),
            Self::Sqlite(e) => e.sqlite_error_code() == Some(rusqlite::ErrorCode::DiskFull),
            _ => false,
        }
    }

    /// True iff this error means the vault's local `SQLCipher` *sidecar* —
    /// a disposable derived cache of the canonical KDBX — can't be used
    /// because its cached key material is missing/invalid, so the engine
    /// can self-heal by discarding the sidecar and re-ingesting from the
    /// KDBX (via [`Engine::rebuild_local_data`](crate::Engine::rebuild_local_data)).
    ///
    /// Two recoverable shapes, distinguished by where they surface:
    /// - [`WrongKey`](Self::WrongKey) — the `SQLCipher` mirror key no
    ///   longer decrypts the sidecar (a wiped / rotated keystore key).
    ///   This is the ONLY recoverable signal observable from
    ///   [`Engine::open`](crate::Engine::open); that call never sees the
    ///   master password or the KDBX, so it can never be a wrong-password
    ///   failure in disguise.
    /// - the protected-field *read* failures —
    ///   [`Projection`](Self::Projection) / [`Reveal`](Self::Reveal)
    ///   `Unwrap` / `SessionKey` — meaning the field-protection session
    ///   key can't open the sidecar's sealed blobs (a rotated
    ///   Secure-Enclave session key). These surface only *after* a
    ///   successful open, on the first protected read / projection.
    ///
    /// Deliberately **not** recoverable — rebuilding can't help, or would
    /// mask a real fault, or would lose data:
    /// - [`KeyProvider`](Self::KeyProvider): the keystore couldn't yield a
    ///   key at all (transient lock, or a durably-absent entry). A rebuild
    ///   re-enters the same `acquire_db_key` on re-open, so it is futile —
    ///   and, because open never provisions, would leave the vault bricked.
    /// - [`Wrap`](Self::Wrap), the top-level [`SessionKey`](Self::SessionKey),
    ///   and [`Ingest`](Self::Ingest): *write*-side seal / session-key /
    ///   source-KDBX failures on a live mutation or ingest, not a stale
    ///   read cache. The read-side stale-session-key case is covered above
    ///   by the `Projection` / `Reveal` `SessionKey` arms; the top-level
    ///   `SessionKey` variant is minted only on the mutation path, so
    ///   rebuilding it would silently discard the in-flight write — the
    ///   same hazard the `Wrap` exclusion guards against.
    /// - wrong master password / corrupt KDBX: never reach this classifier
    ///   at all — they surface at the ingest / reconcile (KDBX) layer, a
    ///   rung below the sidecar, as [`VaultKeyRefused`](Self::VaultKeyRefused).
    /// - [`Sqlite`](Self::Sqlite), [`Migration`](Self::Migration),
    ///   [`Random`](Self::Random), [`Io`](Self::Io) and the rest: genuine
    ///   faults that must be surfaced, never silently healed.
    ///
    /// This is the single source of truth for the self-heal trigger, and
    /// it is deliberately classified on the *engine* error — the
    /// FFI-flattened error folds the recoverable unwrap failures and
    /// genuine corruption into one opaque variant, so the decision must be
    /// made here, before that boundary.
    #[must_use]
    pub fn is_recoverable_sidecar_failure(&self) -> bool {
        matches!(
            self,
            Self::WrongKey
                | Self::Projection(ProjectionError::Unwrap(_) | ProjectionError::SessionKey(_))
                | Self::Reveal(RevealError::Unwrap(_) | RevealError::SessionKey(_))
        )
    }
}

/// Errors surfaced specifically by [`crate::Engine::project_to_vault`].
///
/// Projection is mostly a fan of `SELECT`s + an AES-GCM unwrap pass;
/// failure modes outside the `SQLite` layer fall into this enum.
#[derive(thiserror::Error, Debug)]
#[non_exhaustive]
pub enum ProjectionError {
    /// The configured [`keepass_core::protector::FieldProtector`] could
    /// not produce the session key needed to unwrap protected fields.
    #[error("session key unavailable: {0}")]
    SessionKey(String),

    /// AES-GCM open of a protected field blob failed under the
    /// supplied session key — either the wire shape is wrong, the tag
    /// doesn't verify, or the plaintext wasn't valid UTF-8.
    #[error("protected field unwrap failed: {0}")]
    Unwrap(String),

    /// A persisted shape violates an invariant we rely on (no root
    /// group, multiple root groups, attachment hash with wrong width,
    /// parent uuid that doesn't resolve, …). Means either a corrupt
    /// `SQLite` file or a producer that doesn't match this crate's
    /// ingest path.
    #[error("schema invariant violated: {0}")]
    SchemaInvariant(String),

    /// `serde_json` failed to deserialise a row from
    /// `entry_history.snapshot_json`. Surfaces a producer mismatch
    /// (a foreign writer emitted a different shape) or genuine
    /// corruption.
    #[error("history snapshot deserialisation failed: {0}")]
    Json(#[from] serde_json::Error),
}

/// Errors surfaced specifically by the reveal methods on
/// [`crate::Engine`] — [`crate::Engine::reveal_password`],
/// [`crate::Engine::reveal_custom_field`], and
/// [`crate::Engine::reveal_history_field`].
///
/// Lookup failures (no matching row) surface as
/// [`EngineError::NotFound`] rather than a variant on this enum, mirroring
/// the broader engine convention that "missing entity" is a query-shape
/// concern distinct from a crypto / decode failure.
#[derive(thiserror::Error, Debug)]
#[non_exhaustive]
pub enum RevealError {
    /// The configured [`keepass_core::protector::FieldProtector`] could
    /// not produce the session key needed to unwrap the protected blob.
    #[error("session key unavailable: {0}")]
    SessionKey(String),

    /// AES-GCM open of the protected blob failed — either the wire
    /// shape is wrong, the tag doesn't verify, or the plaintext wasn't
    /// valid UTF-8.
    #[error("protected field unwrap failed: {0}")]
    Unwrap(String),

    /// `serde_json` failed to deserialise a history snapshot. Same
    /// producer-mismatch / corruption story as
    /// [`ProjectionError::Json`].
    #[error("history snapshot deserialisation failed: {0}")]
    Json(#[from] serde_json::Error),
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::key_provider::KeyProviderError;

    #[test]
    fn recoverable_sidecar_failures_are_exactly_the_stale_key_class() {
        // RECOVERABLE: a wiped/rotated mirror key (at open) and the
        // protected-field unwrap / session-key-unavailable failures (a
        // rotated session key, surfaced post-open).
        let recoverable = [
            EngineError::WrongKey,
            // The read-side stale-session-key failures (a rotated session
            // key, surfaced post-open on a projection / reveal).
            EngineError::Projection(ProjectionError::Unwrap("tag mismatch".into())),
            EngineError::Projection(ProjectionError::SessionKey("se gone".into())),
            EngineError::Reveal(RevealError::Unwrap("tag mismatch".into())),
            EngineError::Reveal(RevealError::SessionKey("se gone".into())),
        ];
        for err in &recoverable {
            assert!(
                err.is_recoverable_sidecar_failure(),
                "{err:?} should be a recoverable sidecar failure",
            );
        }
    }

    #[test]
    fn non_recoverable_failures_are_not_self_healed() {
        // NOT recoverable: rebuilding can't help, or would mask a real
        // fault, or would discard an in-flight write.
        let not_recoverable = [
            // Couldn't acquire a key at all — re-open re-enters the same
            // acquire; a rebuild is futile.
            EngineError::KeyProvider(KeyProviderError::KeyUnavailable("locked".into())),
            // WRITE-side seal / session-key on a live mutation — not a
            // stale read cache; rebuilding would drop the in-flight write.
            // (The read-side stale-session-key case is the Projection /
            // Reveal SessionKey arms above; the top-level SessionKey is
            // minted only on the mutation path.)
            EngineError::Wrap("seal failed".into()),
            EngineError::SessionKey("se gone".into()),
            EngineError::Ingest(IngestError::Wrap("seal failed".into())),
            EngineError::Ingest(IngestError::SessionKey("se gone".into())),
            // The disk-KDBX layer: wrong password / corruption surface here,
            // never as a sidecar failure.
            EngineError::VaultKeyRefused,
            // Producer mismatch / genuine corruption of the sidecar shape.
            EngineError::Projection(ProjectionError::SchemaInvariant("no root group".into())),
            // Plain faults that must be surfaced.
            EngineError::NotEvaluable,
            EngineError::CycleDetected,
            EngineError::GroupTooDeep {
                max: keepass_core::xml::MAX_GROUP_DEPTH,
            },
            EngineError::NotFound { entity: "password" },
            EngineError::VaultTooLarge(keepass_core::error::SaveTooLarge::Structure { limit: 1 }),
        ];
        for err in &not_recoverable {
            assert!(
                !err.is_recoverable_sidecar_failure(),
                "{err:?} must NOT be self-healed",
            );
        }
    }

    #[test]
    fn only_a_decrypt_failure_is_a_key_refusal() {
        use keepass_core::crypto::CryptoError;
        assert!(is_key_refusal(&CryptoError::Decrypt.into()));
        // A derivation that couldn't run says nothing about the key.
        assert!(!is_key_refusal(&CryptoError::Kdf.into()));
        assert!(!is_key_refusal(&std::io::Error::other("disk").into()));

        assert!(matches!(
            unlock_failure("unlock disk kdbx", &CryptoError::Decrypt.into()),
            EngineError::VaultKeyRefused
        ));
        let EngineError::Serialise(msg) =
            unlock_failure("unlock disk kdbx", &CryptoError::Kdf.into())
        else {
            panic!("a KDF failure must stay a Serialise error");
        };
        assert!(msg.starts_with("unlock disk kdbx: "), "{msg}");
        assert!(matches!(
            unlock_failure(
                "unlock disk kdbx",
                &CryptoError::HmacMismatch { index: 0 }.into()
            ),
            EngineError::KdbxUnreadable(_)
        ));
    }

    #[test]
    fn a_full_disk_is_told_from_other_failures() {
        use std::io::ErrorKind;
        let io = |kind: ErrorKind| EngineError::Io(kind.into());
        assert!(io(ErrorKind::StorageFull).is_storage_full());
        assert!(io(ErrorKind::QuotaExceeded).is_storage_full());
        assert!(!io(ErrorKind::PermissionDenied).is_storage_full());
        let sqlite = |code| {
            EngineError::Sqlite(rusqlite::Error::SqliteFailure(
                rusqlite::ffi::Error::new(code),
                None,
            ))
        };
        assert!(sqlite(rusqlite::ffi::SQLITE_FULL).is_storage_full());
        assert!(!sqlite(rusqlite::ffi::SQLITE_BUSY).is_storage_full());
    }

    #[test]
    fn a_save_too_large_stays_typed() {
        use keepass_core::error::SaveTooLarge;
        let too_large = SaveTooLarge::Structure { limit: 1 };
        assert!(matches!(
            save_failure(&too_large.into()),
            EngineError::VaultTooLarge(e) if e == too_large
        ));
        assert!(matches!(
            save_failure(&std::io::Error::other("disk").into()),
            EngineError::Serialise(_)
        ));
    }
}
