mod attachment_space;
pub use attachment_space::{AttachmentHolder, StoredAttachment};
pub mod conflict_resolution;
mod conflict_rows;
pub mod eff_wordlist;
pub mod engine;
pub mod error;
pub mod events;
mod facets;
pub use facets::FacetCapture;
pub mod file_watcher;
pub mod fingerprint;
mod history_snapshot;
mod history_version;
pub use history_version::HistoryVersionId;
pub mod identity;
pub mod ingest;
pub mod kdf_cost;
pub mod key_provider;
pub mod meta;
pub mod migrations;
pub mod model;
pub mod mutations;
pub mod portable;
pub mod predicate;
pub mod predicate_builtin;
pub mod predicate_sql;
pub mod projection;
pub mod reads;
pub mod reconcile;
pub mod reveal;
pub mod save;
#[cfg(test)]
mod settle_tests;
pub mod smart_folder;
pub mod strength;
pub mod syllable_generator;
pub mod test_vault;
pub mod totp;
pub mod url_matcher;
mod util;
pub mod uuid_source;

pub use engine::{
    DisconnectReason, Engine, FileStanding, ReconcileTrigger, SessionKeyStatus, VaultState,
};
pub use error::{EngineError, IngestError, ProjectionError, RevealError};
pub use events::{
    ChangeEvent, ConflictPayload, DataChangeObserver, EntryDeletionInfo, EntryMove,
    EntryParentGroups, GroupDeletionInfo, GroupMove,
};
pub use file_watcher::{
    FileWatcher, FileWatcherError, FileWatcherEvent, FileWatcherObserver, NotifyFileWatcher,
};
pub use fingerprint::fingerprint;
pub use kdf_cost::{KdfCeiling, KdfCost, KdfEstimate, KdfPolicy, KdfWeakening};
pub use key_provider::{DbKey, KeyProvider, KeyProviderError};
pub use meta::DatabaseMetadata;
pub use migrations::MigrationError;
pub use model::{
    AttachmentEdits, AttachmentRef, CreatedEntry, CustomDataItemRef, CustomFieldRef, EntryFull,
    EntryRevision, EntrySave, EntrySummary, EntryUpdate, GroupDiscardFate, GroupDiscardPlan,
    GroupNode, GroupRestore, GroupRestorePlacement, GroupUpdate, HistoricCustomField,
    HistoricEntry, IconRef, NewAttachment, NewCustomField, NewEntryFields, NewGroupFields,
    Pagination, PermanentDelete, RecycleBinFilter, SaveOutcome, SearchScope, SmartFolder,
    StrengthBucket,
};
pub use portable::{PortableAttachment, PortableEntry};
pub use predicate::Predicate;
pub use predicate_builtin::{
    BUILTIN_SMART_FOLDERS, BuiltinFolderIcon, BuiltinSmartFolder, BuiltinSmartFolderKind,
    EXPIRING_SOON_WINDOW, RECENTLY_MODIFIED_WINDOW, expired, expiring_soon, recently_modified,
    recycle_bin_contents, weak_password,
};
pub use predicate_sql::{CompileError, CompiledPredicate, compile as compile_predicate};
pub use reconcile::{
    FileShortfall, MergeStats, ParkConflictsResult, ParkedConflictsSummary, PeerCopyIngest,
};
// Re-export the keepass-merge resolution surface as the engine's
// canonical "conflict resolution" carrier. Phase 4 task 4.7 mirrors
// `keepass-merge`'s shape verbatim — wrapping it would be a layer of
// noise without adding any meaning.
pub use keepass_merge::{
    AttachmentChoice, ConflictSide, DeleteEditChoice, Resolution as ConflictResolution,
};
pub use save::{
    EndOn, KdbxStateSignature, KeyChange, MirrorHeld, PersistenceReport, PersistenceState,
    PersistenceTap, SelfWriteSignature, VouchedFile,
};
pub use strength::{Strength, strength};
pub use totp::{
    TotpAlgorithm, TotpError, TotpParams, base32_decode as totp_base32_decode,
    generate_code as totp_generate_code, is_login_code_secret, parse_keepass as totp_parse_keepass,
    parse_keepassxc as totp_parse_keepassxc, parse_uri as totp_parse_uri,
    progress as totp_progress, seconds_remaining as totp_seconds_remaining,
};
