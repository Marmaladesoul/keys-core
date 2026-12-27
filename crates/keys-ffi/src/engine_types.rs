//! Wire-friendly mirrors of the [`keys_engine`] model + event types.
//!
//! Conversion is one-way (engine → FFI) for reads, two-way (FFI ↔
//! engine) for mutations. UUIDs cross as canonical lowercase strings;
//! `Duration` crosses as integer seconds (uniffi has no native
//! `Duration`); `SecretString` collapses to `String` at the FFI
//! boundary (uniffi can't preserve zeroize-on-drop into Swift `String`).
//!
//! **Predicate FFI shape (the maintainer 2026-05-16):** the engine's
//! [`keys_engine::Predicate::Unknown`] variant — which carries an
//! arbitrary [`serde_json::Value`] from a newer producer — is **not
//! exposed** as a constructable arm here. Frontends can't usefully
//! build one, and the only consumer that ever produces it (the smart-
//! folder JSON decoder) won't round-trip through this enum. If a
//! caller fetches a smart folder containing an `Unknown` node, the
//! `evaluable` flag will be `false` and the predicate-bearing methods
//! will surface [`crate::EngineError::NotEvaluable`] — the caller never
//! needs to inspect the variant directly.

// Per-method `# Errors` doc would be a copy of EngineError's variants;
// the enum carries that info.
#![allow(clippy::missing_errors_doc)]
// All the FFI-mirror types name engine types whose docs use bare
// terms like `update_entry`, `SQLite`, `IconRef`. Backticking each one
// in every doc comment would be noise; the originals are clear.
#![allow(clippy::doc_markdown)]

use std::time::Duration;

use keys_engine as eng;
use uuid::Uuid;

use crate::engine_error::EngineError;

// ────────────────────────────────────────────────────────────────────────
// Pagination
// ────────────────────────────────────────────────────────────────────────

/// Page window for paginated listing methods.
#[derive(uniffi::Record, Debug, Clone, Copy)]
pub struct Page {
    /// Number of rows to skip before the first returned row.
    pub offset: u64,
    /// Maximum number of rows to return. Pass [`u64::MAX`] for "no limit".
    pub limit: u64,
}

impl From<Page> for eng::Pagination {
    fn from(p: Page) -> Self {
        Self {
            offset: p.offset,
            limit: p.limit,
        }
    }
}

/// `(mtime, size)` signature of the KDBX file whose contents the
/// engine's SQLite mirror currently corresponds to. See
/// [`crate::Engine::kdbx_state_signature`].
#[derive(uniffi::Record, Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdbxStateSignatureFfi {
    /// `modified` timestamp of the KDBX file, in milliseconds since the
    /// Unix epoch.
    pub mtime_ms: i64,
    /// Byte length of the KDBX file.
    pub byte_count: u64,
}

impl From<eng::KdbxStateSignature> for KdbxStateSignatureFfi {
    fn from(s: eng::KdbxStateSignature) -> Self {
        Self {
            mtime_ms: s.mtime_ms,
            byte_count: s.byte_count,
        }
    }
}

/// The engine's persistence watermark — "does the KDBX file still owe
/// a write?", answered below the seam instead of by per-call-site
/// frontend convention. See [`crate::Engine::persistence_state`].
#[derive(uniffi::Record, Debug, Clone, Copy, PartialEq, Eq)]
pub struct PersistenceStateFfi {
    /// Monotonic content-change counter; advances with every projected
    /// vault-content change (trigger-maintained, transactional with
    /// the mutation).
    pub mutation_seq: i64,
    /// `mutation_seq` captured at the start of the last successful
    /// persist / mirror↔disk correspondence point (save, ingest,
    /// rebuild).
    pub persisted_seq: i64,
    /// `mutation_seq > persisted_seq` — computed engine-side so no
    /// client re-derives the comparison.
    pub is_dirty: bool,
}

impl From<eng::PersistenceState> for PersistenceStateFfi {
    fn from(s: eng::PersistenceState) -> Self {
        Self {
            mutation_seq: s.mutation_seq,
            persisted_seq: s.persisted_seq,
            is_dirty: s.is_dirty(),
        }
    }
}

/// Blob-pool stats returned by [`crate::Engine::attachment_blob_stats`].
/// Uniffi can't return a tuple from a method elegantly, so this is the
/// FFI carrier.
#[derive(uniffi::Record, Debug, Clone, Copy)]
pub struct AttachmentBlobStats {
    /// Number of rows in the content-addressed `attachment_blob` pool.
    pub count: u64,
    /// Sum of the pool rows' payload sizes, in bytes.
    pub bytes: u64,
}

/// An attachment the vault file holds, once however many places refer to
/// it. See [`crate::Engine::largest_attachments`].
#[derive(uniffi::Record, Debug, Clone)]
pub struct StoredAttachment {
    /// Its size in bytes.
    pub size: u64,
    /// Every place that holds it. The file keeps it until all of them have
    /// let it go.
    pub holders: Vec<AttachmentHolder>,
}

/// One entry that holds an attachment under one name, now or in an old
/// version.
#[derive(uniffi::Record, Clone)]
pub struct AttachmentHolder {
    pub entry_uuid: String,
    /// The entry's title now.
    pub entry_title: String,
    /// Whether the entry is in the Recycle Bin, or in a group that is.
    pub is_recycled: bool,
    /// The attachment's name.
    pub name: String,
    /// Whether the entry has it now, not only in old versions. Taking it off
    /// the entry makes one more old version that has it.
    pub on_entry: bool,
    /// The old versions that have it, oldest first, each as
    /// [`HistoricEntry::id`]: what `delete_history_version` takes. Like that
    /// one, don't log them or keep them outside the vault.
    pub version_ids: Vec<String>,
}

/// Leaves out the version ids, which cover passwords.
impl std::fmt::Debug for AttachmentHolder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AttachmentHolder")
            .field("entry_uuid", &self.entry_uuid)
            .field("on_entry", &self.on_entry)
            .field("versions", &self.version_ids.len())
            .finish_non_exhaustive()
    }
}

impl From<eng::StoredAttachment> for StoredAttachment {
    fn from(a: eng::StoredAttachment) -> Self {
        Self {
            size: a.size,
            holders: a.holders.into_iter().map(AttachmentHolder::from).collect(),
        }
    }
}

impl From<eng::AttachmentHolder> for AttachmentHolder {
    fn from(h: eng::AttachmentHolder) -> Self {
        Self {
            entry_uuid: h.entry_uuid.to_string(),
            entry_title: h.entry_title,
            is_recycled: h.is_recycled,
            name: h.name,
            on_entry: h.on_entry,
            version_ids: h.versions.iter().map(|v| v.as_str().to_owned()).collect(),
        }
    }
}

/// `(tag_name, count)` pair returned by
/// [`crate::Engine::tag_usage_counts`]. Uniffi can't return a tuple
/// from a method elegantly, so this is the FFI carrier.
#[derive(uniffi::Record, Debug, Clone)]
pub struct TagUsageCount {
    /// Tag name as stored in the `tag` table.
    pub name: String,
    /// Number of entries referencing this tag, including recycle-bin
    /// entries.
    pub count: u64,
}

// ────────────────────────────────────────────────────────────────────────
// Enums
// ────────────────────────────────────────────────────────────────────────

/// Scope of an [`crate::Engine::search`] query.
#[derive(uniffi::Enum, Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SearchScope {
    /// Title + username + url + notes + tags.
    #[default]
    AnyField,
    /// Title only.
    TitleOnly,
    /// Notes only.
    NotesOnly,
}

impl From<SearchScope> for eng::SearchScope {
    fn from(s: SearchScope) -> Self {
        match s {
            SearchScope::AnyField => Self::AnyField,
            SearchScope::TitleOnly => Self::TitleOnly,
            SearchScope::NotesOnly => Self::NotesOnly,
        }
    }
}

/// Recycle-bin filter for an [`crate::Engine::search`] query. See
/// [`keys_engine::RecycleBinFilter`] — bin inclusion is an explicit
/// caller choice (a "Deleted items" view searches *inside* the bin),
/// and membership is by bin-subtree ancestry, so entries buried in a
/// just-recycled group filter correctly on a warm mirror.
#[derive(uniffi::Enum, Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RecycleBinFilter {
    /// Live entries only — everything outside the recycle-bin subtree.
    #[default]
    ExcludeRecycled,
    /// Entries inside the recycle-bin subtree only.
    RecycledOnly,
    /// No bin filtering — live and recycled entries both match.
    IncludeRecycled,
}

impl From<RecycleBinFilter> for eng::RecycleBinFilter {
    fn from(f: RecycleBinFilter) -> Self {
        match f {
            RecycleBinFilter::ExcludeRecycled => Self::ExcludeRecycled,
            RecycleBinFilter::RecycledOnly => Self::RecycledOnly,
            RecycleBinFilter::IncludeRecycled => Self::IncludeRecycled,
        }
    }
}

/// Password strength bucket. See [`keys_engine::StrengthBucket`].
#[derive(uniffi::Enum, Debug, Clone, Copy, PartialEq, Eq)]
pub enum StrengthBucket {
    VeryWeak,
    Weak,
    Reasonable,
    Strong,
    VeryStrong,
}

impl From<eng::StrengthBucket> for StrengthBucket {
    fn from(b: eng::StrengthBucket) -> Self {
        match b {
            eng::StrengthBucket::VeryWeak => Self::VeryWeak,
            eng::StrengthBucket::Weak => Self::Weak,
            eng::StrengthBucket::Reasonable => Self::Reasonable,
            eng::StrengthBucket::Strong => Self::Strong,
            eng::StrengthBucket::VeryStrong => Self::VeryStrong,
        }
    }
}

impl From<StrengthBucket> for eng::StrengthBucket {
    fn from(b: StrengthBucket) -> Self {
        match b {
            StrengthBucket::VeryWeak => Self::VeryWeak,
            StrengthBucket::Weak => Self::Weak,
            StrengthBucket::Reasonable => Self::Reasonable,
            StrengthBucket::Strong => Self::Strong,
            StrengthBucket::VeryStrong => Self::VeryStrong,
        }
    }
}

/// Password strength result: raw character-class entropy plus the
/// derived bucket. Mirrors [`keys_engine::Strength`].
///
/// Used by callers that want to show live strength on an unsaved
/// password (e.g. the password generator preview), where querying the
/// engine's persisted `password_strength_bucket` column isn't an
/// option because the entry doesn't exist yet.
#[derive(uniffi::Record, Debug, Clone, Copy, PartialEq)]
pub struct Strength {
    /// `len * log2(pool_size)` in bits. Zero for empty password.
    pub entropy_bits: f64,
    /// Discrete bucket derived from `entropy_bits` per the engine's
    /// fixed boundaries.
    pub bucket: StrengthBucket,
}

impl From<eng::Strength> for Strength {
    fn from(s: eng::Strength) -> Self {
        Self {
            entropy_bits: s.entropy_bits,
            bucket: s.bucket.into(),
        }
    }
}

/// Reference to an entry/group icon. UUIDs cross as strings.
#[derive(uniffi::Enum, Debug, Clone, PartialEq, Eq)]
pub enum IconRef {
    /// Built-in icon index (0–68).
    Builtin { index: u32 },
    /// Custom icon UUID (canonical lowercase string form).
    Custom { uuid: String },
}

impl From<eng::IconRef> for IconRef {
    fn from(i: eng::IconRef) -> Self {
        match i {
            eng::IconRef::Builtin(idx) => Self::Builtin { index: idx },
            eng::IconRef::Custom(u) => Self::Custom {
                uuid: u.to_string(),
            },
        }
    }
}

impl TryFrom<IconRef> for eng::IconRef {
    type Error = EngineError;

    fn try_from(i: IconRef) -> Result<Self, EngineError> {
        Ok(match i {
            IconRef::Builtin { index } => Self::Builtin(index),
            IconRef::Custom { uuid } => Self::Custom(parse_uuid(&uuid, "icon_uuid")?),
        })
    }
}

// ────────────────────────────────────────────────────────────────────────
// VaultState
// ────────────────────────────────────────────────────────────────────────

/// Lifecycle/health classification for the engine. Mirrors
/// [`keys_engine::VaultState`] + [`keys_engine::DisconnectReason`] flattened
/// into one wire-friendly enum.
#[derive(uniffi::Enum, Debug, Clone, PartialEq, Eq)]
pub enum VaultState {
    Active,
    DisconnectedFileMissing,
    DisconnectedFileUnreadable { reason: String },
    DisconnectedNetworkUnavailable,
    DisconnectedOther { reason: String },
    Error,
}

impl From<eng::VaultState> for VaultState {
    fn from(s: eng::VaultState) -> Self {
        use eng::{DisconnectReason as R, VaultState as S};
        match s {
            S::Active => Self::Active,
            S::Disconnected {
                reason: R::FileMissing,
            } => Self::DisconnectedFileMissing,
            S::Disconnected {
                reason: R::FileUnreadable(r),
            } => Self::DisconnectedFileUnreadable { reason: r },
            S::Disconnected {
                reason: R::NetworkUnavailable,
            } => Self::DisconnectedNetworkUnavailable,
            S::Disconnected {
                reason: R::Other(r),
            } => Self::DisconnectedOther { reason: r },
            // `#[non_exhaustive]` — `Error` plus any future unknown
            // variant collapses to `Error` (the most conservative
            // "writes are not safe" signal).
            other => {
                let _ = other;
                Self::Error
            }
        }
    }
}

// ────────────────────────────────────────────────────────────────────────
// Records — read shapes
// ────────────────────────────────────────────────────────────────────────

/// Custom-field metadata (name + protected flag). Values fetched via
/// reveal API.
#[derive(uniffi::Record, Debug, Clone)]
pub struct CustomFieldRef {
    pub name: String,
    pub is_protected: bool,
}

impl From<eng::CustomFieldRef> for CustomFieldRef {
    fn from(c: eng::CustomFieldRef) -> Self {
        Self {
            name: c.name,
            is_protected: c.is_protected,
        }
    }
}

/// Attachment metadata (name + byte size). Bytes fetched on demand.
#[derive(uniffi::Record, Debug, Clone)]
pub struct AttachmentRef {
    pub name: String,
    pub size: u64,
}

impl From<eng::AttachmentRef> for AttachmentRef {
    fn from(a: eng::AttachmentRef) -> Self {
        Self {
            name: a.name,
            size: a.size,
        }
    }
}

/// Lightweight entry row for listing UIs.
#[derive(uniffi::Record, Debug, Clone)]
pub struct EngineEntrySummary {
    pub uuid: String,
    pub group_uuid: String,
    pub title: String,
    pub username: String,
    pub url: String,
    pub url_host: String,
    /// Notes field (plain text). Surfaced on the summary so the entry
    /// list can drive client-side "notes-only" search-scope narrowing
    /// without a per-row reveal round-trip.
    pub notes: String,
    /// Created-at timestamp, ms since Unix epoch. Powers
    /// "sort by creation date" + date-section headers in the list.
    pub created_at: i64,
    pub modified_at: i64,
    /// Last-accessed timestamp, ms since Unix epoch. Powers
    /// "sort by last access" + Recently-Used section in the list.
    pub accessed_at: i64,
    pub last_used_at: Option<i64>,
    pub password_strength_bucket: Option<StrengthBucket>,
    pub password_entropy: Option<f64>,
    pub attachment_count: u32,
    pub icon: IconRef,
    /// `true` when the entry carries a TOTP secret — either via an
    /// `otpauth://` URL or a custom field named `otp` / `TOTP` /
    /// `OTPAuth` / `TOTP Seed`, or one of `KeePass` 2's
    /// `TimeOtp-Secret*` (for those, an entry stored before the engine knew
    /// the names reads `false` until its content is next edited, or a file
    /// or a merge next writes it). Precomputed on the engine side; the
    /// AutoFill OTP-picker mode filters on this without per-row
    /// field-name inspection.
    pub has_totp: bool,
    /// `true` when the entry is in the Recycle Bin or any group under it
    /// (the designated bin, enabled or not), as `EntryFull` has it.
    /// Filter on this rather than re-deriving bin membership client-side.
    pub is_recycled: bool,
}

impl From<eng::EntrySummary> for EngineEntrySummary {
    fn from(e: eng::EntrySummary) -> Self {
        Self {
            uuid: e.uuid.to_string(),
            group_uuid: e.group_uuid.to_string(),
            title: e.title,
            username: e.username,
            url: e.url,
            url_host: e.url_host,
            notes: e.notes,
            created_at: e.created_at,
            modified_at: e.modified_at,
            accessed_at: e.accessed_at,
            last_used_at: e.last_used_at,
            password_strength_bucket: e.password_strength_bucket.map(Into::into),
            password_entropy: e.password_entropy,
            attachment_count: e.attachment_count,
            icon: e.icon.into(),
            has_totp: e.has_totp,
            is_recycled: e.is_recycled,
        }
    }
}

/// Full entry row for the detail pane.
#[derive(uniffi::Record, Debug, Clone)]
pub struct EntryFull {
    pub uuid: String,
    pub group_uuid: String,
    pub title: String,
    pub username: String,
    pub url: String,
    pub url_host: String,
    pub notes: String,
    pub created_at: i64,
    pub modified_at: i64,
    pub accessed_at: i64,
    pub last_used_at: Option<i64>,
    pub expires_at: Option<i64>,
    /// `true` if the entry is in the Recycle Bin: in the bin group or in a
    /// group anywhere under it.
    pub is_recycled: bool,
    pub password_strength_bucket: Option<StrengthBucket>,
    pub password_entropy: Option<f64>,
    pub icon: IconRef,
    /// `true` when the entry carries a TOTP secret — the same
    /// engine-computed bit as [`EngineEntrySummary::has_totp`], so a
    /// client holding only the full row need not re-derive the rule
    /// from `url` + `custom_fields`.
    pub has_totp: bool,
    pub custom_fields: Vec<CustomFieldRef>,
    pub tags: Vec<String>,
    pub attachments: Vec<AttachmentRef>,
    pub history_count: u32,
    /// Per-entry `<CustomData>` items. Carries Keys-namespaced
    /// extensions like `keys.history_tombstones.v1`. Sorted by `key`.
    pub custom_data: Vec<CustomDataItemFfi>,
}

/// Wire-friendly mirror of [`keys_engine::CustomDataItemRef`].
#[derive(uniffi::Record, Debug, Clone)]
pub struct CustomDataItemFfi {
    pub key: String,
    pub value: String,
    pub last_modified_at: Option<i64>,
}

impl From<eng::CustomDataItemRef> for CustomDataItemFfi {
    fn from(c: eng::CustomDataItemRef) -> Self {
        Self {
            key: c.key,
            value: c.value,
            last_modified_at: c.last_modified_at,
        }
    }
}

impl From<eng::EntryFull> for EntryFull {
    fn from(e: eng::EntryFull) -> Self {
        Self {
            uuid: e.uuid.to_string(),
            group_uuid: e.group_uuid.to_string(),
            title: e.title,
            username: e.username,
            url: e.url,
            url_host: e.url_host,
            notes: e.notes,
            created_at: e.created_at,
            modified_at: e.modified_at,
            accessed_at: e.accessed_at,
            last_used_at: e.last_used_at,
            expires_at: e.expires_at,
            is_recycled: e.is_recycled,
            password_strength_bucket: e.password_strength_bucket.map(Into::into),
            password_entropy: e.password_entropy,
            icon: e.icon.into(),
            has_totp: e.has_totp,
            custom_fields: e.custom_fields.into_iter().map(Into::into).collect(),
            tags: e.tags,
            attachments: e.attachments.into_iter().map(Into::into).collect(),
            history_count: e.history_count,
            custom_data: e.custom_data.into_iter().map(Into::into).collect(),
        }
    }
}

/// Whether a delete may be permanent when the vault can't keep what it
/// deletes: it has no Recycle Bin and keeps none, or a group is already inside
/// the bin. Pass what the user was told: a merge can turn the bin off, or move
/// the group into it, after they were asked.
#[derive(uniffi::Enum, Debug, Clone, Copy, PartialEq, Eq)]
pub enum PermanentDelete {
    /// The user was told it goes to the Recycle Bin: refuse with
    /// `WouldDeletePermanently`, writing nothing.
    Refuse,
    /// The user was told it is deleted permanently: delete it. If the bin can
    /// keep it by now, it goes there instead.
    Allow,
}

impl From<PermanentDelete> for eng::PermanentDelete {
    fn from(p: PermanentDelete) -> Self {
        match p {
            PermanentDelete::Refuse => Self::Refuse,
            PermanentDelete::Allow => Self::Allow,
        }
    }
}

/// What a user's delete of a group does to it.
#[derive(uniffi::Enum, Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupDiscardFate {
    /// The group moves into the Recycle Bin whole, its subgroups and entries
    /// still inside it, and can be restored from there.
    MovedToRecycleBin,
    /// The group, its subgroups and their entries are deleted permanently:
    /// the vault has no Recycle Bin and keeps none, or the group is already
    /// inside the bin.
    DeletedPermanently,
}

impl From<eng::GroupDiscardFate> for GroupDiscardFate {
    fn from(f: eng::GroupDiscardFate) -> Self {
        match f {
            eng::GroupDiscardFate::MovedToRecycleBin => Self::MovedToRecycleBin,
            eng::GroupDiscardFate::DeletedPermanently => Self::DeletedPermanently,
        }
    }
}

/// What `Engine::discard_group` will do (from `discard_group_plan`) or did:
/// enough to word the delete's confirmation without the client knowing the
/// recycle rules.
#[derive(uniffi::Record, Debug, Clone, Copy, PartialEq, Eq)]
pub struct GroupDiscardPlan {
    /// Entries in the group and every group under it.
    pub entry_count: u64,
    /// Groups under the group, at every level (the group itself not
    /// counted). All of them go with it.
    pub subgroup_count: u64,
    /// What happens to the group, and so to everything under it.
    pub fate: GroupDiscardFate,
}

impl From<eng::GroupDiscardPlan> for GroupDiscardPlan {
    fn from(p: eng::GroupDiscardPlan) -> Self {
        Self {
            entry_count: p.entry_count,
            subgroup_count: p.subgroup_count,
            fate: p.fate.into(),
        }
    }
}

/// Why `Engine::restore_group` put a group where it did.
#[derive(uniffi::Enum, Debug, Clone, Copy, PartialEq, Eq)]
pub enum GroupRestorePlacement {
    /// Under the parent the caller chose.
    ChosenParent,
    /// Back under the group it was in before it went to the Recycle Bin.
    OriginalParent,
    /// At the top level, because the group it came from no longer exists,
    /// is itself in the Recycle Bin (as for a group restored out of a
    /// deleted group), or was never recorded. Tell the user.
    TopLevelOriginalUnavailable,
    /// The group is not in the Recycle Bin, so with no parent chosen it
    /// stays where it is. Nothing was written.
    NotInBin,
}

impl From<eng::GroupRestorePlacement> for GroupRestorePlacement {
    fn from(p: eng::GroupRestorePlacement) -> Self {
        match p {
            eng::GroupRestorePlacement::ChosenParent => Self::ChosenParent,
            eng::GroupRestorePlacement::OriginalParent => Self::OriginalParent,
            eng::GroupRestorePlacement::TopLevelOriginalUnavailable => {
                Self::TopLevelOriginalUnavailable
            }
            eng::GroupRestorePlacement::NotInBin => Self::NotInBin,
        }
    }
}

/// Where `Engine::restore_group` put a group, and why there.
#[derive(uniffi::Record, Debug, Clone, PartialEq, Eq)]
pub struct GroupRestore {
    /// The group's parent after the restore.
    pub parent_uuid: String,
    /// Why the group is under that parent.
    pub placement: GroupRestorePlacement,
}

impl From<eng::GroupRestore> for GroupRestore {
    fn from(r: eng::GroupRestore) -> Self {
        Self {
            parent_uuid: r.parent.to_string(),
            placement: r.placement.into(),
        }
    }
}

/// Group-tree node. Reconstruct tree shape from `parent_uuid`.
#[derive(uniffi::Record, Debug, Clone)]
pub struct GroupNode {
    pub uuid: String,
    pub parent_uuid: Option<String>,
    pub name: String,
    pub icon: IconRef,
    pub entry_count_direct: u32,
    pub is_recycle_bin: bool,
    /// Position within the parent group's child list. Lower = earlier.
    pub sort_order: u32,
}

impl From<eng::GroupNode> for GroupNode {
    fn from(g: eng::GroupNode) -> Self {
        Self {
            uuid: g.uuid.to_string(),
            parent_uuid: g.parent_uuid.map(|u| u.to_string()),
            name: g.name,
            icon: g.icon.into(),
            entry_count_direct: g.entry_count_direct,
            is_recycle_bin: g.is_recycle_bin,
            sort_order: g.sort_order,
        }
    }
}

/// A custom field of an old version.
///
/// A value is withheld if the live entry or any version protects the field,
/// or if it is a login-code secret (`otp`, `TOTP`, `OTPAuth`, `TOTP Seed`,
/// `KeePass` 2's `TimeOtp-Secret*` and `HmacOtp-Secret*`), protected or not.
#[derive(uniffi::Enum, Clone)]
pub enum HistoricCustomField {
    /// An unprotected field, with its value.
    Plain { name: String, value: String },
    /// A field whose value isn't included: mask it, and read it with
    /// `reveal_history_field`. `is_protected` is whether this version itself
    /// protects it, as the vault file has it; `false` is not a reason to
    /// show the value.
    Withheld { name: String, is_protected: bool },
}

impl From<eng::HistoricCustomField> for HistoricCustomField {
    fn from(f: eng::HistoricCustomField) -> Self {
        match f {
            eng::HistoricCustomField::Plain { name, value } => Self::Plain { name, value },
            eng::HistoricCustomField::Withheld { name, is_protected } => {
                Self::Withheld { name, is_protected }
            }
        }
    }
}

/// Shows no values.
impl std::fmt::Debug for HistoricCustomField {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Plain { name, value: _ } => f
                .debug_struct("Plain")
                .field("name", name)
                .finish_non_exhaustive(),
            Self::Withheld { name, is_protected } => f
                .debug_struct("Withheld")
                .field("name", name)
                .field("is_protected", is_protected)
                .finish(),
        }
    }
}

/// Historic snapshot of an entry.
///
/// Mirrors `EntryFull`'s structural shape minus things that don't
/// exist in a snapshot (`uuid`, `group_uuid`, `is_recycled`,
/// `has_totp`, `history_count`) and minus the plaintext of protected
/// fields and login-code secrets (still fetched via
/// `reveal_history_field`).
///
/// Contract: never log, print or describe this record whole, or the
/// `HistoricCustomField`s in it. Rust's `Debug` leaves out the values and the
/// id, but what the generated bindings print (Swift's `print` and
/// `String(describing:)`, Kotlin's `toString`) includes them all.
#[derive(uniffi::Record, Clone)]
pub struct HistoricEntry {
    /// Which version this is: pass it to reveal from the version, restore it
    /// or delete it. Opaque, and the same for this version on every device.
    /// Versions with the same content, modified in the same second, share
    /// one, so it can repeat within a listing: a list that needs unique keys
    /// shows those as one, or adds `history_index`. Don't log it or keep it
    /// outside the vault: it covers the password.
    pub id: String,
    /// Where the version was in the list when it was read: `0` is the
    /// oldest. For display only; a merge, an edit or a deletion moves it.
    pub history_index: u32,
    pub title: String,
    pub username: String,
    pub url: String,
    pub url_host: String,
    pub notes: String,
    pub icon: IconRef,
    pub created_at: i64,
    pub modified_at: i64,
    pub accessed_at: i64,
    pub last_used_at: Option<i64>,
    pub expires_at: Option<i64>,
    pub password_strength_bucket: Option<StrengthBucket>,
    pub password_entropy: Option<f64>,
    pub custom_fields: Vec<HistoricCustomField>,
    pub tags: Vec<String>,
    pub attachments: Vec<AttachmentRef>,
    /// Per-snapshot `<CustomData>` items. Carries the parked-conflict
    /// marker (`keys.field_conflict.v1`) for the resolver UI to key
    /// off. Sorted by `key`.
    pub custom_data: Vec<CustomDataItemFfi>,
}

/// Shows only what can't hold a secret.
impl std::fmt::Debug for HistoricEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HistoricEntry")
            .field("history_index", &self.history_index)
            .field("modified_at", &self.modified_at)
            .field("custom_fields", &self.custom_fields)
            .finish_non_exhaustive()
    }
}

impl From<eng::HistoricEntry> for HistoricEntry {
    fn from(h: eng::HistoricEntry) -> Self {
        Self {
            id: h.id.as_str().to_owned(),
            history_index: h.history_index,
            title: h.title,
            username: h.username,
            url: h.url,
            url_host: h.url_host,
            notes: h.notes,
            icon: h.icon.into(),
            created_at: h.created_at,
            modified_at: h.modified_at,
            accessed_at: h.accessed_at,
            last_used_at: h.last_used_at,
            expires_at: h.expires_at,
            password_strength_bucket: h.password_strength_bucket.map(Into::into),
            password_entropy: h.password_entropy,
            custom_fields: h.custom_fields.into_iter().map(Into::into).collect(),
            tags: h.tags,
            attachments: h.attachments.into_iter().map(Into::into).collect(),
            custom_data: h.custom_data.into_iter().map(Into::into).collect(),
        }
    }
}

/// Persisted smart folder row.
#[derive(uniffi::Record, Debug, Clone)]
pub struct SmartFolder {
    pub id: i64,
    pub name: String,
    pub predicate: Predicate,
    pub version: u32,
    pub evaluable: bool,
    pub created_at: i64,
    pub modified_at: i64,
}

impl From<eng::SmartFolder> for SmartFolder {
    fn from(s: eng::SmartFolder) -> Self {
        Self {
            id: s.id,
            name: s.name,
            predicate: Predicate::from(&s.predicate),
            version: s.version,
            evaluable: s.evaluable,
            created_at: s.created_at,
            modified_at: s.modified_at,
        }
    }
}

// ────────────────────────────────────────────────────────────────────────
// Records — mutation shapes
// ────────────────────────────────────────────────────────────────────────

/// One custom field on a freshly-created entry.
#[derive(uniffi::Record, Debug, Clone)]
pub struct NewCustomField {
    pub name: String,
    /// Plaintext. For `protected = true` it'll be AES-GCM-sealed.
    pub value: String,
    pub protected: bool,
}

impl From<NewCustomField> for eng::NewCustomField {
    fn from(c: NewCustomField) -> Self {
        Self {
            name: c.name,
            value: secrecy::SecretString::from(c.value),
            protected: c.protected,
        }
    }
}

/// Field values for create_entry.
#[derive(uniffi::Record, Debug, Clone)]
pub struct NewEntryFields {
    pub title: String,
    pub username: String,
    pub url: String,
    pub notes: String,
    /// Canonical Password slot — plaintext at the FFI boundary;
    /// AES-GCM-sealed by the engine before it lands in SQLite.
    pub password: String,
    pub icon: IconRef,
    pub custom_fields: Vec<NewCustomField>,
    pub tags: Vec<String>,
}

impl TryFrom<NewEntryFields> for eng::NewEntryFields {
    type Error = EngineError;

    fn try_from(f: NewEntryFields) -> Result<Self, EngineError> {
        Ok(Self {
            title: f.title,
            username: f.username,
            url: f.url,
            notes: f.notes,
            password: secrecy::SecretString::from(f.password),
            icon: f.icon.try_into()?,
            custom_fields: f.custom_fields.into_iter().map(Into::into).collect(),
            tags: f.tags,
        })
    }
}

/// Patch shape for update_entry. Each field is `Option` — `None` = leave
/// alone, `Some(value)` = set. `expires_at` is `Option<Option<i64>>`
/// (outer = leave alone, inner None = clear, inner Some = set).
#[derive(uniffi::Record, Debug, Clone, Default)]
pub struct EntryUpdate {
    pub title: Option<String>,
    pub username: Option<String>,
    pub url: Option<String>,
    pub notes: Option<String>,
    /// New password plaintext.
    pub password: Option<String>,
    pub icon: Option<IconRef>,
    pub expires_at: Option<Option<i64>>,
}

impl TryFrom<EntryUpdate> for eng::EntryUpdate {
    type Error = EngineError;

    fn try_from(u: EntryUpdate) -> Result<Self, EngineError> {
        Ok(Self {
            title: u.title,
            username: u.username,
            url: u.url,
            notes: u.notes,
            password: u.password.map(secrecy::SecretString::from),
            icon: u.icon.map(eng::IconRef::try_from).transpose()?,
            expires_at: u.expires_at,
        })
    }
}

/// Full desired entry state for `save_entry`. Unlike [`EntryUpdate`]'s
/// patch shape, every field is the complete post-save value. The engine
/// applies the whole entry in one transaction with exactly one history
/// snapshot — the editor's single "Save" funnel. `custom_fields` is a
/// replace-all set (protected + non-protected, excluding the canonical
/// Password slot); `tags` is applied with set-semantics.
#[derive(uniffi::Record, Debug, Clone)]
pub struct EntrySave {
    pub title: String,
    pub username: String,
    pub url: String,
    pub notes: String,
    /// Canonical Password slot plaintext; AES-GCM-sealed by the engine.
    pub password: String,
    pub icon: IconRef,
    /// Expiry, ms since Unix epoch; `None` = no expiry.
    pub expires_at: Option<i64>,
    /// Full custom-field set (replace-all). Excludes Password.
    pub custom_fields: Vec<NewCustomField>,
    pub tags: Vec<String>,
    /// The entry's revision when the state this save starts from was read
    /// (`entry_revision`). If the entry has changed since, the save is
    /// refused (`EntryChangedSinceRead`) and nothing is written. To keep
    /// the user's version over a newer one, pass the revision just shown
    /// to them.
    ///
    /// A revision is scoped to the local store it was read from: it is an
    /// opaque token keyed to that store, not a portable content hash. An
    /// ordinary relaunch or re-open keeps the same store and the same key,
    /// so a captured revision stays valid across it. Only a store that is
    /// REPLACED gets a new key — a self-heal, a rebuild from the vault file,
    /// an "open from the vault file" replacement, or a switch off then on —
    /// and a revision read before the replacement no longer matches, so a
    /// save with it is refused as `EntryChangedSinceRead`. After a
    /// replacement that is the honest answer, not a false alarm: the new
    /// store came from the file, so edits the old one held may be gone and
    /// the draft is right to ask. Hold a draft's `base_revision` across a
    /// lock; do NOT re-read it on unlock, which would also miss a real change
    /// another device made while the vault was locked — the very thing this
    /// token exists to catch.
    pub base_revision: Vec<u8>,
}

impl TryFrom<EntrySave> for eng::EntrySave {
    type Error = EngineError;

    fn try_from(s: EntrySave) -> Result<Self, EngineError> {
        Ok(Self {
            title: s.title,
            username: s.username,
            url: s.url,
            notes: s.notes,
            password: secrecy::SecretString::from(s.password),
            icon: s.icon.try_into()?,
            expires_at: s.expires_at,
            custom_fields: s.custom_fields.into_iter().map(Into::into).collect(),
            tags: s.tags,
            base_revision: eng::EntryRevision(
                s.base_revision
                    .try_into()
                    .map_err(|_| EngineError::InvalidEntryRevision)?,
            ),
        })
    }
}

/// A new attachment's bytes under a name, for [`AttachmentEdits::put`].
/// Bytes cross the FFI boundary in the clear; the engine stores them in the
/// content-addressed pool, dedup'd by SHA-256.
#[derive(uniffi::Record, Clone)]
pub struct NewAttachment {
    pub name: String,
    pub bytes: Vec<u8>,
}

// Hand-written so `{:?}` never prints a file's contents — only its length.
impl std::fmt::Debug for NewAttachment {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NewAttachment")
            .field("name", &self.name)
            .field("bytes", &format_args!("<{} bytes>", self.bytes.len()))
            .finish()
    }
}

impl From<NewAttachment> for eng::NewAttachment {
    fn from(a: NewAttachment) -> Self {
        Self {
            name: a.name,
            bytes: a.bytes,
        }
    }
}

/// Attachment changes for an atomic entry save, as deltas — never the full
/// set. `put` adds or replaces by name (upsert); `remove` unlinks by name.
/// Applied in the same transaction and under the same single history
/// snapshot as the field edits. See
/// [`keys_engine::Engine::save_entry_with_attachments`].
#[derive(uniffi::Record, Debug, Clone, Default)]
pub struct AttachmentEdits {
    pub put: Vec<NewAttachment>,
    pub remove: Vec<String>,
}

impl From<AttachmentEdits> for eng::AttachmentEdits {
    fn from(e: AttachmentEdits) -> Self {
        Self {
            put: e.put.into_iter().map(Into::into).collect(),
            remove: e.remove,
        }
    }
}

/// The outcome of [`keys_engine::Engine::create_entry_with_attachments`]:
/// the new entry's uuid and its revision, so the caller's next save bases
/// on the revision without a re-read.
#[derive(uniffi::Record, Debug, Clone)]
pub struct CreatedEntry {
    pub uuid: String,
    pub revision: Vec<u8>,
}

impl From<eng::CreatedEntry> for CreatedEntry {
    fn from(c: eng::CreatedEntry) -> Self {
        Self {
            uuid: c.uuid.to_string(),
            revision: c.revision.0.to_vec(),
        }
    }
}

/// The outcome of [`keys_engine::Engine::save_entry_with_attachments`]. The
/// save has committed when this is returned.
#[derive(uniffi::Record, Debug, Clone)]
pub struct SaveOutcome {
    /// The revision of exactly what this save wrote — usable as the next
    /// save's `base_revision` without a re-read.
    pub revision: Vec<u8>,
    /// `true` only when the save committed but the post-save conflict sweep
    /// could not finish this time — it errored, or it abandoned because
    /// another connection moved the mirror mid-settle. The save is durable
    /// regardless; a still-held conflict is settled by a later reconcile
    /// pass (the next save or update of the entry that actually changes it,
    /// the resolver opening the conflict, any sync that ingests a peer's copy
    /// or the vault file, or a client open path that re-ingests). The caller
    /// may surface it or ignore it, but the save did land.
    pub conflicts_unsettled: bool,
}

impl From<eng::SaveOutcome> for SaveOutcome {
    fn from(o: eng::SaveOutcome) -> Self {
        Self {
            revision: o.revision.0.to_vec(),
            conflicts_unsettled: o.conflicts_unsettled,
        }
    }
}

/// Field values for create_group.
#[derive(uniffi::Record, Debug, Clone)]
pub struct NewGroupFields {
    pub name: String,
    pub notes: String,
    pub icon: IconRef,
}

impl TryFrom<NewGroupFields> for eng::NewGroupFields {
    type Error = EngineError;

    fn try_from(f: NewGroupFields) -> Result<Self, EngineError> {
        Ok(Self {
            name: f.name,
            notes: f.notes,
            icon: f.icon.try_into()?,
        })
    }
}

/// Patch shape for update_group.
#[derive(uniffi::Record, Debug, Clone, Default)]
pub struct GroupUpdate {
    pub name: Option<String>,
    pub notes: Option<String>,
    pub icon: Option<IconRef>,
    pub expires_at: Option<Option<i64>>,
}

impl TryFrom<GroupUpdate> for eng::GroupUpdate {
    type Error = EngineError;

    fn try_from(u: GroupUpdate) -> Result<Self, EngineError> {
        Ok(Self {
            name: u.name,
            notes: u.notes,
            icon: u.icon.map(eng::IconRef::try_from).transpose()?,
            expires_at: u.expires_at,
        })
    }
}

// ────────────────────────────────────────────────────────────────────────
// Predicate FFI mirror
// ────────────────────────────────────────────────────────────────────────

/// Smart-folder predicate AST — FFI mirror of [`keys_engine::Predicate`].
///
/// `Unknown` is deliberately absent — see the module-level docs.
/// `Duration` fields cross as `duration_secs: i64` (uniffi has no
/// native `Duration`).
#[derive(uniffi::Enum, Debug, Clone)]
pub enum Predicate {
    And {
        predicates: Vec<Predicate>,
    },
    Or {
        predicates: Vec<Predicate>,
    },
    /// Logical NOT. `predicates` must contain exactly one element;
    /// any other count is rejected as
    /// [`EngineError::NotEvaluable`] at conversion time. Modelled as
    /// `Vec` rather than `Box<Predicate>` because uniffi can't lower
    /// recursive `Box<EnumVariant>` shapes across the FFI.
    Not {
        predicates: Vec<Predicate>,
    },
    TitleContains {
        substring: String,
    },
    UrlContains {
        substring: String,
    },
    UsernameContains {
        substring: String,
    },
    UrlHostEquals {
        host: String,
    },
    TagEquals {
        tag: String,
    },
    TagHasAny {
        tags: Vec<String>,
    },
    TagHasAll {
        tags: Vec<String>,
    },
    ModifiedWithin {
        duration_secs: i64,
    },
    ModifiedBefore {
        timestamp_ms: i64,
    },
    Expired,
    ExpiringWithin {
        duration_secs: i64,
    },
    StrengthBelow {
        bucket: StrengthBucket,
    },
    EntropyBelow {
        bits: f64,
    },
    Duplicates,
    Group {
        uuid: String,
    },
    /// Surfaces an engine-side `Predicate::Unknown` node (from a
    /// newer producer). Not constructable from the frontend — used
    /// only as a marker when reading a persisted smart folder.
    /// Predicate-bearing methods will refuse to evaluate it with
    /// [`crate::EngineError::NotEvaluable`].
    UnknownVariant,
}

impl From<&eng::Predicate> for Predicate {
    fn from(p: &eng::Predicate) -> Self {
        use eng::Predicate as P;
        match p {
            P::And { predicates } => Self::And {
                predicates: predicates.iter().map(Into::into).collect(),
            },
            P::Or { predicates } => Self::Or {
                predicates: predicates.iter().map(Into::into).collect(),
            },
            P::Not { predicate } => Self::Not {
                predicates: vec![predicate.as_ref().into()],
            },
            P::TitleContains { substring } => Self::TitleContains {
                substring: substring.clone(),
            },
            P::UrlContains { substring } => Self::UrlContains {
                substring: substring.clone(),
            },
            P::UsernameContains { substring } => Self::UsernameContains {
                substring: substring.clone(),
            },
            P::UrlHostEquals { host } => Self::UrlHostEquals { host: host.clone() },
            P::TagEquals { tag } => Self::TagEquals { tag: tag.clone() },
            P::TagHasAny { tags } => Self::TagHasAny { tags: tags.clone() },
            P::TagHasAll { tags } => Self::TagHasAll { tags: tags.clone() },
            P::ModifiedWithin { duration } => Self::ModifiedWithin {
                duration_secs: i64::try_from(duration.as_secs()).unwrap_or(i64::MAX),
            },
            P::ModifiedBefore { timestamp_ms } => Self::ModifiedBefore {
                timestamp_ms: *timestamp_ms,
            },
            P::Expired => Self::Expired,
            P::ExpiringWithin { duration } => Self::ExpiringWithin {
                duration_secs: i64::try_from(duration.as_secs()).unwrap_or(i64::MAX),
            },
            P::StrengthBelow { bucket } => Self::StrengthBelow {
                bucket: (*bucket).into(),
            },
            P::EntropyBelow { bits } => Self::EntropyBelow { bits: *bits },
            P::Duplicates => Self::Duplicates,
            P::Group { uuid } => Self::Group {
                uuid: uuid.to_string(),
            },
            // `Unknown(_)` plus any future non-exhaustive variant
            // collapses to `UnknownVariant` — neither is constructable
            // or evaluable from the FFI side.
            other => {
                let _ = other;
                Self::UnknownVariant
            }
        }
    }
}

impl TryFrom<Predicate> for eng::Predicate {
    type Error = EngineError;

    fn try_from(p: Predicate) -> Result<Self, EngineError> {
        Ok(match p {
            Predicate::And { predicates } => Self::And {
                predicates: predicates
                    .into_iter()
                    .map(Self::try_from)
                    .collect::<Result<_, _>>()?,
            },
            Predicate::Or { predicates } => Self::Or {
                predicates: predicates
                    .into_iter()
                    .map(Self::try_from)
                    .collect::<Result<_, _>>()?,
            },
            Predicate::Not { mut predicates } => {
                if predicates.len() != 1 {
                    return Err(EngineError::NotEvaluable);
                }
                Self::Not {
                    predicate: Box::new(Self::try_from(predicates.remove(0))?),
                }
            }
            Predicate::TitleContains { substring } => Self::TitleContains { substring },
            Predicate::UrlContains { substring } => Self::UrlContains { substring },
            Predicate::UsernameContains { substring } => Self::UsernameContains { substring },
            Predicate::UrlHostEquals { host } => Self::UrlHostEquals { host },
            Predicate::TagEquals { tag } => Self::TagEquals { tag },
            Predicate::TagHasAny { tags } => Self::TagHasAny { tags },
            Predicate::TagHasAll { tags } => Self::TagHasAll { tags },
            Predicate::ModifiedWithin { duration_secs } => Self::ModifiedWithin {
                duration: secs_to_duration(duration_secs),
            },
            Predicate::ModifiedBefore { timestamp_ms } => Self::ModifiedBefore { timestamp_ms },
            Predicate::Expired => Self::Expired,
            Predicate::ExpiringWithin { duration_secs } => Self::ExpiringWithin {
                duration: secs_to_duration(duration_secs),
            },
            Predicate::StrengthBelow { bucket } => Self::StrengthBelow {
                bucket: bucket.into(),
            },
            Predicate::EntropyBelow { bits } => Self::EntropyBelow { bits },
            Predicate::Duplicates => Self::Duplicates,
            Predicate::Group { uuid } => Self::Group {
                uuid: parse_uuid(&uuid, "group_uuid")?,
            },
            Predicate::UnknownVariant => return Err(EngineError::NotEvaluable),
        })
    }
}

fn secs_to_duration(secs: i64) -> Duration {
    // Negative → zero, matching the engine's "duration is always
    // forward-looking" assumption.
    Duration::from_secs(u64::try_from(secs).unwrap_or(0))
}

// ────────────────────────────────────────────────────────────────────────
// MergeStats / ParkConflictsResultFfi — reconcile outcome
// ────────────────────────────────────────────────────────────────────────

/// Outcome of a successful
/// [`crate::Engine::reconcile_with_disk_park_conflicts`] call.
///
/// Non-blocking by design: conflicts are held as owner rows rather
/// than stashed for a modal, so there is no `Conflict` variant.
#[derive(uniffi::Enum, Debug, Clone)]
pub enum ParkConflictsResultFfi {
    NoChange,
    Applied {
        applied: MergeStats,
        parked: ParkedConflictsSummaryFfi,
        /// Merged local state differs from the ingested file (by content
        /// digest) — the client should write the projection back to disk.
        /// `false` ⇒ disk already current; a write-back would be byte-churn
        /// (and, between two rewrite-on-ingest clients, a save ping-pong
        /// seed). See `keys_engine::ParkConflictsResult::Applied`.
        needs_write_back: bool,
    },
}

impl From<eng::ParkConflictsResult> for ParkConflictsResultFfi {
    fn from(r: eng::ParkConflictsResult) -> Self {
        match r {
            eng::ParkConflictsResult::NoChange => Self::NoChange,
            eng::ParkConflictsResult::Applied {
                applied,
                parked,
                needs_write_back,
            } => Self::Applied {
                applied: applied.into(),
                parked: parked.into(),
                needs_write_back,
            },
            other => {
                let _ = other;
                Self::NoChange
            }
        }
    }
}

/// Outcome of [`crate::Engine::sync_with_disk`] — the one verb owning
/// "bring the mirror current against the vault file, and persist iff
/// the merge advanced past disk".
///
/// The write-back/loop-safety decision (`needs_write_back`) never
/// crosses the seam: the verb persists internally when (and only
/// when) the merged mirror holds content the file lacks, and settles
/// the persistence watermark when the digest proves convergence. A
/// client switches on the outcome for diagnostics/refresh only —
/// there is no save decision left to make.
#[derive(uniffi::Enum, Debug, Clone)]
pub enum SyncWithDiskFfi {
    /// No recorded signature and nothing owed — a fresh mirror was built
    /// from the file (`ingest_from_kdbx`) and the correspondence
    /// recorded. (An unsigned mirror that owes a write is reconciled
    /// instead, never ingested over, and reports one of the reconcile
    /// outcomes below.)
    FreshIngest,
    /// The recorded signature matches the file's `(mtime_ms, size)` —
    /// the mirror is already current; nothing was read or written.
    UpToDate,
    /// The file changed but the reconcile adopted nothing (a held
    /// conflict parks without advancing; local-ahead edits stay
    /// local). Nothing was written; any locally-owed write is still
    /// visible via [`crate::Engine::persistence_state`].
    NoChange,
    /// The reconcile adopted content into the mirror.
    Applied {
        applied: MergeStats,
        parked: ParkedConflictsSummaryFfi,
        /// `true` ⇒ the merged mirror held content the file lacked, so
        /// the verb wrote the projection back (and recorded the
        /// correspondence). `false` ⇒ digest-proven convergence — the
        /// file already held everything; the watermark was settled
        /// without a write.
        wrote_back: bool,
    },
}

/// Which password and keyfile a vault keeps when its file opens under others
/// than it had ([`crate::Engine::sync_after_key_change`]).
#[derive(uniffi::Enum, Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyToKeep {
    /// The ones it had: the file is an old copy, or the change isn't wanted.
    /// The file is re-keyed back to them.
    Previous,
    /// The ones the file opens under: the vault's password was changed in
    /// another app.
    FromFile,
}

impl From<KeyToKeep> for keys_engine::EndOn {
    fn from(keep: KeyToKeep) -> Self {
        match keep {
            KeyToKeep::Previous => Self::Recorded,
            KeyToKeep::FromFile => Self::Opened,
        }
    }
}

/// Wire-friendly mirror of [`keys_engine::ParkedConflictsSummary`].
#[derive(uniffi::Record, Debug, Clone, Default, PartialEq, Eq)]
pub struct ParkedConflictsSummaryFfi {
    pub entries_with_parked_conflict: Vec<String>,
    pub entries_restored_from_deletion: Vec<String>,
    pub attachments_kept_both: Vec<String>,
}

impl From<eng::ParkedConflictsSummary> for ParkedConflictsSummaryFfi {
    fn from(s: eng::ParkedConflictsSummary) -> Self {
        Self {
            entries_with_parked_conflict: s.entries_with_parked_conflict,
            entries_restored_from_deletion: s.entries_restored_from_deletion,
            attachments_kept_both: s.attachments_kept_both,
        }
    }
}

/// Aggregate counts of merge mutations applied to SQLite.
#[derive(uniffi::Record, Debug, Clone, Default, PartialEq, Eq)]
pub struct MergeStats {
    pub entries_added: u64,
    pub entries_updated: u64,
    pub entries_deleted: u64,
    pub entries_moved: u64,
    pub groups_added: u64,
    pub groups_updated: u64,
    pub groups_deleted: u64,
    pub groups_moved: u64,
    /// Entries whose history changed: the peer's snapshots folded in, and/or
    /// records pruned by a propagated history-snapshot deletion or quota trim
    /// (`keys.history_tombstones.v1`). Often the live entry is `InSync`, so
    /// this is the only non-zero count for a history-only change.
    pub history_pruned: u64,
}

impl From<eng::MergeStats> for MergeStats {
    fn from(s: eng::MergeStats) -> Self {
        Self {
            entries_added: s.entries_added as u64,
            entries_updated: s.entries_updated as u64,
            entries_deleted: s.entries_deleted as u64,
            entries_moved: s.entries_moved as u64,
            groups_added: s.groups_added as u64,
            groups_updated: s.groups_updated as u64,
            groups_deleted: s.groups_deleted as u64,
            groups_moved: s.groups_moved as u64,
            history_pruned: s.history_pruned as u64,
        }
    }
}

// ────────────────────────────────────────────────────────────────────────
// ConflictPayload — peek-only mirror of [`keys_engine::ConflictPayload`]
// ────────────────────────────────────────────────────────────────────────

/// Wire-friendly mirror of [`keys_engine::ConflictPayload`].
///
/// Produced by [`crate::Engine::pending_conflict`] as a peek-only
/// snapshot of the stash. The frontend renders the resolver UI from
/// these records, then calls [`crate::Engine::apply_conflict_resolution`]
/// with the matching `id` and a caller-built
/// [`crate::ResolutionFfi`] to land the merge.
///
/// `entry_conflicts` and `delete_edit_conflicts` reuse the slice-7.5
/// [`crate::EntryConflictFfi`] / [`crate::DeleteEditConflictFfi`]
/// shapes — same field deltas, same parent-group resolution
/// (local-side wins on disagreement; either side fills in if the
/// other can't find the entry).
#[derive(uniffi::Record, Debug, Clone)]
#[non_exhaustive]
pub struct ConflictPayloadFfi {
    /// Synthetic id — echo back to
    /// [`crate::Engine::apply_conflict_resolution`].
    pub id: i64,
    /// Per-entry field / attachment / icon conflicts.
    pub entry_conflicts: Vec<crate::merge::EntryConflictFfi>,
    /// Per-entry delete-vs-edit conflicts.
    pub delete_edit_conflicts: Vec<crate::merge::DeleteEditConflictFfi>,
}

/// Read-only facts about the encrypted database envelope and the
/// content-addressed attachment pool, packaged for the frontend's
/// "database properties" Info-tab. Mirror of
/// [`keys_engine::DatabaseMetadata`].
#[derive(uniffi::Record, Debug, Clone)]
#[non_exhaustive]
pub struct EngineDatabaseMetadata {
    /// Generator string written into the KDBX `Meta` block — e.g.
    /// `"Keys"`, `"KeePassXC"`. Empty if never set.
    pub generator: String,
    /// Display label for the outer cipher — `"AES-256-CBC"`,
    /// `"ChaCha20"`, `"Twofish-CBC"`, or `"Unknown"`.
    pub cipher_display: String,
    /// Single-line KDF display — e.g.
    /// `"Argon2id (64 MB · 2 iter · 4 threads)"`,
    /// `"AES-KDF (6,000,000 rounds)"`, or `"Unknown KDF"`.
    pub kdf_display: String,
    /// Distinct attachment blobs in the content-addressed pool.
    pub attachment_total_count: u32,
    /// Sum of attachment-blob sizes, in bytes.
    pub attachment_total_bytes: u64,
}

impl From<eng::DatabaseMetadata> for EngineDatabaseMetadata {
    fn from(m: eng::DatabaseMetadata) -> Self {
        Self {
            generator: m.generator,
            cipher_display: m.cipher_display,
            kdf_display: m.kdf_display,
            attachment_total_count: m.attachment_total_count,
            attachment_total_bytes: m.attachment_total_bytes,
        }
    }
}

// ────────────────────────────────────────────────────────────────────────
// Helpers
// ────────────────────────────────────────────────────────────────────────

/// Parse a canonical lowercase UUID string. Errors map to
/// [`EngineError::NotFound`] with `entity` set to the supplied label —
/// "the caller's view of this is that the thing they named doesn't
/// exist", which is the same surface for "UUID malformed" and "UUID
/// well-formed but no row".
pub(crate) fn parse_uuid(s: &str, entity: &'static str) -> Result<Uuid, EngineError> {
    Uuid::parse_str(s).map_err(|_| EngineError::NotFound {
        entity: entity.to_owned(),
    })
}
