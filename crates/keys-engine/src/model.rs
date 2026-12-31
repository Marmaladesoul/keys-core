//! Public-surface data types returned by the query API.
//!
//! These shapes are what frontends — directly or via `keys-ffi` — receive
//! when listing entries, fetching a single entry, walking the group tree,
//! or evaluating smart folders. They are deliberately lightweight: the
//! "summary" shape holds only what the entry list / sidebar / `AutoFill`
//! suggestion UI needs; the "full" shape adds the rest of the entry row
//! for the detail pane. Protected field values are not modelled here —
//! callers reveal them on demand via [`crate::Engine::reveal_password`],
//! [`crate::Engine::reveal_custom_field`], and
//! [`crate::Engine::reveal_history_field`].
//!
//! All timestamps are `i64` milliseconds since the Unix epoch (UTC), per
//! the schema doc's "timestamp convention" section.

use std::fmt;

use secrecy::SecretString;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Page window for paginated listing methods.
///
/// `offset` rows are skipped; up to `limit` rows are returned. Use
/// [`Pagination::all`] when the caller really does want every row
/// (e.g. small group listings, smart folder evaluation for badge
/// counts where the caller wants the IDs too).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Pagination {
    /// Number of rows to skip before the first returned row.
    pub offset: u64,
    /// Maximum number of rows to return.
    pub limit: u64,
}

impl Pagination {
    /// A page that returns every available row.
    ///
    /// `offset = 0`, `limit = u64::MAX`. Cheap to construct; the SQL
    /// layer maps these onto `LIMIT -1 OFFSET 0` (`SQLite` convention
    /// for "no limit") when it sees `u64::MAX`.
    #[must_use]
    pub const fn all() -> Self {
        Self {
            offset: 0,
            limit: u64::MAX,
        }
    }
}

/// Password strength bucket, derived from a Zxcvbn-style entropy estimate.
///
/// Ordering of variants is from weakest to strongest. The
/// `password_strength_bucket` column on `entry` stores the
/// `repr(u8)` discriminant.
///
/// No upstream Rust source exists for the bucket names today; Swift's
/// `PasswordStrength` enum uses the same five-bucket split with these
/// names, so the migration preserves them verbatim.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StrengthBucket {
    /// Trivially guessable.
    VeryWeak = 0,
    /// Guessable with limited effort.
    Weak = 1,
    /// Resistant to casual guessing; weak vs. an online attacker with rate-limit bypass.
    Reasonable = 2,
    /// Resistant to most online attacks; weak vs. a determined offline attacker.
    Strong = 3,
    /// Resistant to offline attacks with current hardware.
    VeryStrong = 4,
}

/// Which entry fields a search query should match against.
///
/// Used by [`crate::Engine::search`] to scope the query. `AnyField`
/// matches against title, username, url, notes, and tags; the
/// narrower scopes restrict matching to a single field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SearchScope {
    /// Title + username + url + notes + tags.
    #[default]
    AnyField,
    /// Title only.
    TitleOnly,
    /// Notes only.
    NotesOnly,
}

/// Recycle-bin filter for [`crate::Engine::search`].
///
/// Bin inclusion is an explicit choice the caller makes, not a blanket
/// policy: a search box over live entries wants [`ExcludeRecycled`],
/// while a "Deleted items" view searching *inside* the bin wants
/// [`RecycledOnly`]. Membership is decided by bin-subtree ancestry, not
/// the per-entry `is_recycled` flag — see [`crate::Engine::search`] for
/// why that distinction is load-bearing on a warm mirror.
///
/// [`ExcludeRecycled`]: RecycleBinFilter::ExcludeRecycled
/// [`RecycledOnly`]: RecycleBinFilter::RecycledOnly
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecycleBinFilter {
    /// Live entries only — everything outside the recycle-bin subtree.
    #[default]
    ExcludeRecycled,
    /// Entries inside the recycle-bin subtree only.
    RecycledOnly,
    /// No bin filtering — live and recycled entries both match.
    IncludeRecycled,
}

/// Reference to an entry / group icon.
///
/// KDBX stores icons either as a built-in index (0–68) into `KeePass`'s
/// stock icon set or as a custom-icon UUID that resolves to a PNG blob
/// in the database's icon pool. The engine surfaces both as
/// [`IconRef`]; the frontend chooses how to render. Custom icon blob
/// retrieval is a separate Phase 3+ task (`Engine::custom_icon_bytes`,
/// not in this stubs PR).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum IconRef {
    /// Index into `KeePass`'s built-in icon set. `0` is the default.
    Builtin(u32),
    /// Custom icon UUID; resolves to a PNG blob in the icon pool.
    Custom(Uuid),
}

/// Reference to an entry's custom field — name and protected flag only.
///
/// The actual value is fetched via
/// [`crate::Engine::reveal_custom_field`] when the user requests it.
/// Non-protected custom fields are still served via reveal for
/// surface uniformity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomFieldRef {
    /// Field name as it appears in the entry.
    pub name: String,
    /// Whether the value is `<Protected>true</Protected>` in KDBX.
    pub is_protected: bool,
}

/// A custom field of an old version, as [`crate::Engine::history`] lists it.
///
/// The listing withholds a value that the live entry or any version
/// protects, so one that has since been protected isn't given away by an
/// older version that stored it in the clear. That goes by the versions there
/// are now: delete the only one that protected a field and nothing does. It
/// also withholds a
/// login-code secret (`otp`, `TOTP`, `OTPAuth`, `TOTP Seed`, `KeePass` 2's
/// `TimeOtp-Secret*` and `HmacOtp-Secret*`), protected or not. Its `Debug` shows no values.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum HistoricCustomField {
    /// An unprotected field, with its value.
    Plain {
        /// Field name as it appears in the entry.
        name: String,
        /// Its value in this version.
        value: String,
    },
    /// A field whose value isn't included: read it with
    /// [`crate::Engine::reveal_history_field`].
    Withheld {
        /// Field name as it appears in the entry.
        name: String,
        /// Whether this version itself protects the field, as the vault
        /// file has it. Not a reason to show the value when `false`.
        is_protected: bool,
    },
}

impl HistoricCustomField {
    /// The field's name.
    #[must_use]
    pub fn name(&self) -> &str {
        match self {
            Self::Plain { name, .. } | Self::Withheld { name, .. } => name,
        }
    }
}

impl fmt::Debug for HistoricCustomField {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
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

/// One `<CustomData>` key/value pair on an entry or one of its
/// history records.
///
/// Exposed for clients (e.g. Keys-Mac) that need to read
/// Keys-namespaced extensions — `keys.field_conflict.v1` on a
/// parked-conflict history record, `keys.history_tombstones.v2` on
/// the live entry — without decoding them through reveal. Opaque
/// to the engine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustomDataItemRef {
    /// `<Key>` value — usually a reverse-DNS / namespaced
    /// identifier.
    pub key: String,
    /// `<Value>` value, verbatim.
    pub value: String,
    /// `<LastModificationTime>` ms since Unix epoch (UTC). `None`
    /// when KDBX3 writers omitted it.
    pub last_modified_at: Option<i64>,
}

/// Reference to an entry attachment — name and size only.
///
/// Bytes are fetched on demand via
/// [`crate::Engine::attachment_bytes`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttachmentRef {
    /// Attachment filename as recorded in KDBX.
    pub name: String,
    /// Size in bytes of the stored blob.
    pub size: u64,
}

/// Lightweight entry row for listing UIs (entry list, sidebar counts,
/// `AutoFill` suggestions).
///
/// Carries everything the entry list, sidebar, or `AutoFill` suggestion
/// row needs to render without revealing protected fields. The detail
/// pane fetches the rest via [`crate::Engine::entry`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EntrySummary {
    /// Entry UUID (KDBX canonical lowercase form when stringified).
    pub uuid: Uuid,
    /// Parent group UUID.
    pub group_uuid: Uuid,
    /// Entry title.
    pub title: String,
    /// Username field.
    pub username: String,
    /// URL field (raw, as the user entered it).
    pub url: String,
    /// Parsed host of `url` — populated by ingest for `AutoFill` lookup.
    pub url_host: String,
    /// Notes field (plain text).
    ///
    /// Carried on the summary so the entry-list UI can run client-side
    /// "notes-only" search-scope narrowing without re-fetching each row
    /// via [`crate::Engine::entry`]. Full entry detail still goes
    /// through `Engine::entry`.
    pub notes: String,
    /// Created-at timestamp, ms since Unix epoch (UTC). On the summary
    /// to power "sort by creation date" + date-section headers in the
    /// entry list.
    pub created_at: i64,
    /// Last-modified time, ms since Unix epoch (UTC).
    pub modified_at: i64,
    /// Last-accessed timestamp, ms since Unix epoch (UTC). On the
    /// summary to power "sort by last access" + Recently-Used sections
    /// in the entry list.
    pub accessed_at: i64,
    /// Last-used time, ms since Unix epoch (UTC); `None` until first use.
    pub last_used_at: Option<i64>,
    /// Password strength bucket; `None` if not yet computed.
    pub password_strength_bucket: Option<StrengthBucket>,
    /// Password entropy in bits; `None` if not yet computed.
    ///
    /// `f64` (not `f32`) because the entropy estimator works with
    /// fractional bits to many decimal places and `f32` precision
    /// would visibly bucket-edge-flip entries near the thresholds.
    pub password_entropy: Option<f64>,
    /// Number of attachments on this entry.
    pub attachment_count: u32,
    /// Icon reference.
    pub icon: IconRef,
    /// `true` when the entry carries a TOTP secret — either via an
    /// `otpauth://` URL or a custom field named `otp` / `TOTP` /
    /// `OTPAuth` / `TOTP Seed`, or one of `KeePass` 2's
    /// `TimeOtp-Secret*`. Precomputed at mutation time and
    /// stored in `entry.has_totp` (migration 0005) so the `AutoFill`
    /// OTP-picker hot path can filter without per-row field-name
    /// inspection. Engine-internal — does not round-trip to KDBX.
    pub has_totp: bool,
    /// `true` when the entry is in the Recycle Bin or any group under it,
    /// as [`EntryFull::is_recycled`] decides it: by the designated bin
    /// group's subtree, whether or not the bin is enabled.
    pub is_recycled: bool,
}

/// Full entry row for the detail pane.
///
/// Superset of [`EntrySummary`]. Protected field values are still not
/// included — call [`crate::Engine::reveal_password`] et al.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EntryFull {
    /// Entry UUID.
    pub uuid: Uuid,
    /// Parent group UUID.
    pub group_uuid: Uuid,
    /// Entry title.
    pub title: String,
    /// Username field.
    pub username: String,
    /// URL field.
    pub url: String,
    /// Parsed host of `url`.
    pub url_host: String,
    /// Notes field (plain text).
    pub notes: String,
    /// Created-at timestamp, ms since Unix epoch.
    pub created_at: i64,
    /// Last-modified timestamp, ms since Unix epoch.
    pub modified_at: i64,
    /// Last-accessed timestamp, ms since Unix epoch.
    pub accessed_at: i64,
    /// Last-used timestamp; `None` until first use.
    pub last_used_at: Option<i64>,
    /// Expiry timestamp; `None` = no expiry.
    pub expires_at: Option<i64>,
    /// `true` if the entry is in the recycle bin: in the bin group or in a
    /// group anywhere under it (a group deleted to the bin keeps its
    /// entries inside it).
    pub is_recycled: bool,
    /// Password strength bucket; `None` if not yet computed.
    pub password_strength_bucket: Option<StrengthBucket>,
    /// Password entropy in bits; `None` if not yet computed.
    pub password_entropy: Option<f64>,
    /// Icon reference.
    pub icon: IconRef,
    /// The built-in icon's number, also when a custom icon covers it: what
    /// the entry goes back to without the custom one.
    pub builtin_icon: u32,
    /// `true` when the entry carries a TOTP secret. Same engine-computed
    /// bit as [`EntrySummary::has_totp`] — read straight from
    /// `entry.has_totp`, so a client holding only the full row need not
    /// re-derive the rule from `url` + `custom_fields`.
    pub has_totp: bool,
    /// Custom-field metadata (values fetched via reveal API).
    pub custom_fields: Vec<CustomFieldRef>,
    /// Tags applied to the entry.
    pub tags: Vec<String>,
    /// Attachment metadata (bytes fetched via
    /// [`crate::Engine::attachment_bytes`]).
    pub attachments: Vec<AttachmentRef>,
    /// Number of history snapshots available via
    /// [`crate::Engine::history`].
    pub history_count: u32,
    /// Per-entry `<CustomData>` items, sorted by `key`. Carries
    /// Keys-namespaced extensions like
    /// `keys.history_tombstones.v2` so clients can read them without
    /// going through reveal.
    pub custom_data: Vec<CustomDataItemRef>,
}

/// Whether a delete may be permanent when the vault can't keep what it
/// deletes: it has no Recycle Bin and keeps none, or a group is already inside
/// the bin. A client passes what the user was told, because a merge can turn
/// the bin off, or move the group into it, after the user was asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PermanentDelete {
    /// The user was told it goes to the Recycle Bin: refuse with
    /// [`crate::EngineError::WouldDeletePermanently`], writing nothing.
    Refuse,
    /// The user was told it is deleted permanently: delete it. If the bin can
    /// keep it by now, it goes there instead.
    Allow,
}

/// What a user's delete of a group does to it (see
/// [`crate::Engine::discard_group`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum GroupDiscardFate {
    /// The group moves into the Recycle Bin whole, its subgroups and entries
    /// still inside it, and can be restored from there.
    MovedToRecycleBin,
    /// The group, its subgroups and their entries are deleted permanently:
    /// the vault has no Recycle Bin and keeps none, or the group is already
    /// inside the bin.
    DeletedPermanently,
}

/// What [`crate::Engine::discard_group`] will do (from
/// [`crate::Engine::discard_group_plan`]) or did: enough for a client to word
/// the confirmation without its own copy of the recycle rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupDiscardPlan {
    /// Entries in the group and every group under it.
    pub entry_count: u64,
    /// Groups under the group, at every level (the group itself not
    /// counted). All of them go with it.
    pub subgroup_count: u64,
    /// What happens to the group, and so to everything under it.
    pub fate: GroupDiscardFate,
}

/// Where [`crate::Engine::restore_group`] put a group, and why there.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupRestore {
    /// The group's parent after the restore.
    pub parent: Uuid,
    /// Why the group is under `parent`.
    pub placement: GroupRestorePlacement,
}

/// Why [`crate::Engine::restore_group`] put a group where it did (see
/// [`GroupRestore`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum GroupRestorePlacement {
    /// Under the parent the caller chose.
    ChosenParent,
    /// Back under the group it was in before it went to the Recycle Bin (its
    /// recorded `<PreviousParentGroup>`, for a group directly in the bin).
    OriginalParent,
    /// At the top level (under the root), because the group it came from no
    /// longer exists, is itself in the Recycle Bin (as for a group restored
    /// out of a deleted group), or was never recorded.
    TopLevelOriginalUnavailable,
    /// Nowhere new: the group is not in the Recycle Bin, so with no parent
    /// chosen it stays where it is. Nothing was written.
    NotInBin,
}

/// Flat group-tree node. Tree shape is reconstructed by callers from
/// `parent_uuid` references.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupNode {
    /// Group UUID.
    pub uuid: Uuid,
    /// Parent group UUID. `None` for the root group.
    pub parent_uuid: Option<Uuid>,
    /// Display name.
    pub name: String,
    /// Icon reference.
    pub icon: IconRef,
    /// Count of entries directly in this group (not recursive).
    pub entry_count_direct: u32,
    /// `true` if this is the database's recycle bin group.
    pub is_recycle_bin: bool,
    /// Position within the parent group's child list. Lower values
    /// come first. Siblings sharing a value are tie-broken by `name`
    /// (legacy default from before migration 0004) and then `uuid`.
    pub sort_order: u32,
}

/// One historical snapshot of an entry, as exposed by
/// [`crate::Engine::history`].
///
/// Carries the non-protected snapshot fields, plus the names of the
/// custom fields whose values it withholds, so callers know what to pass
/// to [`crate::Engine::reveal_history_field`]. Its `Debug` shows only what
/// can't hold a secret: a login-code secret can be in the URL or the notes.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct HistoricEntry {
    /// Which version this is: what to pass to reveal from it, restore it
    /// or delete it. Versions with the same content, modified in the same
    /// second, share one, so it can repeat within a listing.
    pub id: crate::HistoryVersionId,
    /// Where the version was in the list when it was read: `0` is the
    /// oldest. For display only; a merge, an edit or a deletion moves it.
    pub history_index: u32,
    /// Title at the time of this snapshot.
    pub title: String,
    /// Username at the time of this snapshot.
    pub username: String,
    /// URL at the time of this snapshot.
    pub url: String,
    /// Parsed host of `url` at the time of the snapshot. Empty when
    /// the URL was empty or unparseable.
    pub url_host: String,
    /// Notes (plain text) at the time of this snapshot.
    pub notes: String,
    /// Icon reference at the time of this snapshot.
    pub icon: IconRef,
    /// Created-at timestamp from the snapshot. Mirrors the entry's
    /// own creation time; preserved per-snapshot for completeness.
    pub created_at: i64,
    /// Modified-at timestamp of the snapshot.
    pub modified_at: i64,
    /// Last-accessed timestamp at the time of the snapshot.
    pub accessed_at: i64,
    /// Last-used proxy (mirrors `accessed_at` when non-zero); `None`
    /// when the snapshot had never been used.
    pub last_used_at: Option<i64>,
    /// Expiry timestamp at snapshot time; `None` when not set.
    pub expires_at: Option<i64>,
    /// Password strength bucket at snapshot time; `None` if it
    /// wasn't recorded (older JSON or empty password).
    pub password_strength_bucket: Option<StrengthBucket>,
    /// Password entropy bits at snapshot time; `None` when missing.
    pub password_entropy: Option<f64>,
    /// Custom fields at snapshot time, sorted by name.
    pub custom_fields: Vec<HistoricCustomField>,
    /// Tags applied at snapshot time.
    pub tags: Vec<String>,
    /// Attachment metadata at snapshot time. Bytes fetched via
    /// [`crate::Engine::attachment_bytes`] — note: snapshot
    /// attachments share the same content-addressed pool as the
    /// live entry, so the most recent versions are what come back.
    pub attachments: Vec<AttachmentRef>,
    /// Per-snapshot `<CustomData>` items, sorted by `key`. Carries
    /// the parked-conflict marker (`keys.field_conflict.v1`) for the
    /// resolver UI to key off.
    pub custom_data: Vec<CustomDataItemRef>,
}

impl fmt::Debug for HistoricEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HistoricEntry")
            .field("history_index", &self.history_index)
            .field("modified_at", &self.modified_at)
            .field("custom_fields", &self.custom_fields)
            .finish_non_exhaustive()
    }
}

/// A persisted smart-folder row from the `smart_folder` table.
///
/// Smart folders pair a human-readable [`name`](Self::name) with a
/// [`Predicate`](crate::predicate::Predicate) tree that describes which
/// entries the folder should match. The
/// [`evaluable`](Self::evaluable) flag is precomputed at write time
/// from
/// [`Predicate::is_evaluable`](crate::predicate::Predicate::is_evaluable)
/// so the sidebar UI doesn't have to walk the tree to know whether
/// running the folder is going to succeed. `version` is the rule-4
/// emergency escape hatch from the predicate-versioning rules;
/// defaults to `1` for every folder this binary writes.
///
/// Timestamps are `i64` milliseconds since the Unix epoch (UTC), per
/// the schema doc's "timestamp convention" section.
#[derive(Debug, Clone, PartialEq)]
pub struct SmartFolder {
    /// Row id assigned by `SQLite` on insert.
    pub id: i64,
    /// Display name as the user authored it.
    pub name: String,
    /// Decoded predicate tree.
    pub predicate: crate::predicate::Predicate,
    /// Predicate document version — matches the `version` column on
    /// the row. New folders are version `1`; rule-4 future
    /// restructures bump this.
    pub version: u32,
    /// Whether this binary can evaluate the folder. Mirrors
    /// `predicate.is_evaluable()` at write time; persisted to avoid
    /// re-walking the tree at list time. A `false` value here
    /// implies the predicate contains at least one
    /// [`Predicate::Unknown`](crate::predicate::Predicate::Unknown)
    /// node.
    pub evaluable: bool,
    /// Creation timestamp, ms since Unix epoch.
    pub created_at: i64,
    /// Last-modified timestamp, ms since Unix epoch.
    pub modified_at: i64,
}

/// Initial value of a single custom field on a freshly-created entry.
///
/// Mirrors the keepass-core `CustomField` shape but takes a
/// [`SecretString`] for the value when `protected = true`. Non-protected
/// custom fields carry a plain `String` to keep call sites readable —
/// the engine never wraps non-protected values, so a `SecretString` for
/// them would be misleading ceremony.
#[derive(Debug)]
pub struct NewCustomField {
    /// Field name as it will appear in KDBX.
    pub name: String,
    /// Plaintext value. For `protected = true` this lands AES-GCM-sealed
    /// in `entry_protected`; for `protected = false` it lands as-is in
    /// `entry_custom_field`.
    pub value: SecretString,
    /// `true` → `entry_protected`; `false` → `entry_custom_field`.
    pub protected: bool,
}

/// Field values for [`crate::Engine::create_entry`].
///
/// All fields are mandatory because the engine refuses to invent
/// defaults silently. Pass empty strings for empty slots. The canonical
/// `Password` slot lives in `password`; protected custom fields go in
/// `custom_fields` with `protected = true`.
#[derive(Debug)]
pub struct NewEntryFields {
    /// Entry title.
    pub title: String,
    /// Username field.
    pub username: String,
    /// URL field (raw, as the user enters it).
    pub url: String,
    /// Notes field (plaintext).
    pub notes: String,
    /// Canonical Password slot. Stored AES-GCM-sealed in
    /// `entry_protected` under `field_name = "Password"`.
    pub password: SecretString,
    /// Icon reference.
    pub icon: IconRef,
    /// Expiry timestamp, ms since Unix epoch; `None` = no expiry.
    pub expires_at: Option<i64>,
    /// Custom fields. Protected entries land in `entry_protected`;
    /// non-protected in `entry_custom_field`.
    pub custom_fields: Vec<NewCustomField>,
    /// Tags. Deduplicated and trimmed by the engine before insert.
    pub tags: Vec<String>,
}

/// Patch shape for [`crate::Engine::update_entry`].
///
/// Every field is `Option<T>`. `None` means "leave alone"; `Some(value)`
/// means "set to this value". Clearing a string field to empty is
/// expressed as `Some(String::new())`. A richer
/// `Patch<T> { Keep, Set(T), Clear }` enum is not warranted today — none
/// of the entry columns distinguish "empty" from "absent".
#[derive(Debug, Default)]
pub struct EntryUpdate {
    /// New title.
    pub title: Option<String>,
    /// New username.
    pub username: Option<String>,
    /// New URL. Triggers `url_host` recomputation.
    pub url: Option<String>,
    /// New notes.
    pub notes: Option<String>,
    /// New password. Triggers strength / entropy / fingerprint
    /// recomputation and re-wrapping of the canonical Password slot.
    pub password: Option<SecretString>,
    /// New icon.
    pub icon: Option<IconRef>,
    /// New expiry. `Some(None)` clears expiry; `Some(Some(ms))` sets;
    /// `None` leaves alone.
    pub expires_at: Option<Option<i64>>,
}

/// Full desired entry state for [`crate::Engine::save_entry`].
///
/// Unlike [`EntryUpdate`]'s patch shape (where `None` means "leave
/// alone"), every field here is the *complete* post-save value.
/// `save_entry` applies the whole entry in one transaction with exactly
/// one history snapshot, replacing the standard fields, icon, expiry,
/// tags, and the full custom-field set wholesale. This is the engine's
/// single funnel for the entry editor's "Save" — it retires the old
/// Swift-orchestrated sequence of per-field mutations (each of which
/// pushed its own history snapshot) so one logical save archives one
/// `<History>` record regardless of how many custom fields the entry
/// carries.
#[derive(Debug)]
pub struct EntrySave {
    /// Entry title.
    pub title: String,
    /// Username field.
    pub username: String,
    /// URL field (raw, as the user enters it). Drives `url_host`.
    pub url: String,
    /// Notes field (plaintext).
    pub notes: String,
    /// Canonical Password slot. Always re-wrapped + re-fingerprinted.
    pub password: SecretString,
    /// Icon reference (built-in index or custom-icon UUID).
    pub icon: IconRef,
    /// Expiry timestamp, ms since Unix epoch; `None` = no expiry.
    pub expires_at: Option<i64>,
    /// Full custom-field set (protected + non-protected). Applied as a
    /// replace-all: any field NOT present here is removed. Excludes the
    /// canonical Password slot — pass that via [`Self::password`]. A
    /// protected field named `"Password"` is ignored to avoid shadowing
    /// the canonical slot (same policy as ingest / `create_entry`).
    pub custom_fields: Vec<NewCustomField>,
    /// Tags. Trimmed + de-duplicated by the engine; applied with
    /// set-semantics (the entry's tag set becomes exactly this set).
    pub tags: Vec<String>,
    /// The entry's revision when the caller read the state this save
    /// starts from ([`crate::Engine::entry_revision`]). If the entry has
    /// changed since (another device's edit synced in, say), the save is
    /// refused and nothing is written, so a stale copy never lands over a
    /// newer one. Required: a caller that meant to overwrite whatever is
    /// there passes the revision it has just shown the user.
    ///
    /// Any change to the entry's content moves it, whoever made it: the
    /// caller's own other mutations (`set_protected_field`, `attach_file`,
    /// `remove_attachment`, a history restore) and a favicon linked by
    /// `link_entry_custom_icon` included. Re-read it after any of those.
    pub base_revision: EntryRevision,
}

/// An entry's revision: a keyed digest of everything a save could change
/// (fields, protected values, tags, attachments, custom data), and nothing
/// a read changes (access times, `last_used_at`, history). Two states have
/// the same revision only if they're the same content, whatever their
/// timestamps; it's keyed with the mirror's fingerprint key, so it can't be
/// used to test guesses at a protected value. That key is this device's
/// own, so a revision means something only on the device that read it,
/// and a mirror rebuilt from the vault file starts new ones (an edit begun
/// before the rebuild is then refused, and the user asked).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EntryRevision(pub [u8; 32]);

/// A new attachment's bytes under a name, for an atomic entry save's
/// `AttachmentEdits::put`. The bytes land in the content-addressed pool
/// (dedup'd by SHA-256), as a standalone `attach_file` writes them.
#[derive(Clone)]
pub struct NewAttachment {
    /// The attachment's name, compared byte for byte (no normalising on
    /// either side).
    pub name: String,
    /// The file's bytes.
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

/// The attachment changes an atomic entry save applies, as deltas — never
/// the full set, so an unchanged file is never resent. Applied in the same
/// transaction as the field edits, under one history snapshot.
///
/// Validated before anything is written:
/// - a `put` is add-or-replace by name (upsert);
/// - a `remove` must name a file the entry currently holds, else the save
///   is refused with `EngineError::AttachmentNotFound`;
/// - a name may not appear twice in `put`, nor in both `put` and `remove`,
///   else the save is refused with `EngineError::ConflictingAttachmentEdit`.
#[derive(Debug, Clone, Default)]
pub struct AttachmentEdits {
    /// Files to add or replace by name.
    pub put: Vec<NewAttachment>,
    /// Names of files to remove.
    pub remove: Vec<String>,
}

/// The outcome of `Engine::create_entry_with_attachments`: the new entry's
/// uuid and its revision, so the caller's next save bases on the revision
/// without a re-read.
#[derive(Debug, Clone, Copy)]
pub struct CreatedEntry {
    /// The new entry's uuid.
    pub uuid: Uuid,
    /// The new entry's revision.
    pub revision: EntryRevision,
}

/// The outcome of `Engine::save_entry_with_attachments`. The save's
/// transaction has committed before this is returned, in every case.
#[derive(Debug, Clone, Copy)]
pub struct SaveOutcome {
    /// The revision of exactly what this save wrote, usable as the next
    /// save's `base_revision` without a re-read. A no-op save returns the
    /// unchanged revision.
    pub revision: EntryRevision,
    /// `true` when the save committed but the post-save conflict sweep
    /// could not finish this time — it either errored, or it abandoned
    /// because another connection moved the mirror mid-settle, leaving
    /// dissolved rows transiently parked. The save is durable regardless;
    /// this only reports that a still-held conflict was not settled now. A
    /// later reconcile pass settles it: the next save or update of the entry
    /// that actually changes it (a no-op returns before the sweep), the
    /// resolver opening the conflict, any sync that ingests a peer's copy or
    /// the vault file (each sweeps every parked entry), or a client open path
    /// that re-ingests (the engine's own open does not sweep). Surfaced here,
    /// not as an error, so a committed save never reports itself as failed.
    pub conflicts_unsettled: bool,
}

/// Field values for [`crate::Engine::create_group`].
#[derive(Debug)]
pub struct NewGroupFields {
    /// Display name.
    pub name: String,
    /// Notes.
    pub notes: String,
    /// Icon reference.
    pub icon: IconRef,
}

/// Patch shape for [`crate::Engine::update_group`].
#[derive(Debug, Default)]
pub struct GroupUpdate {
    /// New display name.
    pub name: Option<String>,
    /// New notes.
    pub notes: Option<String>,
    /// New icon.
    pub icon: Option<IconRef>,
    /// New expiry. `Some(None)` clears; `Some(Some(ms))` sets.
    pub expires_at: Option<Option<i64>>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pagination_all_returns_full_range() {
        let p = Pagination::all();
        assert_eq!(p.offset, 0);
        assert_eq!(p.limit, u64::MAX);
    }
}
