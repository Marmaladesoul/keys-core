//! keyhole — a headless test-driver for Keys.
//!
//! It is NOT a general-purpose KDBX client. It exists to drive the
//! exact `keys-ffi` surface the GUI apps drive, so automated tests can
//! prove app-level behaviour one rung below the real client. See
//! DESIGN.md for the architecture and the migration workflow.
//!
//! The `SQLCipher` mirror is *persistent*, keyed to the vault path
//! (`<vault>.mirror/`), exactly like a real client's local store. That
//! is what lets conflict state parked by one keyhole invocation be
//! read and resolved by a later one — the multi-invocation honesty the
//! sync scenarios depend on. Open follows the real unlock flow: fresh
//! mirror → ingest; warm mirror + unchanged KDBX (by `(mtime, size)`
//! signature) → skip ingest; warm mirror + changed KDBX → park-conflicts
//! reconcile, the disk-watcher path.
//!
//! Verbs: vault/entry CRUD (`create`, `create-entry`, `update-entry`,
//! `recycle`, `ensure-bin`), inspection (`inspect`, `list`), and the
//! sync-conflict loop (`ingest-peer`, `list-conflicts`, `show-conflict`,
//! `resolve`). Diagnostics go to stderr; verb results go to stdout so
//! scenario scripts can parse them.

mod account;
mod account_doc;
mod account_fleet;
mod account_friend_reverify;
mod account_friends;
mod account_last_copy;
mod account_net;
mod account_pair;
mod account_people;
mod account_removal;
mod account_vault_secrets;
mod adapters;
mod backup;
mod durability;
mod fleet_content;
mod kdf;
mod pairing;
mod pairing_frames;
mod pairing_net;
mod save_owed;
mod sync_account;
mod sync_fill;
mod sync_password;
mod sync_serve;
mod sync_succession;

use std::collections::HashMap;
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use keys_ffi::{
    AttachmentChoiceFfi, AttachmentChoiceKindFfi, AttachmentEdits, ConflictPayloadFfi,
    ConflictSideFfi, CreatedEntry, DeleteEditChoiceEntryFfi, DeleteEditChoiceFfi, Engine,
    EngineEntryUpdate, EntryAttachmentChoiceFfi, EntryFieldChoiceFfi, EntryFull,
    EntryIconChoiceFfi, EntrySave, FieldChoiceFfi, IconRef, KdfCeilingProfile, KdfSettings,
    KeyToKeep, LostConflicts, NewAttachment, NewCustomField, NewEntryFields, Page,
    ParkConflictsResultFfi, RecycleBinFilter, ResolutionFfi, SearchScope, SelfHealingOpen,
    SettledPartFfi, SidecarRebuildReason, SyncWithDiskFfi, VaultIdentityVerdict,
    create_vault as ffi_create_vault, create_vault_deterministic as ffi_create_vault_deterministic,
    open_vault_self_healing, purge_vault_local_data, rebuild_vault_local_data,
    verify_vault_identity,
};

use adapters::{FixedDbKey, FixedProtector, RecordingDbKey};

/// Env var that, when set to [`SKIP_OPEN_SYNC_ON`], makes [`Session::open`]
/// skip its open-time `sync_with_disk` — models an engine that was already
/// open when the vault file changed underneath it. Scenario-only; never set
/// it to reach a real vault.
const SKIP_OPEN_SYNC_ENV: &str = "KEYHOLE_SKIP_OPEN_SYNC";
/// The one value of [`SKIP_OPEN_SYNC_ENV`] that enables the skip (so `=0` or
/// an empty value leaves the open-time sync on).
const SKIP_OPEN_SYNC_ON: &str = "1";

/// The owner id a peer's copy is ingested under unless a command names one.
const DEFAULT_PEER_OWNER: &str = "keyhole-peer";

#[derive(Parser)]
#[command(
    name = "keyhole",
    about = "Headless test-driver for Keys — drives keys-ffi minus the UI",
    long_about = None,
)]
struct Cli {
    #[command(subcommand)]
    command: Command,

    /// Environment variable holding the KDBX master password. Kept off
    /// argv (and shell history) on purpose.
    #[arg(long, default_value = "KEYHOLE_PASSWORD", global = true)]
    password_env: String,

    /// Path to the vault's keyfile — the raw keyfile *file content* (32-byte
    /// binary, 64-char hex, or an XML `.keyx`). Supplied alongside the
    /// password to open / save / rekey a keyfile-keyed vault. On `create`, a
    /// fresh `.keyx` is minted at this path if it does not yet exist. Unlike
    /// the password this rides argv on purpose — a keyfile is a path/file, not
    /// a secret string (its secrecy comes from where it is stored).
    #[arg(long, global = true)]
    keyfile: Option<PathBuf>,

    /// Pin the engine clock to this instant (epoch-milliseconds) for the
    /// duration of the command. Every mutation then stamps exactly this
    /// time on `modified_at` / `location_changed_at` / tombstones —
    /// making the timestamps that drive sync LWW deterministic, so
    /// scenarios can force a same-second tie or pin an exact winner
    /// without `sleep`ing between processes. Omit for the system clock
    /// (production behaviour).
    #[arg(long = "at", global = true)]
    clock_ms: Option<i64>,

    /// Make entity ids deterministic: new entries / groups draw from a
    /// seeded UUID source rooted at this value instead of random v4. The
    /// last piece (with `--at`) that makes a run byte-reproducible, so a
    /// fuzz failure replays instead of merely preserving artefacts. Use
    /// a DISTINCT seed per device — two devices sharing a seed would
    /// mint the same id for different entities. Requires `--at`. Honoured
    /// by `create` too: the root group (`from_u64_pair(seed, 0)`) and the
    /// eager recycle bin (`from_u64_pair(seed, 1)`) are drawn from a
    /// keepass-core seeded source, so the whole vault — create included —
    /// is replayable.
    #[arg(long = "uuid-seed", global = true)]
    uuid_seed: Option<u64>,

    /// Approve exactly these KDF settings for this command's derive of a
    /// vault file whose settings need approval (changed since the mirror
    /// recorded them, or past the ceiling on a first open), and for
    /// `adopt-peer-kdf`. A spec as `keyhole kdf` prints it, e.g.
    /// `argon2id:memory=67108864:iterations=2:parallelism=2:version=19`.
    #[arg(long = "approve-kdf", global = true)]
    approve_kdf: Option<String>,

    /// The KDF ceiling this process derives within without approval when
    /// nothing is recorded to compare with — `memory-constrained` stands in
    /// for a credential provider extension.
    #[arg(long = "kdf-ceiling", global = true, value_enum, default_value_t = CeilingArg::Standard)]
    kdf_ceiling: CeilingArg,
}

/// `sync-after-key-change --keep` values.
#[derive(Clone, Copy, clap::ValueEnum)]
enum Keep {
    /// What the vault had.
    Previous,
    /// What its file opens under.
    File,
}

/// `--kdf-ceiling` values.
#[derive(Clone, Copy, clap::ValueEnum)]
enum CeilingArg {
    /// An ordinary app process.
    Standard,
    /// A process with a hard memory budget.
    MemoryConstrained,
}

/// Stand-in transport endpoint and author ids for the account verbs. Nothing
/// dials them, but an enrolment only names usable Ed25519 keys, so these are
/// the public keys of the fixed seeds `[0x77; 32]` and `[0x88; 32]`.
const DEFAULT_ENDPOINT_HEX: &str =
    "c853ad0f0cd2b619aea92ceec4fd56a24d6499d584ce79257e45cfd8139b60a7";
const DEFAULT_AUTHOR_HEX: &str = "b2491d9502ae28630a2bacb2e0c74510ffcdd328c334ff3e1393e75b2d31e7dc";

/// The scheme that marks a field value as a whole `otpauth://` URI.
const OTPAUTH_SCHEME: &str = "otpauth://";
/// `KeePassXC`'s TOTP secret field, and the field holding its
/// `<period>;<digits>` settings.
const KEEPASSXC_SEED_FIELD: &str = "TOTP Seed";
const KEEPASSXC_SETTINGS_FIELD: &str = "TOTP Settings";
/// What the names of `KeePass` 2's TOTP fields start with.
const KEEPASS_TOTP_PREFIX: &str = "TimeOtp-";

// Parsed once per run, so `sync-serve`'s many flags cost nothing worth
// boxing.
#[allow(clippy::large_enum_variant)]
#[derive(Subcommand)]
enum Command {
    /// Create a fresh, empty test vault. Drives the same
    /// `keys_ffi::create_vault` the GUI apps use — so new-vault policy
    /// (e.g. recycle bin enabled by default) is exercised here too.
    Create {
        /// Path to the .kdbx vault to create (must not already exist).
        vault: PathBuf,
    },
    /// Create an entry (then persist to the KDBX). Lets scenarios seed a
    /// vault end-to-end through keyhole itself — no external tooling.
    CreateEntry {
        /// Path to the .kdbx vault.
        vault: PathBuf,
        /// Entry title.
        title: String,
        /// Entry username.
        #[arg(long, default_value = "")]
        username: String,
        /// Entry password (test data — distinct from the vault master password).
        #[arg(long, default_value = "")]
        entry_password: String,
        /// Parent group UUID. Defaults to the vault root.
        #[arg(long)]
        group: Option<String>,
        /// Create it with this expiry, in ms since the Unix epoch.
        #[arg(long)]
        expires_at: Option<i64>,
    },
    /// Create an entry together with an initial set of attachments in ONE
    /// atomic call (`create_entry_with_attachments`): the entry and its
    /// `--put` files land together, or nothing does. Prints
    /// `<uuid> <revision-hex>`, then persists.
    CreateEntryWithAttachments {
        /// Path to the .kdbx vault.
        vault: PathBuf,
        /// Entry title.
        title: String,
        /// Entry username.
        #[arg(long, default_value = "")]
        username: String,
        /// Entry password (test data — distinct from the vault master password).
        #[arg(long, default_value = "")]
        entry_password: String,
        /// Parent group UUID. Defaults to the vault root.
        #[arg(long)]
        group: Option<String>,
        /// Create it with this expiry, in ms since the Unix epoch.
        #[arg(long)]
        expires_at: Option<i64>,
        /// Add an attachment, as `NAME=VALUE` (bytes inline) or `NAME=@PATH`
        /// (bytes from a file). Test data. Repeatable.
        #[arg(long = "put", value_name = "NAME=VALUE")]
        put: Vec<String>,
    },
    /// Update fields on an existing entry (patch semantics — only the
    /// flags you pass change), then persist. The divergence-maker for
    /// conflict scenarios: edit the same entry differently in a vault
    /// and a copy of it, then `ingest-peer` one into the other.
    UpdateEntry {
        /// Path to the .kdbx vault.
        vault: PathBuf,
        /// UUID of the entry to update (see `list`).
        uuid: String,
        #[arg(long)]
        title: Option<String>,
        #[arg(long)]
        username: Option<String>,
        /// New entry password (test data).
        #[arg(long)]
        entry_password: Option<String>,
        #[arg(long)]
        url: Option<String>,
        #[arg(long)]
        notes: Option<String>,
        /// Create an entry with this title through a second engine on the
        /// same mirror, part-way through the update: on the
        /// `--sidecar-at-key-request`-th session-key request the update
        /// makes. Models another process's engine on the shared mirror,
        /// such as a credential provider's, writing on its own connection
        /// while this one settles the entry's held conflict.
        #[arg(long, value_name = "TITLE", requires = "sidecar_at_key_request")]
        sidecar_create: Option<String>,
        /// Which session-key request of the update `--sidecar-create` lands
        /// on (1 is the first).
        #[arg(long, value_name = "N", requires = "sidecar_create")]
        sidecar_at_key_request: Option<NonZeroUsize>,
    },
    /// Save an entry the way a GUI editor's Save does: read its FULL current
    /// state, apply the overrides you pass, and hand the whole state to
    /// `save_entry` (replace-all), then persist. With no overrides it is
    /// "Save without changing anything" — which must change nothing (no
    /// history snapshot, no write).
    SaveEntry {
        /// Path to the .kdbx vault.
        vault: PathBuf,
        /// UUID of the entry to save (see `list`).
        uuid: String,
        #[arg(long)]
        username: Option<String>,
        /// Set (add or replace) a PROTECTED custom field, as `NAME=VALUE`
        /// (test data).
        #[arg(long, conflicts_with = "set_plain")]
        set_protected: Option<String>,
        /// Set (add or replace) a NON-protected custom field, as `NAME=VALUE`
        /// — on a field that is protected today, the editor's "unprotect"
        /// (test data).
        #[arg(long)]
        set_plain: Option<String>,
        /// Set the entry's expiry, in ms since the Unix epoch. Accepts any
        /// i64, so a scenario can hand the seam an expiry outside what a
        /// KDBX file can hold.
        #[arg(long, allow_hyphen_values = true)]
        expires_at: Option<i64>,
        /// Switch the entry's expiry off.
        #[arg(long, conflicts_with = "expires_at")]
        no_expiry: bool,
        /// Give the entry this built-in icon, by its number.
        #[arg(long)]
        icon: Option<u32>,
        /// Remove the entry's custom icon, leaving the built-in one under it.
        #[arg(long, conflicts_with = "icon")]
        remove_custom_icon: bool,
        /// Leave the change in the mirror, unsaved.
        #[arg(long)]
        no_save: bool,
        /// Set the entry's notes.
        #[arg(long)]
        notes: Option<String>,
        /// Merge this peer copy of the vault in after the entry is read and
        /// before it's saved, as a sync can while an editor holds the entry
        /// open: the save then starts from the state read before the merge.
        #[arg(long, value_name = "PEER_KDBX")]
        peer_arrives: Option<PathBuf>,
        /// If the save is refused because the entry changed since it was
        /// read, save the same state again from the entry's revision now:
        /// the user, shown the change, keeping their version.
        #[arg(long)]
        save_anyway: bool,
    },
    /// Save an entry's fields AND attachment deltas in ONE atomic call
    /// (`save_entry_with_attachments`): read the entry's FULL current state,
    /// apply the field overrides plus the `--put` / `--remove` attachment
    /// deltas, hand it all to the engine as one transaction with one history
    /// snapshot, then persist. Prints the entry's resulting revision as hex.
    /// All-or-none: a refusal writes nothing.
    SaveEntryWithAttachments {
        /// Path to the .kdbx vault.
        vault: PathBuf,
        /// UUID of the entry to save (see `list`).
        uuid: String,
        #[arg(long)]
        username: Option<String>,
        /// Set the entry's notes.
        #[arg(long)]
        notes: Option<String>,
        /// Add or replace an attachment, as `NAME=VALUE` (bytes inline) or
        /// `NAME=@PATH` (bytes from a file). Test data. Repeatable.
        #[arg(long = "put", value_name = "NAME=VALUE")]
        put: Vec<String>,
        /// Remove an attachment by NAME. Repeatable.
        #[arg(long = "remove", value_name = "NAME")]
        remove: Vec<String>,
        /// Leave the change in the mirror, unsaved.
        #[arg(long)]
        no_save: bool,
        /// Merge this peer copy of the vault in after the entry is read and
        /// before it's saved, as a sync can while an editor holds the entry
        /// open: the save then starts from the state read before the merge.
        #[arg(long, value_name = "PEER_KDBX")]
        peer_arrives: Option<PathBuf>,
        /// If the save is refused because the entry changed since it was
        /// read, re-read the revision and save the same state again: the
        /// user, shown the change, keeping their version.
        #[arg(long)]
        save_anyway: bool,
    },
    /// Print an entry's revision as hex: what a save's `base_revision`
    /// must match. A pure read.
    EntryRevision {
        /// Path to the .kdbx vault.
        vault: PathBuf,
        /// UUID of the entry.
        uuid: String,
    },
    /// Ensure the recycle bin group exists (create it if the bin is enabled
    /// but absent), then persist. Mirrors the hook the GUI should call when a
    /// vault is first added, so an enabled-but-binless vault never lingers.
    EnsureBin {
        /// Path to the .kdbx vault.
        vault: PathBuf,
    },
    /// Enable or disable the vault's recycle bin, then persist — the
    /// behaviour behind the Vault Info toggle. Enabling auto-creates a
    /// bin group when none exists (no group picker). Disabling keeps
    /// the old bin group as an ordinary group by default; afterwards,
    /// recycling is a PERMANENT tombstoned delete (engine policy).
    SetBin {
        /// Path to the .kdbx vault.
        vault: PathBuf,
        /// `on` or `off`.
        #[arg(value_parser = ["on", "off"])]
        state: String,
        /// With `off`: permanently delete the old bin group and all
        /// its contents (tombstoned, propagates to peers).
        #[arg(long)]
        delete_bin_contents: bool,
        /// With `on`: designate this existing group (a UUID from
        /// `list-groups`) as the bin, instead of making one.
        #[arg(long)]
        group: Option<String>,
    },
    /// Permanently purge the recycle bin's contents — hard-delete every
    /// entry and subgroup sitting in the bin (each tombstoned, so the
    /// purge propagates to peers), keeping the bin group itself, then
    /// persist. Composes the existing permanent-delete path; no new sync
    /// policy. A no-op on a vault with no bin group.
    EmptyBin {
        /// Path to the .kdbx vault.
        vault: PathBuf,
    },
    /// Destroy a vault's LOCAL-device data: the persistent `SQLCipher`
    /// mirror sidecar (the on-disk encrypted local copy) plus its
    /// `SQLCipher` DB key. The teardown a client drives when a vault is
    /// *removed* from the device. The source KDBX file is NOT touched —
    /// purge is local-only (removing a vault from a device is not the
    /// same as deleting the vault). Drives the engine-owned
    /// `purge_vault_local_data`, which deletes the sidecar files it owns
    /// the layout of (DB + `-wal`/`-shm`/`-journal`) and calls the key
    /// provider's `deleteDbKey`.
    Purge {
        /// Path to the .kdbx vault whose local mirror to destroy.
        vault: PathBuf,
    },
    /// Replace a vault's stale local mirror sidecar with one rebuilt from
    /// the canonical KDBX, KEEPING the mirror's DB key. The recovery a
    /// client drives when the sidecar's cached *session* key has been
    /// rotated out and protected reads fail (the post-open arm of the
    /// self-heal; the open-time arm runs automatically inside every
    /// open). Drives the engine-owned `rebuild_vault_local_data`. Unlike
    /// `purge`, the DB key is preserved — the rebuilt sidecar is sealed
    /// under it.
    Rebuild {
        /// Path to the .kdbx vault whose local mirror to rebuild.
        vault: PathBuf,
    },
    /// Open a vault and print its high-level state (counts, recycle
    /// bin, group tree size). The cheapest end-to-end smoke test.
    Inspect {
        /// Path to the .kdbx vault.
        vault: PathBuf,
    },
    /// Print the count of entries outside the recycle bin (the "live"
    /// count a client shows on a vault tile / "All Items"), one integer
    /// on stdout. The engine-owned `entry_count_excluding_recycle_bin`.
    LiveCount {
        /// Path to the .kdbx vault.
        vault: PathBuf,
    },
    /// List entry summaries, optionally scoped to a group UUID.
    List {
        /// Path to the .kdbx vault.
        vault: PathBuf,
        /// Only list entries directly inside this group UUID.
        #[arg(long)]
        group: Option<String>,
    },
    /// Full-text search over entry fields (title / username / url /
    /// notes / tags; tokens AND, fields OR), with an EXPLICIT
    /// recycle-bin filter — the seam contract: bin inclusion is the
    /// caller's choice (a "Deleted items" view searches *inside* the
    /// bin), never an implicit policy. Membership is by bin-subtree
    /// ancestry, so an entry buried in a just-recycled group filters
    /// correctly at once.
    Search {
        /// Path to the .kdbx vault.
        vault: PathBuf,
        /// Query string.
        query: String,
        /// Recycle-bin filter: `exclude` (live entries only), `only`
        /// (inside the bin only), or `include` (no filtering).
        #[arg(long, default_value = "exclude", value_parser = ["exclude", "only", "include"])]
        bin: String,
    },
    /// AutoFill-style service lookup (`search_by_service` on the seam):
    /// match entries against a service identifier — a bare host, a full
    /// URL, or anything in between — via the engine's tiered host
    /// matching. Recycle-bin entries are excluded by subtree
    /// membership, same as `search --bin exclude`.
    Service {
        /// Path to the .kdbx vault.
        vault: PathBuf,
        /// Service identifier — bare host (`example.com`) or full URL.
        identifier: String,
    },
    /// Print the origin a credential saved from a service identifier's
    /// page records as its URL (`url_origin` on the seam): the page's
    /// scheme, host and port, or `(none)` when there is no web host. The
    /// save-side companion to `service` — feed the output to
    /// `update-entry --url` to save an entry the way a client's
    /// `AutoFill` "add new" does. Pure; opens no vault.
    Origin {
        /// Service identifier — bare host (`example.com`) or full URL.
        identifier: String,
    },
    /// Recycle (soft-delete) an entry, then persist to the KDBX.
    ///
    /// The save is the whole point: a recycle that isn't written back
    /// to disk is the exact "delete didn't save" bug class this verb
    /// exists to pin down. `--no-save` deliberately skips the persist
    /// so a regression test can prove it has teeth.
    Recycle {
        /// Path to the .kdbx vault.
        vault: PathBuf,
        /// UUID of the entry to recycle (see `list`).
        uuid: String,
        /// The user was told it goes to the bin: refuse with
        /// `WouldDeletePermanently` if the vault has none by now.
        #[arg(long)]
        expect_bin: bool,
        /// Mutate the in-memory mirror but do NOT write back to disk.
        #[arg(long)]
        no_save: bool,
    },
    /// Print the engine-owned persistence watermark: `mutation_seq`,
    /// `persisted_seq`, and `dirty` (= the KDBX still owes a write).
    /// The truth lives in the persistent mirror, so a mutation left
    /// unsaved by an earlier invocation (or a crash) reads back dirty
    /// here — the crash-recovery signal a save orchestrator flushes on.
    PersistenceState {
        /// Path to the .kdbx vault.
        vault: PathBuf,
    },
    /// Print whether the vault's mirror captured every facet of its file:
    /// `facets=captured`, or `facets=needs-rebuild` for a mirror that
    /// predates the bundle (and so refuses saves, write-backs and sync).
    FacetCapture {
        /// Path to the .kdbx vault.
        vault: PathBuf,
    },
    /// Scenario scaffolding: make the vault's mirror forget that it
    /// captured its file's facets, standing in for a mirror built before
    /// the bundle existed. Throwaway vaults only.
    ForgetFacetCapture {
        /// Path to the .kdbx vault.
        vault: PathBuf,
    },
    /// Write the mirror back to the KDBX iff the engine says a write
    /// is owed (`dirty`), else do nothing. Prints `flushed` or `clean`
    /// — machine-greppable. This is the save-orchestrator primitive:
    /// clients call this on lifecycle edges instead of deciding
    /// per-call-site whether a save is due.
    Flush {
        /// Path to the .kdbx vault.
        vault: PathBuf,
    },
    /// Merge the vault file if it changed, then save if a write is owed: the
    /// one call a client makes on a save or a file event. Prints
    /// `outcome=<nothing-owed|saved|merged|merged-and-saved> held=<n>`, or
    /// `refused=<case> dirty=<bool>` with a non-zero exit.
    SaveOwed(save_owed::SaveOwedArgs),
    /// `save-owed`, then close the engine in the same step: the one call a
    /// client makes to lock or quit. A refusal leaves the engine open.
    Lock(save_owed::SaveOwedArgs),
    /// Re-ingest the KDBX over the mirror — the client unlock path that
    /// decrypts the file to verify the password, then rebuilds the
    /// mirror from it. Prints `reingested`. An ingest REPLACES the
    /// mirror, so over a mirror that still owes the file a write it is
    /// refused (non-zero exit) and the mirror is left untouched.
    Reingest {
        /// Path to the .kdbx vault.
        vault: PathBuf,
    },
    /// Ingest a peer's KDBX into this vault's mirror under a device
    /// owner id — the per-device-key sync transport path. Divergences
    /// park as held conflicts in the persistent mirror (never a modal);
    /// the merged result is saved back to the vault. The peer file must
    /// decrypt under the same factors as this vault — the master password
    /// plus the global `--keyfile` when the vault is keyfile-keyed.
    IngestPeer {
        /// Path to the .kdbx vault receiving the merge.
        vault: PathBuf,
        /// Path to the peer's .kdbx (e.g. a diverged copy).
        peer_kdbx: PathBuf,
        /// Owner id the peer's rows land under (its device id in real sync).
        #[arg(long, default_value = DEFAULT_PEER_OWNER)]
        owner: String,
        /// Name of an environment variable holding the password to open the
        /// peer copy with, instead of this vault's. Replicas share the
        /// vault's password, so a different one fails at the key derivation:
        /// a scenario uses that to tell an ingest that derived from one that
        /// didn't.
        #[arg(long)]
        peer_password_env: Option<String>,
    },
    /// Adopt a peer replica whose KDF settings changed — the deliberate
    /// path past `ingest-peer`'s KDF refusal. Requires `--approve-kdf` with
    /// the peer's exact settings (`keyhole kdf <peer>`): the peer is derived
    /// only if it still demands exactly those, then merged, and the vault
    /// is saved in its own envelope with only its KDF settings replaced, so
    /// it carries the adopted settings from then on.
    AdoptPeerKdf {
        /// Path to the .kdbx vault receiving the merge.
        vault: PathBuf,
        /// Path to the peer's .kdbx with the changed KDF settings.
        peer_kdbx: PathBuf,
        /// Owner id the peer's rows land under (its device id in real sync).
        #[arg(long, default_value = DEFAULT_PEER_OWNER)]
        owner: String,
    },
    /// Print the KDF settings a vault file demands, read from its header
    /// alone (no password, no derive): one tab-separated line led by the
    /// `--approve-kdf` spec. `--recorded` prints what the vault's mirror
    /// recorded for its file instead (`none` if nothing), without syncing;
    /// `--against <vault>` prints how the file's settings would weaken that
    /// vault's recorded ones.
    Kdf {
        /// Path to the .kdbx vault (or peer copy).
        vault: PathBuf,
        /// Print the mirror's recorded settings rather than the file's.
        #[arg(long, conflicts_with = "against")]
        recorded: bool,
        /// Print instead how the file's settings would weaken those the
        /// mirror of this vault recorded: `weaker=<list>` or `weaker=none`.
        #[arg(long)]
        against: Option<PathBuf>,
    },
    /// Change a vault file's KDF settings in place, as another client
    /// would: re-key it under the same password (and `--keyfile`) with the
    /// overridden parameters (or exactly `--kdf`'s). Not a client
    /// capability of Keys, so it bypasses the seam.
    SetKdf {
        /// Path to the .kdbx vault to change.
        vault: PathBuf,
        /// Exactly these settings, as an `--approve-kdf` spec — may switch
        /// family, variant or version. Excludes the other flags.
        #[arg(long)]
        kdf: Option<String>,
        /// Argon2 memory cost, in MiB (Argon2 vaults only).
        #[arg(long)]
        argon2_memory_mib: Option<u64>,
        /// Argon2 passes (Argon2 vaults only).
        #[arg(long)]
        argon2_iterations: Option<u64>,
        /// AES-KDF rounds (AES-KDF vaults only).
        #[arg(long)]
        aes_rounds: Option<u64>,
    },
    /// Print the parts of a file's envelope that an approval of its KDF
    /// settings doesn't cover, from its header alone (no password):
    /// `kdbx=<major>\tcipher=<uuid>\tcompression=<none|gzip>`.
    Envelope {
        /// Path to the .kdbx file.
        vault: PathBuf,
    },
    /// Write a vault file's contents into another file's envelope (its KDBX
    /// version, cipher and KDF), re-keyed to the vault's password — the
    /// same vault as a client writing another format would save it, e.g. a
    /// KDBX3 replica from the vendored fixture. Not a client capability, so
    /// it bypasses the seam (password-only vaults).
    Rewrap {
        /// Path to the .kdbx vault whose contents are written.
        vault: PathBuf,
        /// Path to the .kdbx file whose envelope they are written in.
        template: PathBuf,
        /// Where to write the result.
        out: PathBuf,
        /// Name of the environment variable holding the template's password.
        #[arg(long, default_value = "KEYHOLE_TEMPLATE_PASSWORD")]
        template_password_env: String,
    },
    /// Print a vault file's inner XML as keepass-core decodes and
    /// re-encodes it, protected values in the clear: the whole-payload
    /// view a fidelity check diffs, including elements no client types
    /// (which keepass-core keeps verbatim). Not a client capability, so it
    /// bypasses the seam (throwaway vaults only).
    DumpXml {
        /// Path to the .kdbx vault.
        vault: PathBuf,
        /// Print the binary pool instead, one `content-key<TAB>length<TAB>
        /// protected` line per binary, sorted: KDBX 4 keeps the pool in the
        /// inner header, outside the XML.
        #[arg(long)]
        pool: bool,
    },
    /// List UUIDs of entries currently held in an unresolved sync
    /// conflict — the headless twin of the GUI's conflict badge. Read
    /// from the persistent mirror, so it sees conflicts parked by
    /// earlier invocations.
    ListConflicts {
        /// Path to the .kdbx vault.
        vault: PathBuf,
    },
    /// Show the rich conflict payload for a held entry: both sides'
    /// title/username plus per-field/attachment/icon deltas. Other field
    /// *values* are printed only with `--fields`.
    ShowConflict {
        /// Path to the .kdbx vault.
        vault: PathBuf,
        /// Scope to one held entry UUID. Defaults to the first held entry.
        #[arg(long)]
        entry: Option<String>,
        /// List each side's custom fields as the payload gives them: the
        /// value, or `withheld`.
        #[arg(long)]
        fields: bool,
    },
    /// Print the distinct peer owner ids that still hold a parked conflict
    /// row for one entry — one per line, sorted, machine-greppable. The
    /// per-owner companion to `list-conflicts` (which only says *whether* an
    /// entry is badged): this says *which peers* it still diverges from, so a
    /// test can prove the post-ingest dissolve sweep dropped exactly the
    /// converged owner's row while leaving a still-divergent peer parked.
    /// Reads the persistent mirror (owner rows survive across processes).
    ConflictOwners {
        /// Path to the .kdbx vault.
        vault: PathBuf,
        /// UUID of the entry whose conflict owners to list.
        entry: String,
    },
    /// Add a custom-icon blob to the vault's pool and link it to `entry`,
    /// then persist. `data` is the raw icon bytes (any bytes — the pool
    /// stores blobs verbatim, content-addressed; no PNG validation). Prints
    /// the icon's content-addressed UUID, which is a pure function of the
    /// bytes (so two devices that add the same icon mint the same UUID — see
    /// `add_custom_icon_dedup`). Drives the 5c custom-icon-pool surface.
    AddCustomIcon {
        /// Path to the .kdbx vault.
        vault: PathBuf,
        /// UUID of the entry to link the icon to.
        entry: String,
        /// Raw icon bytes (their UTF-8 encoding) — deterministic per string.
        data: String,
    },
    /// Print whether a custom-icon UUID's bytes are present in the vault's
    /// pool: `present <len>` or `(none)`. The honest "did the icon's BYTES
    /// arrive?" check (the convergence digest covers an entry's icon *ref*
    /// but not the pool bytes, so a dangling ref it can't see). Reads the
    /// persistent mirror.
    CustomIconBytes {
        /// Path to the .kdbx vault.
        vault: PathBuf,
        /// Content-addressed UUID of the custom icon (see `add-custom-icon`).
        icon: String,
    },
    /// Set a non-protected custom (string) field on an entry, then persist —
    /// the `entry_custom_field` surface that clients show as extra
    /// attributes. Lets scenarios cover custom-field save-fidelity and
    /// cross-peer convergence (a facet `create-entry` can't author).
    SetField {
        /// Path to the .kdbx vault.
        vault: PathBuf,
        /// UUID of the entry to set the field on.
        entry: String,
        /// Custom field name (the attribute key).
        name: String,
        /// Custom field value.
        value: String,
        /// Write the field protected (`set_protected_field`) instead of
        /// plain (`set_non_protected_custom_field`).
        #[arg(long)]
        protected: bool,
    },
    /// Replace an entry's tag set, then persist. Tags reconcile cross-peer by
    /// 3-way SET semantics (union of adds, removals relative to the LCA win) —
    /// distinct from per-field LWW — so this lets scenarios + the fuzzer
    /// exercise tag convergence (a facet `create-entry`/`update-entry` can't
    /// author; they hardcode an empty tag set).
    SetTags {
        /// Path to the .kdbx vault.
        vault: PathBuf,
        /// UUID of the entry to set tags on.
        entry: String,
        /// Comma-separated tag set (replace-all); empty string clears tags.
        tags: String,
    },
    /// Print an entry's tags, one per line, sorted — the read side for tag
    /// convergence assertions. `(no tags)` when the set is empty.
    Tags {
        /// Path to the .kdbx vault.
        vault: PathBuf,
        /// UUID of the entry whose tags to print.
        entry: String,
    },
    /// Print an entry's custom fields as `name=value`, one per line in the
    /// entry's order, protected values revealed (throwaway vaults only) —
    /// the read side for field-name assertions. `(no fields)` when there
    /// are none. Printed verbatim, so a name or value holding `=` or a
    /// line break doesn't parse back apart. A pure read.
    Fields {
        /// Path to the .kdbx vault.
        vault: PathBuf,
        /// UUID of the entry whose fields to print.
        entry: String,
    },
    /// Print the TOTP code for one of an entry's custom fields as
    /// `code=<digits>`, composing the same FFI calls a client does: an
    /// `otpauth://` value goes through `totp_parse_uri`; a `TOTP Seed`
    /// field, with its companion `TOTP Settings`, through
    /// `totp_parse_keepassxc`; a `KeePass` 2 `TimeOtp-` field, with the
    /// entry's others (the engine picks the secret), through
    /// `totp_parse_keepass`; then `totp_generate_code` at `--at` (or now).
    /// Fails, with nothing on stdout, when the field holds no usable TOTP
    /// configuration — the read side for TOTP-parameter policy. A pure read.
    Totp {
        /// Path to the .kdbx vault.
        vault: PathBuf,
        /// UUID of the entry.
        entry: String,
        /// The custom field holding the TOTP secret or `otpauth://` URI.
        field: String,
    },
    /// Print whether an entry reads as recycled, `recycled=true|false`: the
    /// `is_recycled` an entry read carries, which `AutoFill` gates a fill
    /// on. True for an entry in the bin or in a group anywhere under it. A
    /// pure read.
    Recycled {
        /// Path to the .kdbx vault.
        vault: PathBuf,
        /// UUID of the entry (see `list`).
        entry: String,
    },
    /// Print whether an entry reads as having a TOTP code,
    /// `has_totp=true|false`: the flag an entry read carries, which `AutoFill`
    /// offers codes by. A pure read.
    HasTotp {
        /// Path to the .kdbx vault.
        vault: PathBuf,
        /// UUID of the entry (see `list`).
        entry: String,
    },
    /// Print the UUID of every entry whose list row reads as recycled (the
    /// `is_recycled` on `list_entries`' summaries), one per line, sorted. A
    /// pure read.
    RecycledEntries {
        /// Path to the .kdbx vault.
        vault: PathBuf,
    },
    /// Print an entry's live `modified_at` (ms since the epoch) as
    /// `modified_at=<ms>`, then its expiry as `expires_at=<ms>` or
    /// `expires_at=never` — the read side for timestamp assertions (the
    /// content digest excludes timestamps). A pure read.
    Times {
        /// Path to the .kdbx vault.
        vault: PathBuf,
        /// UUID of the entry whose times to print.
        entry: String,
    },
    /// Print an entry's history snapshots — one line per snapshot
    /// (`<index>  <username>`), newest-index last, then a count. The read
    /// oracle for history convergence: the content digest deliberately
    /// EXCLUDES history, so a history scenario must compare the snapshots
    /// directly, not the digest.
    History {
        /// Path to the .kdbx vault.
        vault: PathBuf,
        /// UUID of the entry whose history to print.
        entry: String,
        /// Also print each snapshot's tag set, sorted, as a bracketed
        /// comma-joined list (`[]` when it has none) — the read side for
        /// tag fidelity in history.
        #[arg(long, conflicts_with = "ids")]
        tags: bool,
        /// Print `<index>  <id>` instead: the id names the version to
        /// `delete-history` and `restore-history`, wherever it is in the list
        /// by then.
        #[arg(long)]
        ids: bool,
        /// Print each snapshot's custom fields instead, one per line, as
        /// `<index>  <name>=<value>`, or `<index>  <name> withheld` where the
        /// listing withholds the value.
        #[arg(long, conflicts_with_all = ["ids", "tags"])]
        fields: bool,
    },
    /// Delete one history snapshot by its id, then persist — the user
    /// "remove this old version" action (e.g. scrubbing a leaked password
    /// from history). For the deletion to PROPAGATE cross-peer it must write
    /// a history tombstone, or the lossless history merge resurrects it from
    /// the peer; this verb drives exactly that path.
    DeleteHistory {
        /// Path to the .kdbx vault.
        vault: PathBuf,
        /// UUID of the entry.
        entry: String,
        /// The version's id (see `history --ids`).
        version: String,
    },
    /// Make history snapshot `version` the live entry again, then persist. The
    /// version it replaces is appended to history, which is then trimmed to the
    /// vault's own cap; that trim is local only and must write no history
    /// tombstone (see `set-history-max`).
    RestoreHistory {
        /// Path to the .kdbx vault.
        vault: PathBuf,
        /// UUID of the entry.
        entry: String,
        /// The version's id (see `history --ids`).
        version: String,
    },
    /// Set the vault-wide history retention cap (`<HistoryMaxItems>`), then
    /// persist. A negative value means unlimited (the upstream convention). When a
    /// subsequent edit pushes an entry's history past this cap the oldest
    /// snapshots are trimmed, and noted as trimmed, which drops them from no
    /// other copy: the caps converge on the more generous one, and each copy
    /// trims to that itself. This verb arms the trims for a scenario.
    SetHistoryMax {
        /// Path to the .kdbx vault.
        vault: PathBuf,
        /// Max number of history snapshots to retain per entry
        /// (`<HistoryMaxItems>`); negative = unlimited.
        items: i32,
    },
    /// Mark the vault FILE as a test vault (Meta `CustomData` `KeysTestVault`
    /// = `1`), or with `--unmark` remove the marker — rewriting the file the
    /// way an external client would, with no mirror involved. A test vault
    /// and an ordinary vault never merge, even replicas of one vault, and a
    /// mirror's kind never changes in place: a warm mirror refuses the
    /// changed file until it is rebuilt (`rm -rf <vault>.mirror`).
    MarkTestVault {
        /// Path to the .kdbx vault.
        vault: PathBuf,
        /// Remove the marker instead of setting it.
        #[arg(long)]
        unmark: bool,
    },
    /// Print `true` if the vault carries the test-vault marker, else `false`.
    IsTestVault {
        /// Path to the .kdbx vault.
        vault: PathBuf,
    },
    /// ADVERSARIAL: write a copy of the vault to `out` whose outer header
    /// demands different KDF work — the hostile peer blob anyone holding a
    /// doc's write capability could plant. Only the header's KDF parameters
    /// change (the salt is kept), and a KDBX4 header's unkeyed SHA-256 is
    /// recomputed as any forger could, so the copy reads as an intact header;
    /// the rest of the payload is copied verbatim, so its keyed header HMAC
    /// (KDBX4) or payload (KDBX3) no longer verifies and no key opens it.
    /// What it probes is what a reader does BEFORE that check: the KDF must
    /// run first, at whatever cost the header names. Needs no password (the
    /// outer header is plaintext). Not a client capability, so it bypasses
    /// the seam and edits the bytes with keepass-core directly.
    ForgeKdf {
        /// Path to the .kdbx vault to copy.
        vault: PathBuf,
        /// Where to write the forged copy.
        out: PathBuf,
        /// Argon2 memory cost, in MiB (Argon2 vaults only).
        #[arg(long)]
        argon2_memory_mib: Option<u64>,
        /// Argon2 passes (Argon2 vaults only).
        #[arg(long)]
        argon2_iterations: Option<u64>,
        /// AES-KDF rounds (AES-KDF vaults only).
        #[arg(long)]
        aes_rounds: Option<u64>,
    },
    /// Write a copy of a vault whose group tree, recycle-bin pointer or
    /// entry names are damaged the way a hostile or broken replica's could
    /// be, for a scenario to offer as a peer copy or open as a vault file.
    /// Not a client capability, so it bypasses the seam and edits the vault
    /// with keepass-core directly. Each tree damage is stamped at the global
    /// `--at` (or now), so a scenario can make it the newest change.
    ForgeTree {
        /// Path to the .kdbx vault to copy.
        vault: PathBuf,
        /// Where to write the forged copy.
        out: PathBuf,
        /// Point the recycle bin at the root group.
        #[arg(long)]
        bin_at_root: bool,
        /// Give this group (a UUID from `list-groups`) the root group's
        /// UUID, as a moved group.
        #[arg(long)]
        root_uuid_on: Option<String>,
        /// On this entry (a UUID from `list`), which must hold at least two
        /// custom fields and two attachments: give every custom field the
        /// first one's name, protected, and every attachment the first
        /// one's name. No mainstream writer makes such an entry.
        #[arg(long)]
        repeat_names_on: Option<String>,
    },
    /// Print the hex SHA-256 digest of the vault's user-visible
    /// content (fields, locations, icons, group tree, recycle-bin
    /// state). Equal digests ⇔ converged replicas — the convergence
    /// oracle the fuzz harness asserts with. Compare only digests from
    /// the same build; never persist them.
    Digest {
        /// Path to the .kdbx vault.
        vault: PathBuf,
    },
    /// Create a group, then persist.
    CreateGroup {
        /// Path to the .kdbx vault.
        vault: PathBuf,
        /// Group name.
        name: String,
        /// Parent group UUID. Defaults to the vault root.
        #[arg(long)]
        parent: Option<String>,
    },
    /// Rename a group (its `name` metadata), then persist. The
    /// divergence-maker for 5d group metadata LWW.
    RenameGroup {
        /// Path to the .kdbx vault.
        vault: PathBuf,
        /// UUID of the group to rename (see `list-groups`).
        uuid: String,
        /// New group name.
        name: String,
    },
    /// Delete a group (cascading its entries + subgroups, recording
    /// `<DeletedObjects>` tombstones), then persist. The divergence-maker
    /// for 5d cross-peer group deletion.
    DeleteGroup {
        /// Path to the .kdbx vault.
        vault: PathBuf,
        /// UUID of the group to delete (see `list-groups`).
        uuid: String,
    },
    /// A user's delete of a group (`discard_group`), then persist: the
    /// group moves into the Recycle Bin whole, subgroups and entries inside
    /// it (or, with no bin, or inside the bin, it and everything under it
    /// are deleted permanently), in one transaction. Prints what it did as
    /// `entries=N subgroups=M fate=<recycled|deleted>`. Refuses with
    /// `RecycleBinInsideGroup` for the bin or a group holding it.
    DiscardGroup {
        /// Path to the .kdbx vault.
        vault: PathBuf,
        /// UUID of the group to delete (see `list-groups`).
        uuid: String,
        /// Print the plan (`discard_group_plan`) and change nothing.
        #[arg(long)]
        plan: bool,
        /// The user was told it goes to the bin: refuse with
        /// `WouldDeletePermanently` if it can't by now.
        #[arg(long, conflicts_with = "plan")]
        expect_bin: bool,
    },
    /// Re-parent a group under another group, then persist. The
    /// divergence-maker for 5d group move (re-parent LWW).
    MoveGroup {
        /// Path to the .kdbx vault.
        vault: PathBuf,
        /// UUID of the group to move (see `list-groups`).
        uuid: String,
        /// Destination parent group UUID.
        #[arg(long)]
        to: String,
    },
    /// Reorder a group among its siblings (same parent), then persist.
    /// `--position` is the group's 0-based index in the sibling list
    /// *after* the move — the moved group is removed from its old slot
    /// first, then inserted at `--position`; values past the end clamp
    /// to last. See `child-groups` for the resulting order.
    ReorderGroup {
        /// Path to the .kdbx vault.
        vault: PathBuf,
        /// UUID of the group to reorder (see `list-groups`).
        uuid: String,
        /// Final 0-based index among the group's siblings.
        #[arg(long)]
        position: u32,
    },
    /// Recycle a group (move it, with its subtree, into the recycle
    /// bin), then persist.
    RecycleGroup {
        /// Path to the .kdbx vault.
        vault: PathBuf,
        /// UUID of the group to recycle (see `list-groups`).
        uuid: String,
    },
    /// Restore a group out of the recycle bin, with its subtree, then
    /// persist: under `--to` when given, else back under the group it came
    /// from (or the top level when that is gone or in the bin). Prints
    /// `parent=<uuid> placement=<chosen|original|top-level|not-in-bin>`.
    RestoreGroup {
        /// Path to the .kdbx vault.
        vault: PathBuf,
        /// UUID of the group to restore (see `list-groups`).
        uuid: String,
        /// Destination parent group UUID; omit to restore where it came from.
        #[arg(long)]
        to: Option<String>,
    },
    /// Print the direct child groups of a parent, in sibling order
    /// (`sort_order`): UUID and name, one per line. The assertion
    /// surface for group ordering.
    ChildGroups {
        /// Path to the .kdbx vault.
        vault: PathBuf,
        /// Parent group UUID. Defaults to the vault root.
        #[arg(long)]
        parent: Option<String>,
    },
    /// List every group: UUID, name, and direct entry count, one per
    /// line (the group-side twin of `list`).
    ListGroups {
        /// Path to the .kdbx vault.
        vault: PathBuf,
    },
    /// Print every group UUID in the subtree rooted at `uuid` (root
    /// included), one per line, then a count. Ancestry-derived, so it
    /// reflects a group recycle at once.
    GroupsInSubtree {
        /// Path to the .kdbx vault.
        vault: PathBuf,
        /// UUID of the subtree root group (see `list-groups`).
        uuid: String,
    },
    /// Print every entry UUID anywhere in the subtree rooted at `uuid`
    /// (root group included), one per line, then a count.
    EntriesInSubtree {
        /// Path to the .kdbx vault.
        vault: PathBuf,
        /// UUID of the subtree root group (see `list-groups`).
        uuid: String,
    },
    /// Move an entry to another group, then persist.
    MoveEntry {
        /// Path to the .kdbx vault.
        vault: PathBuf,
        /// UUID of the entry to move (see `list`).
        uuid: String,
        /// Destination group UUID (see `list-groups`).
        #[arg(long)]
        to: String,
    },
    /// Move an entry to another vault, which opens with the same password and
    /// keyfile: import it there, save that vault, and only then delete it
    /// here. Prints its new UUID.
    MoveEntryToVault {
        /// Path to the .kdbx vault the entry is in.
        vault: PathBuf,
        /// UUID of the entry to move (see `list`).
        uuid: String,
        /// Path to the .kdbx vault to move it to.
        target: PathBuf,
        /// Group UUID there. Defaults to its root.
        #[arg(long)]
        to: Option<String>,
        /// Add a copy there instead, and leave the entry here.
        #[arg(long)]
        copy: bool,
    },
    /// Restore a recycled entry out of the bin, then persist.
    Restore {
        /// Path to the .kdbx vault.
        vault: PathBuf,
        /// UUID of the entry to restore (see `list`).
        uuid: String,
    },
    /// Permanently delete an entry (recording a tombstone so the
    /// removal propagates to peers instead of zombie-resurrecting),
    /// then persist.
    DeleteEntry {
        /// Path to the .kdbx vault.
        vault: PathBuf,
        /// UUID of the entry to delete (see `list`).
        uuid: String,
    },
    /// Add or replace an attachment on an entry (content-addressed
    /// blob pool + per-entry link), then persist.
    SetAttachment {
        /// Path to the .kdbx vault.
        vault: PathBuf,
        /// UUID of the entry (see `list`).
        uuid: String,
        /// Attachment name (replaces an existing attachment of the
        /// same name).
        name: String,
        /// Attachment content as a literal string (test data).
        #[arg(long, required_unless_present = "file", conflicts_with = "file")]
        text: Option<String>,
        /// Read the content from this file instead, for one too large for a
        /// command line.
        #[arg(long)]
        file: Option<PathBuf>,
    },
    /// List the largest attachments in the vault file, largest first. For
    /// each place that holds one, `<bytes>  <entry>  <name>  live|history`,
    /// then a `version <id>` line per old version that has it (the id is
    /// what `delete-history` takes).
    LargestAttachments {
        /// Path to the .kdbx vault.
        vault: PathBuf,
        /// How many attachments to list.
        #[arg(long, default_value_t = 10)]
        limit: u32,
    },
    /// Print an attachment's bytes to stdout (raw — pipe or compare;
    /// test data only, like everything keyhole touches).
    CatAttachment {
        /// Path to the .kdbx vault.
        vault: PathBuf,
        /// UUID of the entry (see `list`).
        uuid: String,
        /// Attachment name.
        name: String,
    },
    /// Remove an attachment by name (the pool blob stays — GC is a
    /// separate concern), then persist.
    RemoveAttachment {
        /// Path to the .kdbx vault.
        vault: PathBuf,
        /// UUID of the entry (see `list`).
        uuid: String,
        /// Attachment name.
        name: String,
    },
    /// Resolve a held conflict by choosing one side for every delta
    /// (fields, attachments, icon, delete-vs-edit), then persist.
    Resolve {
        /// Path to the .kdbx vault.
        vault: PathBuf,
        /// UUID of the held entry to resolve (see `list-conflicts`).
        #[arg(long)]
        entry: String,
        /// Default side for every delta: this vault (`local`) or the
        /// ingested peer (`remote`).
        #[arg(long, value_parser = ["local", "remote"])]
        choose: String,
        /// Per-field override: `--field UserName=remote` (repeatable).
        /// Fields not named fall back to `--choose`. Keys are the
        /// KDBX field names shown by `show-conflict`.
        #[arg(long = "field", value_name = "KEY=SIDE")]
        field: Vec<String>,
        /// Create an entry with this title while the resolver is open:
        /// after the conflict is stashed, before the choice is applied.
        /// Models anything else landing in the mirror meanwhile, such as
        /// a write on another connection or an external edit being merged.
        #[arg(long, value_name = "TITLE")]
        while_open_create: Option<String>,
        /// Set the held entry's notes while the resolver is open, so the
        /// conflict being decided changes underneath the choice.
        #[arg(long, value_name = "NOTES")]
        while_open_notes: Option<String>,
        /// Ingest this peer copy while the resolver is open, as a sync
        /// arriving meanwhile would, under `ingest-peer`'s default owner.
        #[arg(long, value_name = "PEER_KDBX")]
        while_open_ingest: Option<PathBuf>,
    },
    /// Re-key the vault: rotate its master key material and re-encrypt
    /// the KDBX so the OLD password no longer opens it and the NEW one
    /// does, contents preserved. The engine half of the
    /// revoke / lost-device / share-revoke primitive.
    ///
    /// Reads the CURRENT master password from `$KEYHOLE_PASSWORD` (like
    /// every verb) and the NEW one from `$KEYHOLE_NEW_PASSWORD` — both
    /// kept off argv. The on-disk envelope is opened under the current
    /// password FIRST, so a wrong current password fails closed: it can
    /// never rotate the vault to the wrong key.
    Rekey {
        /// Path to the .kdbx vault to re-key.
        vault: PathBuf,
        /// Environment variable holding the NEW master password. Kept
        /// off argv (and shell history) on purpose, like the current
        /// password.
        #[arg(long, default_value = "KEYHOLE_NEW_PASSWORD")]
        new_password_env: String,

        /// Path to the NEW keyfile to rotate to (the rotation target). Minted
        /// as a fresh `.keyx` if the path does not yet exist. Omit to rotate
        /// to a password-only vault — removing any keyfile requirement, the
        /// deliberate authenticated downgrade (you must still open under the
        /// CURRENT `--keyfile` to do it).
        #[arg(long)]
        new_keyfile: Option<PathBuf>,

        /// Create an entry with this title just before the re-key, unsaved.
        #[arg(long)]
        edit: Option<String>,

        /// Die at the re-key's session key request of this number, 1 being
        /// the first: all of them come before the file is written. A number
        /// past the last does nothing.
        #[arg(long)]
        die_at: Option<NonZeroUsize>,

        /// Die once the file is written, before the mirror records it.
        #[arg(long, conflicts_with = "die_at")]
        die_once_written: bool,
    },
    /// Take a vault file that opens under another password or keyfile than the
    /// vault had (`Engine::sync_after_key_change`), as after a refusal with
    /// `OtherKeyFactors`.
    ///
    /// `$KEYHOLE_PASSWORD` and `--keyfile` open the file, as for every verb.
    /// What the vault had is read from `$KEYHOLE_PREVIOUS_PASSWORD` and
    /// `--previous-keyfile`.
    SyncAfterKeyChange {
        /// Path to the .kdbx vault.
        vault: PathBuf,
        /// Environment variable holding the password the vault had.
        #[arg(long, default_value = "KEYHOLE_PREVIOUS_PASSWORD")]
        previous_password_env: String,
        /// Path to the keyfile the vault had, if it had one.
        #[arg(long)]
        previous_keyfile: Option<PathBuf>,
        /// Which the vault keeps: `previous`, what it had, or `file`, what
        /// its file opens under.
        #[arg(long, value_enum, default_value = "previous")]
        keep: Keep,
    },
    /// Write the vault's mirror to a NEW .kdbx at `new_path` — the recovery
    /// for a vault whose file is gone, so it opens the mirror alone and
    /// works with no file at `vault`. The new file is the same vault, keyed
    /// by the password (and `--keyfile`) given. A file already at `new_path`
    /// is refused.
    ///
    /// With no file to open, the password and keyfile are checked against
    /// those the mirror recorded (see `save_to_new_kdbx`).
    SaveAs {
        /// Path the vault's mirror belongs to; the file itself may be gone.
        vault: PathBuf,
        /// Where to write the new .kdbx.
        new_path: PathBuf,
        /// Write a copy: the vault still belongs to its old file, and owes
        /// it whatever it did. Without this the new file becomes the
        /// vault's, so put it at `vault` (or drop the mirror) afterwards.
        #[arg(long)]
        copy: bool,
    },
    /// Print the vault's stable identity — its root-group UUID (the
    /// parentless node of the group tree), read from the engine over the
    /// mirror. The root-group UUID is minted once at create and preserved
    /// across every save / re-key / sync, so it is what answers "are these
    /// two files the same vault?".
    ///
    /// This is the EXPECTED side of an identity check: a client recovering a
    /// vault whose KDBX went missing reads this from the vault's own engine /
    /// `SQLite` sidecar (no master password needed), then compares it against a
    /// user-picked file's identity via `verify-identity`.
    RootUuid {
        /// Path to the .kdbx vault.
        vault: PathBuf,
    },
    /// Verify a user-picked KDBX file against an expected vault identity —
    /// the headless twin of a client's "Locate…" recovery guard that must
    /// refuse to re-anchor a vault to the WRONG file.
    ///
    /// Decrypts `picked` with `$KEYHOLE_PASSWORD` (+ the global `--keyfile`)
    /// and compares its root-group UUID to `--expect` (see `root-uuid`),
    /// printing the verdict to stdout and setting the exit code so a consumer
    /// can key a relink decision off EITHER:
    ///
    /// - `match`          → exit 0   — the same vault; proceed.
    /// - `mismatch`       → exit 1   — decrypts but a DIFFERENT vault; reject.
    /// - `undecryptable`  → exit 1   — the supplied credential didn't open
    ///   it. AMBIGUOUS (wrong file, the genuine vault re-keyed since this
    ///   credential was cached, or damage that can't be told from a wrong key:
    ///   a KDBX4 header HMAC, or a KDBX3 payload), NOT a "different vault"
    ///   verdict — a real consumer re-derives / re-prompts before rejecting.
    /// - `unreadable`     → exit 1   — a KDBX4 file damaged past its keyed
    ///   header HMAC, header damage detected without the key, or a KDBX3
    ///   header field that parses but holds the wrong value (noticed once the
    ///   key is proven); a real consumer asks for another copy rather than
    ///   re-prompting.
    ///
    /// Only `match` exits 0. A missing / non-KDBX file errors (exit 1, message
    /// on stderr). This is a pure read: no mirror is created or touched.
    VerifyIdentity {
        /// Path to the user-picked .kdbx whose identity to check.
        picked: PathBuf,
        /// The expected root-group UUID (e.g. from `root-uuid`).
        #[arg(long)]
        expect: String,
    },
    /// Create a throwaway account and this device's keys, keeping each stored
    /// form in a file of its own in `dir` (a stand-in for the device's
    /// secure storage, created fresh), with this device's enrolment and the
    /// recovery code (in a file, never printed). Prints the public keys.
    /// Needs no vault and no password.
    AccountCreate {
        /// Fresh directory to keep the stored forms in.
        dir: PathBuf,
        /// This device's transport endpoint id, 32 bytes of hex.
        #[arg(long, default_value = DEFAULT_ENDPOINT_HEX)]
        endpoint: String,
        /// This device's document author id, 32 bytes of hex.
        #[arg(long, default_value = DEFAULT_AUTHOR_HEX)]
        author: String,
        /// Leave the backup key unset, as on an account made before
        /// backups (set it up later with `backup-setup`).
        #[arg(long)]
        without_backup_key: bool,
    },
    /// Set up the backup key of the account stored in `dir` from the
    /// recovery code typed into `code_file`, checked against the account
    /// first; over the backup key the directory holds, if it holds one, a
    /// generation past it. Prints `backup-key: set` or
    /// `refused: ...`.
    BackupSetup { dir: PathBuf, code_file: PathBuf },
    /// Whether the backup key stored in `dir` vouches for the account keys
    /// stored there, and whether the recovery code signed the last
    /// replacement of them (Lost or Stolen, run with the code). Prints
    /// `backup-key: vouches=... replaced-by-code=...`.
    BackupKeyCheck { dir: PathBuf },
    /// Write a disaster-recovery backup to `out`, as the device stored in
    /// `dir` (with a fleet: `account-fleet-create`, `account-pair-new` or
    /// `account-removal-setup`) writes one from a fresh read of its fleet:
    /// the vaults it holds, each `name=kdbx:keyfile:password-file`, and the
    /// account section. Throwaway vaults only.
    BackupWrite {
        dir: PathBuf,
        out: PathBuf,
        #[arg(long, default_value = "keyhole")]
        device_name: String,
        /// When it says it was written, in Unix seconds; now by default.
        #[arg(long)]
        written_at: Option<u64>,
        /// One of the user's own vaults, local to this device.
        #[arg(long = "vault")]
        vaults: Vec<backup::VaultArg>,
        /// One of the user's own vaults, synced: a fixture vault of the
        /// setup, by name, at the epoch the account's index holds it.
        #[arg(long = "synced")]
        synced: Vec<backup::VaultArg>,
        /// A vault shared in by a Person: left out of the backup.
        #[arg(long = "shared-in")]
        shared_in: Vec<backup::VaultArg>,
    },
    /// As `backup-write`, but signed by account keys the backup key's chain
    /// doesn't vouch for: a forged file, for scenarios to show it refused.
    BackupForgeWriter {
        dir: PathBuf,
        out: PathBuf,
        #[arg(long, default_value = "keyhole")]
        device_name: String,
        #[arg(long = "vault")]
        vaults: Vec<backup::VaultArg>,
    },
    /// As `backup-write` of local vaults, but by the account's keys replaced
    /// `links` times over, each replacement signed by the identity key it
    /// replaces and naming the most survivors one can, carried into the
    /// backup key record: the longest chain a lost device holding the
    /// account's keys can pad a record with. Prints `backup chain-links <n>`,
    /// `backup record-bytes <n>` and `backup record-max-bytes <n>`, then as
    /// `backup-write`; or `refused: backup-key chain-too-long`.
    BackupPadChain {
        dir: PathBuf,
        out: PathBuf,
        #[arg(long)]
        links: usize,
        #[arg(long, default_value = "keyhole")]
        device_name: String,
        #[arg(long = "vault")]
        vaults: Vec<backup::VaultArg>,
    },
    /// Write to `out` a backup by the device stored in `dir` whose record's
    /// chain walks the code's one link twice: the code's link (signed with
    /// the code typed into `code_file`), a link back signed by the new
    /// identity key, the code's link again. A hostile file, around the
    /// seam. Prints as `backup-write`.
    BackupReplayChain {
        dir: PathBuf,
        code_file: PathBuf,
        out: PathBuf,
        #[arg(long, default_value = "keyhole")]
        device_name: String,
        #[arg(long = "vault")]
        vaults: Vec<backup::VaultArg>,
        /// Walk the code's first link again under a backup key set up again
        /// over it, repeating no identity key.
        #[arg(long)]
        after_set_up_again: bool,
    },
    /// Open the backup `file` with the recovery code typed into `code_file`
    /// and write its vaults (each `.kdbx`, `.keyfile` and `.password`) and
    /// its account section's fleet key and document into `out_dir`, which
    /// must not exist. Prints what it holds, or `refused: ...`.
    BackupRestore {
        file: PathBuf,
        code_file: PathBuf,
        out_dir: PathBuf,
    },
    /// Open each backup in `files` with the code typed into `code_file` and
    /// say which to restore: `backup choose preferred <file>` or
    /// `backup choose disagree <file>...`. A file that doesn't open is
    /// `refused: backup <file> <reason>` and left out.
    BackupChoose {
        code_file: PathBuf,
        #[arg(required = true)]
        files: Vec<PathBuf>,
    },
    /// Generate a device's keys only, stored in `dir` (a new device before it
    /// is paired). Needs no vault and no password.
    AccountDeviceKeygen {
        /// Fresh directory to keep the stored forms in.
        dir: PathBuf,
    },
    /// Read the stored keys in `dir` back in a fresh process and print their
    /// public halves, or `refused: <file> <reason>`. Needs no vault and no
    /// password.
    AccountShow {
        dir: PathBuf,
        /// Read only what a locked device can: its signing and relay keys.
        #[arg(long)]
        locked: bool,
    },
    /// Check the recovery code typed into `code_file` against the account
    /// stored in `--dir`, or for its form alone without one. Prints
    /// `recovery-code: <verdict>`. Needs no vault and no password.
    AccountRecovery {
        /// File holding the typed code (kept off the command line).
        code_file: PathBuf,
        #[arg(long)]
        dir: Option<PathBuf>,
        /// Also print `recovery-key <hex>`: the recovery public key the code
        /// derives, for a known-answer check of the derivation. No client
        /// needs a key from a code, so this goes around the seam.
        #[arg(long)]
        print_key: bool,
    },
    /// The account stored in `dir` enrols the device whose keys are stored
    /// in `--device`, writing the enrolment to `--out`. Needs no vault and no
    /// password.
    AccountEnrol {
        dir: PathBuf,
        #[arg(long)]
        device: PathBuf,
        #[arg(long, default_value = DEFAULT_ENDPOINT_HEX)]
        endpoint: String,
        #[arg(long, default_value = DEFAULT_AUTHOR_HEX)]
        author: String,
        #[arg(long)]
        out: PathBuf,
    },
    /// Check an enrolment against the account identity key `--identity` and
    /// print what it certifies, or `refused: enrolment <reason>`. Needs no
    /// vault and no password.
    AccountOpenEnrolment {
        enrolment: PathBuf,
        #[arg(long)]
        identity: String,
    },
    /// Generate a fresh account key set (identity, recovery, encryption) and
    /// a device key set (signing, relay, vault) through the pairing seam, and
    /// print their public halves as `<set> <role> <hex>` lines. Nothing is
    /// stored. Needs no vault and no password.
    PairKeygen,
    /// Run a scripted pairing between two in-process sheets: one displays the
    /// code, the other types it, and keyhole carries the messages and plays
    /// the person. Prints one `side: event` line per step and a final
    /// `result: verified` or `result: not-verified`; never prints the code.
    /// Needs no vault and no password.
    PairSim {
        /// What is being paired.
        #[arg(long, value_enum, default_value_t = pairing::SimKind::Device)]
        kind: pairing::SimKind,
        /// Type a wrong code on this many attempts before typing it right.
        #[arg(long, default_value_t = 0)]
        typos: u32,
        /// Let the shown code expire before typing it on the first attempt.
        #[arg(long)]
        expire_before_typing: bool,
        /// Let the shown code expire, let the sheet replace it (a status
        /// poll, as a sheet on screen does), then type the stale one on the
        /// first attempt.
        #[arg(long)]
        expire_then_poll: bool,
        /// Press New Code after reading the code, then type the stale one on
        /// the first attempt.
        #[arg(long)]
        reroll_then_type_stale: bool,
        /// Before the genuine typer, an impostor on another endpoint makes
        /// this many wrong guesses against the displaying sheet.
        #[arg(long, default_value_t = 0)]
        impostor_guesses: u32,
        /// The displaying side sees a relay's endpoint id instead of the
        /// typer's (a spliced connection).
        #[arg(long)]
        relay: bool,
        /// Person pairings: the identity the displaying side pins.
        #[arg(long, value_enum, default_value_t = pairing::SimPin::None)]
        pin: pairing::SimPin,
        /// Person pairings: the identity the typing side pins.
        #[arg(long, value_enum, default_value_t = pairing::SimPin::None)]
        type_pin: pairing::SimPin,
        /// Stall the first run past the run timeout.
        #[arg(long)]
        stall: bool,
        /// Deliver the first run's Share, and then its Confirm, each just
        /// inside the run timeout: slower than the timeout end to end.
        #[arg(long)]
        slow_legs: bool,
        /// Corrupt one message of the first attempt.
        #[arg(long, value_enum)]
        tamper: Option<pairing::SimTamper>,
        /// Run an active attack on the exchange.
        #[arg(long, value_enum)]
        attack: Option<pairing::SimAttack>,
        /// After verifying, send this payload both ways down the session.
        #[arg(long)]
        payload: Option<String>,
    },
    /// Run a scripted pairing over the pairing transport: every party is a
    /// node of its own on the loopback interface, found by advertisement,
    /// address link or invite, and keyhole plays the people. Prints one
    /// `who: event` line per step and a final `result:` line for flows that
    /// attempt a pairing; never prints a code. Touches no network beyond
    /// this machine. Needs no vault and no password.
    PairNet {
        /// Which pairing to run.
        #[arg(long, value_enum, default_value_t = pairing_net::NetFlow::DeviceNearby)]
        flow: pairing_net::NetFlow,
        /// Type a wrong code on this many attempts before typing it right.
        #[arg(long, default_value_t = 0)]
        typos: u32,
        /// Person pairings: which of the inviter's devices types the code.
        #[arg(long, value_enum, default_value_t = pairing_net::NetVerifier::Sibling)]
        verify_from: pairing_net::NetVerifier,
        /// What goes wrong, or who interferes.
        #[arg(long, value_enum)]
        attack: Option<pairing_net::NetAttack>,
        /// After verifying, send this payload both ways down the session.
        #[arg(long)]
        payload: Option<String>,
    },
    /// A vault document's signed head records over real document sync:
    /// two enrolled devices on the loopback interface, one publishing its
    /// copy and the other reading it as a client must, with one thing that
    /// must not work per case. Prints one `who: what` line per event.
    /// Needs no vault and no password.
    AccountHeads {
        /// What else happens in the document.
        #[arg(long, value_enum, default_value_t = account_doc::HeadsCase::Honest)]
        case: account_doc::HeadsCase,
    },
    /// The account's fleet document over real document sync, on loopback:
    /// one device creating the account and its sealed fleet document, a
    /// second enrolled into it, each reading the other's records as a client
    /// must, with one thing that must not work per case. Prints one
    /// `who: what` line per event. Needs no vault and no password.
    AccountFleet {
        /// What else happens in the document.
        #[arg(long, value_enum, default_value_t = account_fleet::FleetCase::Honest)]
        case: account_fleet::FleetCase,
    },
    /// A vault's secrets sealed per member device in the account's fleet
    /// document, over real document sync on loopback: a vault created with
    /// two of three devices as members, the member opening its ticket and
    /// keyfile key, with one thing that must not work per case. Prints one
    /// `who: what` line per event. Needs no vault; `$KEYHOLE_PASSWORD` is the
    /// vault's master password, which travels with its keyfile's key.
    AccountVaultSecrets {
        /// What else happens.
        #[arg(long, value_enum, default_value_t = account_vault_secrets::SecretsCase::Created)]
        case: account_vault_secrets::SecretsCase,
        /// The vault's keyfile (its contents, any keyfile format).
        #[arg(long)]
        vault_keyfile: PathBuf,
        /// Where the member stores the keyfile key it opens, as a raw
        /// keyfile.
        #[arg(long)]
        member_keyfile: PathBuf,
        /// Where the member stores the password it opens.
        #[arg(long)]
        member_password: PathBuf,
    },
    /// The last-copy guard over the fleet document's holding statements,
    /// over real document sync on loopback: where each other device holding
    /// a vault stands with this device's latest changes (up to date, behind
    /// or still setting up, with last seen), asked again after a relaunch,
    /// with one thing changed per case. Prints one `who: what` line per
    /// event. Needs no vault and no password.
    AccountLastCopy {
        /// What changes.
        #[arg(long, value_enum, default_value_t = account_last_copy::LastCopyCase::Honest)]
        case: account_last_copy::LastCopyCase,
    },
    /// The account's People index in its fleet document, over real document
    /// sync and real pairing, on loopback: two devices of one account sharing
    /// an invite's state across relaunches (one with every store wiped), and
    /// a Person verified from the device that didn't issue the invite, with
    /// one thing that must not work per case. Prints one `who: what` line
    /// per event. Needs no vault and no password.
    AccountPeople {
        /// What else happens.
        #[arg(long, value_enum, default_value_t = account_people::PeopleCase::Honest)]
        case: account_people::PeopleCase,
    },
    /// The document an account shares with a verified Person, through the
    /// sync service on loopback: two devices of one account and one of
    /// another verify, make the friendship on that session, and go on
    /// reading each other's devices and names while something happens per
    /// case. Prints one `who: what` line per event. Needs no vault and no
    /// password.
    AccountFriends {
        /// What happens.
        #[arg(long, value_enum, default_value_t = account_friends::FriendsCase::Honest)]
        case: account_friends::FriendsCase,
    },
    /// Two accounts' People as their devices change: who stays verified
    /// when a device is removed, or the account's keys are replaced, and who
    /// is to be verified again. Prints one `who: what` line per event. Needs
    /// no vault and no password.
    AccountFriendReverify {
        /// What happens.
        #[arg(long, value_enum)]
        case: account_friend_reverify::ReverifyCase,
    },
    /// Create a throwaway account on a fresh device kept in `dir` (its
    /// stored keys, its node's identity and document store), with the
    /// account's fleet key and document and the device's first records:
    /// its enrolment, what it says about itself, `--name`, and the
    /// account's first vault. Prints the fleet as the device reads it.
    /// Needs no vault and no password.
    AccountFleetCreate {
        dir: PathBuf,
        #[arg(long)]
        name: String,
        /// Make the account without a backup key, as before backups.
        #[arg(long)]
        without_backup_key: bool,
    },
    /// Make a document on a node kept in `dir` and write `--writes` entries
    /// to it, or replace its author, then wait, after the line
    /// `--stop-after` names, to be killed.
    DurableWrite {
        dir: PathBuf,
        #[arg(long, value_enum)]
        stop_after: durability::StopAfter,
        /// How many entries to write, each under its own key.
        #[arg(long, default_value_t = 1, value_parser = clap::value_parser!(u32).range(1..))]
        writes: u32,
    },
    /// Say which author a node kept in `dir` starts with, whether it holds
    /// the document `--doc`, and the entry `durable-write` wrote with
    /// `--hash`, content and all.
    DurableCheck {
        dir: PathBuf,
        #[arg(long)]
        doc: Option<String>,
        #[arg(long)]
        hash: Option<String>,
    },
    /// Read only: list each entry of the fleet document of the stopped
    /// device kept in `dir` that its own store holds no content for, by
    /// author, key, hash, size and time, never content.
    FleetMissingContent { dir: PathBuf },
    /// Adversarial: write `--count` entries into the fleet document as the
    /// stopped device kept in `dir`, keeping their content where the device
    /// never serves it, and print the device's document author.
    AccountFleetWriteUnserved {
        dir: PathBuf,
        #[arg(long)]
        count: usize,
    },
    /// Adversarial: run the stopped device kept in `dir` as one that goes on
    /// replacing `--count` entries in the fleet document as fast as it can
    /// write, serving their content, until `--stop-file` appears.
    AccountFleetKeepReplacing {
        dir: PathBuf,
        /// Where loopback nodes leave their addresses for each other.
        #[arg(long)]
        peers: PathBuf,
        #[arg(long)]
        stop_file: PathBuf,
        #[arg(long)]
        count: usize,
    },
    /// Add Device, on the side already in the account: the device kept in
    /// `dir` (made by `account-fleet-create`) finds the new device's
    /// advertisement in `--rendezvous`, pairs with it over the loopback
    /// interface, sends it the bundle and writes its enrolment into the
    /// fleet document. Run alongside `account-pair-new`. The code passes
    /// through the rendezvous directory and is never printed. Needs no
    /// vault and no password.
    AccountPairTrusted {
        dir: PathBuf,
        #[arg(long)]
        rendezvous: PathBuf,
        /// The new device shows the code and this one types it.
        #[arg(long)]
        flipped: bool,
    },
    /// Add Device, on the new device: a device created in a fresh `dir`
    /// advertises itself in `--rendezvous`, pairs, opens the bundle, stores
    /// the account and fleet keys, joins the fleet document and writes its
    /// enrolment, what it says about itself and `--name`. Run alongside
    /// `account-pair-trusted`. Needs no vault and no password.
    AccountPairNew {
        dir: PathBuf,
        #[arg(long)]
        rendezvous: PathBuf,
        #[arg(long)]
        name: String,
        /// This device shows the code.
        #[arg(long)]
        flipped: bool,
    },
    /// Two devices already in the account check each other over a code: each
    /// learns the other's device id, from the other, and prints it
    /// (`checked device=ID`); a device of another account is refused. The
    /// device kept in `dir` advertises itself in `--rendezvous` and shows the
    /// code, unless `--finds` or `--types` says otherwise; run it on both,
    /// one with each. Needs no vault and no password.
    AccountPairCheck {
        dir: PathBuf,
        #[arg(long)]
        rendezvous: PathBuf,
        /// This device finds the other's advertisement and dials it.
        #[arg(long)]
        finds: bool,
        /// This device types the code the other shows.
        #[arg(long)]
        types: bool,
    },
    /// Read the fleet as the device kept in `dir` holds it, in a fresh
    /// process from its own stores. Needs no vault and no password.
    AccountFleetRead {
        dir: PathBuf,
        /// Read without the entries the last read kept.
        #[arg(long)]
        forget_kept: bool,
    },
    /// Remove Device's setup, by fiat in one process: an account of four
    /// devices (alice, bob, carol, dave), each kept in a directory under
    /// `room`, and three vaults, `shared` (all four members), `mine` (alice
    /// and bob) and `bobs` (bob alone). Each device keeps its fleet, the fleet epoch it accepted and,
    /// per vault it holds, the vault document's ticket and the keyfile.
    /// Needs no vault and no password.
    AccountRemovalSetup {
        room: PathBuf,
        /// `shared`'s keyfile (its contents, any keyfile format).
        #[arg(long)]
        shared_keyfile: PathBuf,
        /// A device that, once the setup is done, tombstones the devices
        /// named by `--thief-tombstones` with the account identity key.
        #[arg(long, requires = "thief_tombstones")]
        thief: Option<String>,
        /// A device the thief tombstones, by name.
        #[arg(long = "thief-tombstones", requires = "thief")]
        thief_tombstones: Vec<String>,
    },
    /// Lost or Stolen, on the device running it: the device kept in `dir`
    /// replaces the account's identity and encryption keys under the
    /// recovery code in `--recovery-code` (without it, under the old
    /// identity key, which reinstates nobody), keeps the devices `--keep` and
    /// removes every other, re-keying every vault a removed device may hold
    /// and every vault it holds, and moves the account to a new fleet
    /// document; then serves both documents as `account-remove` does. Needs
    /// no vault and no password.
    AccountLostOrStolen {
        dir: PathBuf,
        /// A device that remains, by name.
        #[arg(long)]
        keep: Vec<String>,
        /// A file holding the recovery code; left out, the old identity key
        /// signs the replacement.
        #[arg(long)]
        recovery_code: Option<PathBuf>,
        /// Change the recovery code too: make a new one, leave it in this
        /// file and type it back from there.
        #[arg(long)]
        new_recovery_code: Option<PathBuf>,
        #[arg(long)]
        rendezvous: PathBuf,
        /// A device whose run to wait for, by name.
        #[arg(long = "await")]
        awaiting: Vec<String>,
    },
    /// Remove Device, on the device running it: the device kept in `dir`
    /// re-keys every vault `--device` may hold, tombstones it, moves
    /// the account to a new fleet document and carries its own word over;
    /// then leaves a ticket for the old document in `--rendezvous` and
    /// serves both until each `--await` device is done. Needs no vault and
    /// no password.
    AccountRemove {
        dir: PathBuf,
        /// The device to remove, by name.
        #[arg(long)]
        device: String,
        #[arg(long)]
        rendezvous: PathBuf,
        /// A device whose run to wait for, by name.
        #[arg(long = "await")]
        awaiting: Vec<String>,
        /// Leave the new document's key and ticket in the rendezvous too,
        /// for a removed device that has them anyway.
        #[arg(long)]
        leak: bool,
        /// Another device removing a device from the same document at once,
        /// by name: both plan before reading each other's entries, then each
        /// reads the old document until it is told what the other removed.
        #[arg(long)]
        race_with: Option<String>,
        /// A vault to write off rather than re-key, by name: the user's
        /// confirmation that it was only on the removed device.
        #[arg(long = "write-off")]
        written_off: Vec<String>,
    },
    /// Remove Device, on a remaining device: the device kept in `dir` reads
    /// the old fleet document until it names a successor, follows it,
    /// carries its own word over and stores the new fleet in place of the
    /// old. Run alongside `account-remove`. Needs no vault and no password.
    AccountFollow {
        dir: PathBuf,
        #[arg(long)]
        rendezvous: PathBuf,
        /// The device running the removal, by name.
        #[arg(long)]
        serving: String,
        /// Follow without the vault key, as a locked device does.
        #[arg(long)]
        locked: bool,
        /// A vault the removal writes off, or Lost or Stolen leaves out, by
        /// name: the new document no longer has it.
        #[arg(long = "written-off")]
        written_off: Vec<String>,
        /// The user's yes to a change of the recovery code this device asks
        /// about, its characters compared.
        #[arg(long, conflicts_with = "asks")]
        yes: bool,
        /// Wait to be asked about a change of the recovery code, and stay on
        /// the old document.
        #[arg(long)]
        asks: bool,
    },
    /// Remove Device, on the removed device: the device kept in `dir` reads
    /// the old fleet document until it is removed, says so and can't follow.
    /// Run alongside `account-remove`. Needs no vault and no password.
    AccountRemovedWatch {
        dir: PathBuf,
        #[arg(long)]
        rendezvous: PathBuf,
        /// The device running the removal, by name.
        #[arg(long)]
        serving: String,
        /// It has the new document's key and ticket anyway (`account-remove
        /// --leak`): it reads the new document, writes there, and copies
        /// the old document's entries into it.
        #[arg(long)]
        leaked: bool,
    },
    /// The device kept in `dir`, unlocked after following locked, opens its
    /// re-keyed vaults' keyfile keys and seals itself the vaults it holds,
    /// from its own store. Needs no vault and no password.
    AccountRemovalUnlock { dir: PathBuf },
    /// Read the fleet as the device kept in `dir` holds it after a removal,
    /// in a fresh process from its own stores: its accepted epoch, the
    /// vaults' members, and whether each vault ticket it holds is current.
    /// Needs no vault and no password.
    AccountRemovalRead {
        dir: PathBuf,
        /// Read without the entries the last read kept.
        #[arg(long)]
        forget_kept: bool,
    },
    /// Sync the vault at `--vault` from the device kept in `dir`, through
    /// the sync lifecycle, until `--stop-file` exists. The device is one
    /// that `account-fleet-create` or `account-pair-*` made, or the run
    /// makes it in a fresh `dir`: with a new account (`--new-account
    /// <name>`), or added to one from `--join-account <rendezvous>` (with
    /// `--name`). `--add-device <rendezvous>` then adds another device,
    /// all on the service's own node. The first run creates the
    /// vault's document (`--create <ticket file>`) or joins one (`--join
    /// <ticket file>`); later runs reopen it, and `--establish` vouches for
    /// the reopened document on the run's word, so this device may publish
    /// before any peer's copy has merged. While `--lock-file` exists the
    /// vault is locked. Nodes find each other over loopback through
    /// `--peers`, a directory the devices share. `--diagnostic-log` writes
    /// the transport's own log there, as a client's diagnostic log does.
    /// Throwaway vaults only.
    #[command(group(clap::ArgGroup::new("moving").args(["remove_device", "lost_or_stolen"])))]
    SyncServe {
        dir: PathBuf,
        #[arg(long)]
        vault: PathBuf,
        /// Where loopback nodes leave their addresses for each other.
        #[arg(long, required_unless_present = "public_network")]
        peers: Option<PathBuf>,
        /// Bind a client's node on the public network (the transport's
        /// default relays and address lookup) instead of loopback, so the
        /// other devices can be on other machines.
        #[arg(long, conflicts_with_all = ["peers", "never_fetch_from"])]
        public_network: bool,
        #[arg(long, conflicts_with = "join")]
        create: Option<PathBuf>,
        #[arg(long)]
        join: Option<PathBuf>,
        #[arg(long, conflicts_with_all = ["create", "join"])]
        establish: bool,
        #[arg(long)]
        lock_file: Option<PathBuf>,
        /// While this file exists the run saves nothing, as when every save
        /// fails, and a lock deletes the mirror with what it owes, as a
        /// client that keeps no mirror past a lock does.
        #[arg(long)]
        unsaved_while: Option<PathBuf>,
        #[arg(long)]
        stop_file: PathBuf,
        #[arg(long)]
        diagnostic_log: Option<PathBuf>,
        /// Make a new account on a fresh device with this name.
        #[arg(long, conflicts_with = "join_account")]
        new_account: Option<String>,
        /// Join an account on a fresh device, added from this rendezvous.
        #[arg(long, requires = "name")]
        join_account: Option<PathBuf>,
        /// The fresh device's name, with `--join-account`.
        #[arg(long, requires = "join_account")]
        name: Option<String>,
        /// Add the device found in this rendezvous to the account.
        #[arg(long, conflicts_with = "join_account")]
        add_device: Option<PathBuf>,
        /// In a pairing, the new device shows the code.
        #[arg(long)]
        flipped: bool,
        /// Sign the vault's document into the account's index as its first
        /// epoch.
        #[arg(long)]
        index_vault: bool,
        /// Before anything else the run does with the vault, write made-up
        /// devices' enrolments, signed by the account, until it has this
        /// many current devices: past the account's limit if asked.
        #[arg(long)]
        fill_devices: Option<usize>,
        /// As `--fill-devices`, with made-up vaults' epochs on documents
        /// nobody syncs, until the account indexes this many.
        #[arg(long)]
        fill_vaults: Option<usize>,
        /// Let the vault go once it runs and the fleet indexes it (with
        /// --index-vault, at once), then keep the copy aside and end the run.
        #[arg(long)]
        release: bool,
        /// As --release, but only while another device says it holds this
        /// device's present copy.
        #[arg(long, conflicts_with = "release")]
        release_if_held: bool,
        /// With the account identity key alone, sign the vault the account
        /// indexes (by its id kept here) a next epoch on a document nobody
        /// syncs it on, with no holder's proof of the move: what whoever
        /// holds that key, a lost device's finder included, can write.
        #[arg(long, conflicts_with_all = ["remove_device", "lost_or_stolen"])]
        move_vault_unproven: bool,
        /// As `--move-vault-unproven`, at the highest epoch there is, which
        /// no re-key can go above: the vault can then only be written off.
        #[arg(long, conflicts_with_all = ["remove_device", "lost_or_stolen", "move_vault_unproven"])]
        exhaust_vault_epoch: bool,
        /// A fresh device with this name, in no account until `--sheet`
        /// pairs it.
        #[arg(long, requires = "sheet", conflicts_with_all = ["new_account", "join_account"])]
        fresh: Option<String>,
        /// Open the Add Device sheet, meeting the other device in this
        /// rendezvous.
        #[arg(long, conflicts_with_all = ["join_account", "add_device", "flipped"])]
        sheet: Option<PathBuf>,
        /// With `--sheet`: the person acted on this device, so it dials the
        /// other and types the code it shows.
        #[arg(long, requires = "sheet")]
        dials: bool,
        /// Remove this device from the account, once the fleet lists it: its
        /// directory, or a file holding its id as `keyhole device-id` prints
        /// it.
        #[arg(long)]
        remove_device: Option<PathBuf>,
        /// With `--remove-device`: once the fleet lists the device, wait for
        /// this file to exist before asking.
        #[arg(long, requires = "remove_device")]
        remove_once: Option<PathBuf>,
        /// With `--remove-device` or `--lost-or-stolen`: re-key the vault
        /// the account indexes, by its id kept here, under a newly minted
        /// keyfile, for every remaining device but those `--leave-out`
        /// names.
        #[arg(long, requires = "moving", group = "rekeying")]
        rekey: bool,
        /// Re-key the vault the account indexes on its own, under a newly
        /// minted keyfile, for every device the fleet lists but those
        /// `--leave-out` names; no device leaves the account.
        #[arg(long, group = "rekeying", conflicts_with_all = ["moving", "move_vault_unproven", "exhaust_vault_epoch"])]
        rekey_vault: bool,
        /// Put a vault the account doesn't index back into it, from the
        /// document this device still syncs it on, for every device the fleet
        /// lists but those `--leave-out` names.
        #[arg(long, group = "rekeying", conflicts_with_all = ["moving", "rekey_vault", "move_vault_unproven", "exhaust_vault_epoch"])]
        put_back: bool,
        /// With `--rekey`, `--rekey-vault` or `--put-back`: a device of the account to
        /// leave out of the re-key, by its directory or a file holding its
        /// id.
        #[arg(long, requires = "rekeying")]
        leave_out: Vec<PathBuf>,
        /// Act as a client killed after a re-key changed its copy to the new
        /// keyfile and before it joined the new document: end the run there.
        #[arg(long, conflicts_with = "unrecorded")]
        unjoined: bool,
        /// Name no move the service reports, only say which waits: a client
        /// that hasn't got to it yet.
        #[arg(long)]
        hold_move: bool,
        /// Take up a re-key the account can't prove to this device, as a
        /// client does once the user vouches for the device `<device dir>`,
        /// which gave this one the new keyfile: for the move as the run that
        /// was refused it was offered it.
        #[arg(long, requires = "vouch_code")]
        vouch_for: Option<PathBuf>,
        /// The environment variable holding the vault's password as the
        /// user types it when asked: with `--vouch-for`, where the re-key's
        /// differs from this device's, or with `--switched-on`, where this
        /// device had the vault before.
        #[arg(long)]
        typed_password_env: Option<String>,
        /// Change the vault's password for every device that has it to what
        /// this environment variable holds, once the run has taken its part.
        #[arg(long)]
        change_password: Option<String>,
        /// With `--rekey` or `--rekey-vault`: change the vault's password in
        /// the re-key to what this environment variable holds.
        #[arg(long, requires = "rekeying", conflicts_with_all = ["put_back", "lost_or_stolen"])]
        rekey_password: Option<String>,
        /// Follow a change of the vault's password, or finish one of this
        /// device's own cut short.
        #[arg(long)]
        follow_password: bool,
        /// With `--follow-password`: where another app changed the file's
        /// password, pass it on to the account's other devices.
        #[arg(long, requires = "follow_password")]
        pass_on_password: bool,
        /// End the process part-way through changing the file to a new
        /// password, as one killed there: nothing is saved or shut down.
        #[arg(long, value_enum)]
        stop_changing: Option<sync_password::StopChanging>,
        /// With `--vouch-for`: the code the user read off that device.
        #[arg(long, requires = "vouch_for")]
        vouch_code: Option<String>,
        /// Print this device's own code, as its sync screen shows it.
        #[arg(long)]
        device_code: bool,
        /// With `--remove-device`: write off the vault the account indexes,
        /// by its id kept here.
        #[arg(long, requires = "remove_device", conflicts_with = "rekey")]
        write_off: bool,
        /// With `--remove-device`: write off the vault whose id in the
        /// account this file holds, which this device need not have.
        #[arg(long, requires = "remove_device")]
        write_off_vault: Option<PathBuf>,
        /// With `--remove-device`: also write off the first N vaults
        /// `--fill-vaults` made up, which no device holds.
        #[arg(long, requires = "remove_device", default_value_t = 0)]
        write_off_filled: usize,
        /// Run Lost or Stolen: keep the devices `--keep` names (and this
        /// one), remove every other and replace the account's keys, once
        /// the fleet lists them.
        #[arg(long, conflicts_with = "remove_device")]
        lost_or_stolen: bool,
        /// With `--lost-or-stolen`: a device to keep, by its directory or a
        /// file holding its id.
        #[arg(long, requires = "lost_or_stolen")]
        keep: Vec<PathBuf>,
        /// With `--lost-or-stolen`: the file holding the account's recovery
        /// code (a throwaway account's own). Without it, the keys being
        /// replaced authorise the replacement.
        #[arg(long, requires = "lost_or_stolen")]
        recovery_code: Option<PathBuf>,
        /// With `--lost-or-stolen`: change the account's recovery code to a
        /// new one, left in this file and typed back from it. Without
        /// `--recovery-code`, every other device asks its user first.
        #[arg(long, requires = "lost_or_stolen")]
        new_recovery_code: Option<PathBuf>,
        /// Where the user puts the characters read off the device that made
        /// the new recovery code this device asks about: what turns up in
        /// this file while it asks is taken out of it, and the answer is yes
        /// if it is the same characters.
        #[arg(long)]
        compare_new_code: Option<PathBuf>,
        /// Never fetch content the device whose directory this is wrote,
        /// as when only it served what it wrote and it is gone.
        #[arg(long)]
        never_fetch_from: Vec<PathBuf>,
        /// Serve the fleet document a move taken up left for this many
        /// seconds from the moment it was taken up (a client serves it for
        /// 14 days), so a scenario can see the window close.
        #[arg(long, conflicts_with = "public_network")]
        serve_window_secs: Option<u64>,
        /// Forget the account once the node runs, delete the account's keys
        /// and the device's, and end the run.
        #[arg(long, conflicts_with_all = ["new_account", "join_account", "fresh", "create", "join", "remove_device", "lost_or_stolen"])]
        forget_account: bool,
        /// Switch the vault on for this device (its directory, or a file
        /// holding its id), once the fleet lists it and this device has
        /// taken its part. May be given more than once.
        #[arg(long)]
        switch_on: Vec<PathBuf>,
        /// Switch the vault off for this device (its directory, or a file
        /// holding its id): a switch intent in the fleet document, once the
        /// fleet lists it and this device has taken its part.
        #[arg(long)]
        switch_off: Option<PathBuf>,
        /// Take up the vault the account switches on for this device, which
        /// syncs no document for it yet, combining the copy at `--vault`,
        /// or, with no file there, taking a peer's copy as the first.
        #[arg(long, conflicts_with_all = ["create", "join", "establish", "index_vault"])]
        switched_on: bool,
        /// With `--switched-on`, first switch the vault back on for this
        /// device over a switch-off that stands for it, as a client does
        /// when the user adds the vault back.
        #[arg(long, requires = "switched_on")]
        add_back: bool,
        /// Before `--create` or `--switched-on`, let go of the records the
        /// vault has here, which the account must not list, as a client
        /// does with records none of the account's devices share.
        #[arg(long, conflicts_with_all = ["join", "establish"])]
        drop_records: bool,
        /// Act as a client killed after `--join`, `--switched-on` or a
        /// re-key taken up put the vault on a document and before it kept
        /// the document: keep nothing and end the run. The next run finds
        /// the document with the core's `doc_of`.
        #[arg(long, conflicts_with = "create")]
        unrecorded: bool,
        /// Read the vault's copies from the device whose directory this is
        /// too, a device of another account that writes the vault.
        #[arg(long)]
        also_reads: Vec<PathBuf>,
        /// Decline each changed KDF setting that waits for the user.
        #[arg(long)]
        decline_kdf: bool,
        /// Once a copy from another account is refused for KDF settings
        /// declined before, ask to be asked again.
        #[arg(long)]
        ask_kdf_again: bool,
    },
    /// Parse a `keys://pair/...` link through the seam and print what it
    /// holds (`link: device|person` and its fields), or `refused: <why>`.
    /// Exits 0 either way. Needs no vault and no password.
    PairLink {
        /// The link, as pasted or scanned.
        text: String,
    },
    /// Print what a name from an unverified source (an invite, a discovered
    /// device) is shown as. Needs no vault and no password.
    PairName {
        /// The name as its sender wrote it.
        name: String,
    },
    /// Print the id of the device stored in a directory, in hex: what a
    /// `sync-serve` flag naming another device takes in a file when that
    /// device's directory is on another machine. Needs no password.
    DeviceId {
        /// The device's directory.
        dir: PathBuf,
    },
}

// Flat verb dispatch: one match arm per CLI verb, growing linearly
// with the verb list. Splitting it would add indirection, not clarity.
/// Restore the default `SIGPIPE` disposition (`SIG_DFL`) on unix.
///
/// Rust sets `SIGPIPE` to `SIG_IGN` at startup, so writing to a closed
/// stdout (a reader that exits early — `head -1`, `grep -q`,
/// `awk '...; exit'`) surfaces as an `EPIPE` io error that `println!`
/// then panics on ("failed printing to stdout: Broken pipe"). keyhole's
/// machine-greppable output is consumed by exactly those early-exit
/// readers in the scenario scripts, so a default unix tool's behaviour —
/// die quietly on `SIGPIPE` — is what we want. Without this the panic
/// fails the pipeline under `set -o pipefail` and flakes CI on a race
/// that has nothing to do with the behaviour under test (the EPIPE class
/// the scenario-side grep hardening only partly addressed).
#[cfg(unix)]
#[allow(unsafe_code)] // single libc::signal call; justified below
fn restore_default_sigpipe() {
    // SAFETY: `signal(2)` with `SIG_DFL` is async-signal-safe and we call
    // it once at the very top of `main`, before any threads spawn or any
    // output is written.
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
    }
}

#[allow(clippy::too_many_lines)]
#[tokio::main]
async fn main() -> Result<()> {
    #[cfg(unix)]
    restore_default_sigpipe();

    let cli = Cli::parse();
    kdf::set_approved(cli.approve_kdf.as_deref())?;
    keys_ffi::set_kdf_ceiling(match cli.kdf_ceiling {
        CeilingArg::Standard => KdfCeilingProfile::Standard,
        CeilingArg::MemoryConstrained => KdfCeilingProfile::MemoryConstrained,
    });
    // The account and pairing verbs touch no vault, so they run before the
    // password is read.
    match &cli.command {
        Command::AccountCreate {
            dir,
            endpoint,
            author,
            without_backup_key,
        } => return account::create(dir, endpoint, author, *without_backup_key),
        Command::BackupSetup { dir, code_file } => return backup::setup(dir, code_file),
        Command::BackupKeyCheck { dir } => return backup::check(dir),
        Command::BackupWrite {
            dir,
            out,
            device_name,
            written_at,
            vaults,
            synced,
            shared_in,
        } => {
            let given = backup::VaultArgs {
                local: vaults,
                synced,
                shared_in,
            };
            return backup::write(dir, out, device_name, *written_at, &given).await;
        }
        Command::BackupForgeWriter {
            dir,
            out,
            device_name,
            vaults,
        } => return backup::forge_writer(dir, out, device_name, vaults),
        Command::BackupPadChain {
            dir,
            out,
            links,
            device_name,
            vaults,
        } => return backup::pad_chain(dir, out, *links, device_name, vaults),
        Command::BackupReplayChain {
            dir,
            code_file,
            out,
            device_name,
            vaults,
            after_set_up_again,
        } => {
            return backup::replay_chain(
                dir,
                code_file,
                out,
                device_name,
                vaults,
                *after_set_up_again,
            );
        }
        Command::BackupRestore {
            file,
            code_file,
            out_dir,
        } => return backup::restore(file, code_file, out_dir),
        Command::BackupChoose { code_file, files } => return backup::choose(code_file, files),
        Command::AccountDeviceKeygen { dir } => return account::device_keygen(dir),
        Command::AccountShow { dir, locked } => return account::show(dir, *locked),
        Command::AccountRecovery {
            code_file,
            dir,
            print_key,
        } => {
            return account::recovery(dir.as_deref(), code_file, *print_key);
        }
        Command::AccountEnrol {
            dir,
            device,
            endpoint,
            author,
            out,
        } => return account::enrol(dir, device, endpoint, author, out),
        Command::AccountOpenEnrolment {
            enrolment,
            identity,
        } => return account::open_enrolment(enrolment, identity),
        Command::PairKeygen => return pairing::keygen(),
        Command::PairSim {
            kind,
            typos,
            expire_before_typing,
            expire_then_poll,
            reroll_then_type_stale,
            impostor_guesses,
            relay,
            pin,
            type_pin,
            stall,
            slow_legs,
            tamper,
            attack,
            payload,
        } => {
            return pairing::simulate(&pairing::SimScript {
                kind: *kind,
                typos: *typos,
                expire_before_typing: *expire_before_typing,
                expire_then_poll: *expire_then_poll,
                reroll_then_type_stale: *reroll_then_type_stale,
                impostor_guesses: *impostor_guesses,
                relay: *relay,
                pin: *pin,
                type_pin: *type_pin,
                stall: *stall,
                slow_legs: *slow_legs,
                tamper: *tamper,
                attack: *attack,
                payload: payload.clone(),
            });
        }
        Command::PairNet {
            flow,
            typos,
            verify_from,
            attack,
            payload,
        } => {
            return pairing_net::run(&pairing_net::NetScript {
                flow: *flow,
                typos: *typos,
                verify_from: *verify_from,
                attack: *attack,
                payload: payload.clone(),
            })
            .await;
        }
        Command::AccountHeads { case } => return account_doc::run(*case).await,
        Command::AccountFleet { case } => return account_fleet::run(*case).await,
        Command::AccountVaultSecrets {
            case,
            vault_keyfile,
            member_keyfile,
            member_password,
        } => {
            let stores = account_vault_secrets::MemberStores {
                keyfile: member_keyfile,
                password: member_password,
            };
            let password = read_password(&cli.password_env)?;
            return account_vault_secrets::run(*case, vault_keyfile, password, &stores).await;
        }
        Command::AccountLastCopy { case } => return account_last_copy::run(*case).await,
        Command::AccountPeople { case } => return account_people::run(*case).await,
        Command::AccountFriends { case } => return account_friends::run(*case).await,
        Command::AccountFriendReverify { case } => {
            return account_friend_reverify::run(*case).await;
        }
        Command::AccountFleetCreate {
            dir,
            name,
            without_backup_key,
        } => {
            return account_pair::fleet_create(dir, name, *without_backup_key).await;
        }
        Command::DurableWrite {
            dir,
            stop_after,
            writes,
        } => {
            return durability::write(dir, *stop_after, *writes as usize).await;
        }
        Command::DurableCheck { dir, doc, hash } => {
            return durability::check(dir, doc.as_deref(), hash.as_deref()).await;
        }
        Command::FleetMissingContent { dir } => {
            return fleet_content::report(dir).await;
        }
        Command::AccountFleetWriteUnserved { dir, count } => {
            return account_pair::fleet_write_unserved(dir, *count).await;
        }
        Command::AccountFleetKeepReplacing {
            dir,
            peers,
            stop_file,
            count,
        } => {
            return account_pair::fleet_keep_replacing(dir, peers, stop_file, *count).await;
        }
        Command::AccountPairTrusted {
            dir,
            rendezvous,
            flipped,
        } => return account_pair::pair_trusted(dir, rendezvous, *flipped).await,
        Command::AccountPairNew {
            dir,
            rendezvous,
            name,
            flipped,
        } => return account_pair::pair_new(dir, rendezvous, name, *flipped).await,
        Command::AccountPairCheck {
            dir,
            rendezvous,
            finds,
            types,
        } => return account_pair::pair_check(dir, rendezvous, *finds, *types).await,
        Command::AccountFleetRead { dir, forget_kept } => {
            return account_pair::fleet_read(dir, *forget_kept).await;
        }
        Command::AccountRemovalSetup {
            room,
            shared_keyfile,
            thief,
            thief_tombstones,
        } => {
            let thief = thief.as_deref().map(|name| account_removal::Thief {
                name,
                tombstones: thief_tombstones,
            });
            return account_removal::setup(room, shared_keyfile, thief.as_ref()).await;
        }
        Command::AccountLostOrStolen {
            dir,
            keep,
            recovery_code,
            new_recovery_code,
            rendezvous,
            awaiting,
        } => {
            let options = account_removal::LostOptions {
                keep,
                recovery_code: recovery_code.as_deref(),
                new_recovery_code: new_recovery_code.as_deref(),
                rendezvous,
                awaiting,
            };
            return account_removal::lost_or_stolen(dir, &options).await;
        }
        Command::AccountRemove {
            dir,
            device,
            rendezvous,
            awaiting,
            leak,
            race_with,
            written_off,
        } => {
            let options = account_removal::RemoveOptions {
                rendezvous,
                awaiting,
                leak: *leak,
                race_with: race_with.as_deref(),
                written_off,
            };
            return account_removal::remove(dir, device, &options).await;
        }
        Command::AccountFollow {
            dir,
            rendezvous,
            serving,
            locked,
            written_off,
            yes,
            asks,
        } => {
            let options = account_removal::FollowOptions {
                rendezvous,
                serving,
                locked: *locked,
                written_off,
                yes: *yes,
                asks: *asks,
            };
            return account_removal::follow(dir, &options).await;
        }
        Command::AccountRemovedWatch {
            dir,
            rendezvous,
            serving,
            leaked,
        } => {
            return account_removal::removed_watch(dir, rendezvous, serving, *leaked).await;
        }
        Command::AccountRemovalUnlock { dir } => return account_removal::unlock(dir).await,
        Command::AccountRemovalRead { dir, forget_kept } => {
            return account_removal::read_back(dir, *forget_kept).await;
        }
        Command::PairLink { text } => {
            pairing_net::parse_link(text);
            return Ok(());
        }
        Command::PairName { name } => {
            pairing_net::sanitize_name(name);
            return Ok(());
        }
        Command::DeviceId { dir } => {
            println!(
                "{}",
                pairing::hex(&account_pair::device_keys(dir)?.device_id())
            );
            return Ok(());
        }
        _ => {}
    }
    let password = read_password(&cli.password_env)?;
    let clock_ms = cli.clock_ms;
    let uuid_seed = cli.uuid_seed;
    // `--keyfile` is global. `create` mints one at the path if absent (handled
    // in its own arm); every other (Session-opening) verb loads the bytes here
    // — tolerant of an as-yet-unminted path so the same flag works for both.
    let keyfile_path = cli.keyfile.clone();
    let keyfile: Option<Vec<u8>> = match keyfile_path.as_deref() {
        Some(p) if p.exists() => {
            Some(std::fs::read(p).with_context(|| format!("read keyfile {}", p.display()))?)
        }
        _ => None,
    };

    match cli.command {
        Command::SyncServe {
            dir,
            vault,
            peers,
            public_network,
            create,
            join,
            establish,
            lock_file,
            unsaved_while,
            stop_file,
            diagnostic_log,
            new_account,
            join_account,
            name,
            add_device,
            flipped,
            index_vault,
            fill_devices,
            fill_vaults,
            release,
            release_if_held,
            move_vault_unproven,
            exhaust_vault_epoch,
            fresh,
            sheet,
            dials,
            remove_device,
            remove_once,
            rekey,
            rekey_vault,
            put_back,
            leave_out,
            unjoined,
            hold_move,
            compare_new_code,
            typed_password_env,
            change_password,
            rekey_password,
            follow_password,
            pass_on_password,
            stop_changing,
            vouch_for,
            vouch_code,
            device_code,
            write_off,
            write_off_vault,
            write_off_filled,
            lost_or_stolen,
            keep,
            recovery_code,
            new_recovery_code,
            never_fetch_from,
            serve_window_secs,
            forget_account,
            switch_on,
            switch_off,
            switched_on,
            add_back,
            drop_records,
            unrecorded,
            also_reads,
            decline_kdf,
            ask_kdf_again,
        } => {
            let source = match (new_account, join_account, name, fresh) {
                (Some(name), ..) => sync_account::AccountSource::Create { name },
                (None, Some(rendezvous), Some(name), _) => {
                    sync_account::AccountSource::Join { rendezvous, name }
                }
                (None, None, _, Some(name)) => sync_account::AccountSource::Fresh { name },
                _ => sync_account::AccountSource::Stored,
            };
            let doc = match (create, join) {
                (Some(ticket), _) => sync_serve::DocSource::Create(ticket),
                (None, Some(ticket)) => sync_serve::DocSource::Join(ticket),
                (None, None) if switched_on => sync_serve::DocSource::SwitchedOn,
                (None, None) => sync_serve::DocSource::Stored { establish },
            };
            let network = match (public_network, peers) {
                (true, _) => sync_serve::Network::Public,
                (false, Some(peers)) => sync_serve::Network::Loopback { peers },
                (false, None) => unreachable!("clap requires --peers without --public-network"),
            };
            sync_serve::run(sync_serve::Serve {
                device: dir,
                vault,
                network,
                doc,
                account: sync_account::AccountSetup {
                    source,
                    add_device,
                    flipped,
                    sheet: sheet.map(|rendezvous| sync_account::Sheet { rendezvous, dials }),
                },
                lock_file,
                unsaved_while,
                stop_file,
                diagnostic_log,
                password,
                keyfile,
                keyfile_path: keyfile_path.clone(),
                index_vault,
                fill_devices,
                fill_vaults,
                release: match (release, release_if_held) {
                    (true, _) => Some(sync_serve::Release::Here),
                    (_, true) => Some(sync_serve::Release::IfHeldElsewhere),
                    _ => None,
                },
                move_vault_unproven: match (move_vault_unproven, exhaust_vault_epoch) {
                    (true, _) => Some(sync_serve::UnprovenEpoch::Next),
                    (_, true) => Some(sync_serve::UnprovenEpoch::Highest),
                    _ => None,
                },
                remove_device: remove_device.map(|device| sync_serve::RemoveDevice {
                    device,
                    once: remove_once,
                    rekey,
                    leave_out: leave_out.clone(),
                    write_off,
                    write_off_vault,
                    write_off_filled,
                }),
                lost_or_stolen: lost_or_stolen.then_some(sync_succession::LostOrStolenArgs {
                    keep,
                    recovery_code,
                    new_recovery_code,
                    rekey,
                    leave_out: leave_out.clone(),
                }),
                rekey_vault: (rekey_vault || put_back).then_some(sync_succession::RekeyVaultArgs {
                    leave_out,
                    put_back,
                }),
                unjoined,
                hold_move,
                compare_new_code,
                vouch: vouch_for.zip(vouch_code),
                typed_password: typed_password_env
                    .map(|var| read_password(&var))
                    .transpose()?,
                changing: sync_password::PasswordArgs {
                    change_to: change_password.map(|var| read_password(&var)).transpose()?,
                    follow: follow_password,
                    pass_on: pass_on_password,
                    stop: stop_changing,
                },
                rekey_password: rekey_password.map(|var| read_password(&var)).transpose()?,
                show_device_code: device_code,
                never_fetch_from,
                previous_doc_window: serve_window_secs.map(std::time::Duration::from_secs),
                forget_account,
                switch_on,
                switch_off,
                add_back,
                drop_records,
                recording: if unrecorded {
                    sync_serve::Recording::Lose
                } else {
                    sync_serve::Recording::Keep
                },
                also_reads,
                decline_kdf,
                ask_kdf_again,
            })
            .await?;
        }
        Command::Create { vault } => {
            create_vault(
                &vault,
                &password,
                clock_ms,
                uuid_seed,
                keyfile_path.as_deref(),
            )
            .await?;
        }
        Command::CreateEntry {
            vault,
            title,
            username,
            entry_password,
            group,
            expires_at,
        } => {
            let session =
                Session::open(&vault, &password, clock_ms, uuid_seed, keyfile.clone()).await?;
            session.create_entry(title, username, entry_password, group, expires_at)?;
            session.finish().await?;
        }
        Command::CreateEntryWithAttachments {
            vault,
            title,
            username,
            entry_password,
            group,
            expires_at,
            put,
        } => {
            let attachments = AttachmentEdits {
                put: parse_put_specs(&put)?,
                remove: Vec::new(),
            };
            let session =
                Session::open(&vault, &password, clock_ms, uuid_seed, keyfile.clone()).await?;
            session.create_entry_with_attachments(
                title,
                username,
                entry_password,
                group,
                expires_at,
                attachments,
            )?;
            session.finish().await?;
        }
        Command::UpdateEntry {
            vault,
            uuid,
            title,
            username,
            entry_password,
            url,
            notes,
            sidecar_create,
            sidecar_at_key_request,
        } => {
            anyhow::ensure!(
                title.is_some()
                    || username.is_some()
                    || entry_password.is_some()
                    || url.is_some()
                    || notes.is_some(),
                "nothing to update — pass at least one of --title/--username/--entry-password/--url/--notes"
            );
            let update = EngineEntryUpdate {
                title,
                username,
                url,
                notes,
                password: entry_password,
                icon: None,
                expires_at: None,
            };
            let session =
                Session::open(&vault, &password, clock_ms, uuid_seed, keyfile.clone()).await?;
            if let (Some(title), Some(nth)) = (sidecar_create, sidecar_at_key_request) {
                let vault = vault.clone();
                adapters::on_key_request(nth, move || sidecar_create_entry(&vault, title));
            }
            session.update_entry(&uuid, update)?;
            session.finish().await?;
        }
        Command::SaveEntry {
            vault,
            uuid,
            username,
            set_protected,
            set_plain,
            expires_at,
            no_expiry,
            icon,
            remove_custom_icon,
            no_save,
            notes,
            peer_arrives,
            save_anyway,
        } => {
            let field = match (set_protected, set_plain) {
                (Some(kv), _) => Some((kv, true)),
                (None, Some(kv)) => Some((kv, false)),
                (None, None) => None,
            }
            .map(|(kv, protected)| {
                kv.split_once('=')
                    .map(|(k, v)| NewCustomField {
                        name: k.to_owned(),
                        value: v.to_owned(),
                        protected,
                    })
                    .context("--set-protected / --set-plain take NAME=VALUE")
            })
            .transpose()?;
            let session =
                Session::open(&vault, &password, clock_ms, uuid_seed, keyfile.clone()).await?;
            let edits = EditorEdits {
                username,
                notes,
                field,
                expires_at: if no_expiry {
                    Some(None)
                } else {
                    expires_at.map(Some)
                },
                icon: if remove_custom_icon {
                    Some(IconEdit::RemoveCustom)
                } else {
                    icon.map(IconEdit::BuiltIn)
                },
            };
            let peer = peer_arrives.map(|peer| (peer, password.clone()));
            // A refused save still leaves the peer's merge to write back,
            // as a client would keep it: finish, then report the refusal.
            let saved = session.save_entry(&uuid, edits, peer, save_anyway).await;
            if !no_save {
                session.finish().await?;
            }
            saved?;
        }
        Command::SaveEntryWithAttachments {
            vault,
            uuid,
            username,
            notes,
            put,
            remove,
            no_save,
            peer_arrives,
            save_anyway,
        } => {
            let edits = EditorEdits {
                username,
                notes,
                field: None,
                expires_at: None,
                icon: None,
            };
            let attachments = AttachmentEdits {
                put: parse_put_specs(&put)?,
                remove,
            };
            let session =
                Session::open(&vault, &password, clock_ms, uuid_seed, keyfile.clone()).await?;
            let peer = peer_arrives.map(|peer| (peer, password.clone()));
            // A refused save still leaves the peer's merge to write back,
            // as a client would keep it: finish, then report the refusal.
            let saved = session
                .save_entry_with_attachments(&uuid, edits, attachments, peer, save_anyway)
                .await;
            if !no_save {
                session.finish().await?;
            }
            saved?;
        }
        Command::EntryRevision { vault, uuid } => {
            let session =
                Session::open(&vault, &password, clock_ms, uuid_seed, keyfile.clone()).await?;
            println!("{}", pairing::hex(&session.entry_revision(&uuid)?));
            session.finish().await?;
        }
        Command::EnsureBin { vault } => {
            let session =
                Session::open(&vault, &password, clock_ms, uuid_seed, keyfile.clone()).await?;
            session.ensure_bin()?;
            session.finish().await?;
        }
        Command::SetBin {
            vault,
            state,
            delete_bin_contents,
            group,
        } => {
            anyhow::ensure!(
                !(state == "on" && delete_bin_contents),
                "--delete-bin-contents only applies with `off`"
            );
            anyhow::ensure!(
                state == "on" || group.is_none(),
                "--group only applies with `on`"
            );
            let session =
                Session::open(&vault, &password, clock_ms, uuid_seed, keyfile.clone()).await?;
            session.set_bin(state == "on", delete_bin_contents, group)?;
            session.finish().await?;
        }
        Command::EmptyBin { vault } => {
            let session =
                Session::open(&vault, &password, clock_ms, uuid_seed, keyfile.clone()).await?;
            session.empty_bin()?;
            session.finish().await?;
        }
        Command::Purge { vault } => {
            // Teardown, not a Session op: purge is path-based (no engine
            // opened), so it deliberately skips Session's ingest/reconcile
            // dance — we're erasing the mirror, not reading it.
            purge_vault(&vault)?;
        }
        Command::Rebuild { vault } => {
            // Recovery, not a Session op: rebuild is path-based (it drives
            // the engine-owned build + swap), re-gating on the
            // password via the KDBX unlock, so it skips Session's own
            // ingest/reconcile dance.
            rebuild_vault(&vault, &password, keyfile.clone()).await?;
        }
        Command::Inspect { vault } => {
            let session =
                Session::open(&vault, &password, clock_ms, uuid_seed, keyfile.clone()).await?;
            session.inspect()?;
            session.finish().await?;
        }
        Command::LiveCount { vault } => {
            let session =
                Session::open(&vault, &password, clock_ms, uuid_seed, keyfile.clone()).await?;
            session.live_count()?;
            session.finish().await?;
        }
        Command::List { vault, group } => {
            let session =
                Session::open(&vault, &password, clock_ms, uuid_seed, keyfile.clone()).await?;
            session.list(group)?;
            session.finish().await?;
        }
        Command::Search { vault, query, bin } => {
            let session =
                Session::open(&vault, &password, clock_ms, uuid_seed, keyfile.clone()).await?;
            session.search(&query, &bin)?;
            session.finish().await?;
        }
        Command::Service { vault, identifier } => {
            let session =
                Session::open(&vault, &password, clock_ms, uuid_seed, keyfile.clone()).await?;
            session.service(&identifier)?;
            session.finish().await?;
        }
        Command::Origin { identifier } => {
            println!(
                "{}",
                keys_ffi::url_origin(&identifier).unwrap_or_else(|| "(none)".to_owned())
            );
        }
        Command::Recycle {
            vault,
            uuid,
            expect_bin,
            no_save,
        } => {
            let session =
                Session::open(&vault, &password, clock_ms, uuid_seed, keyfile.clone()).await?;
            session.recycle(&uuid, permanent_delete(expect_bin), !no_save)?;
            if !no_save {
                session.finish().await?;
            }
        }
        Command::PersistenceState { vault } => {
            let session =
                Session::open(&vault, &password, clock_ms, uuid_seed, keyfile.clone()).await?;
            session.persistence_state()?;
        }
        Command::FacetCapture { vault } => {
            let session =
                Session::open(&vault, &password, clock_ms, uuid_seed, keyfile.clone()).await?;
            match session.engine.ensure_facets_captured() {
                Ok(()) => println!("facets=captured"),
                Err(keys_ffi::EngineError::MirrorNeedsRebuild) => {
                    println!("facets=needs-rebuild");
                }
                Err(e) => anyhow::bail!("ensure_facets_captured: {e:?}"),
            }
        }
        Command::ForgetFacetCapture { vault } => {
            let session =
                Session::open(&vault, &password, clock_ms, uuid_seed, keyfile.clone()).await?;
            session
                .engine
                .forget_facet_capture()
                .map_err(|e| anyhow::anyhow!("forget_facet_capture: {e:?}"))?;
            println!("facets forgotten");
        }
        Command::Flush { vault } => {
            let session =
                Session::open(&vault, &password, clock_ms, uuid_seed, keyfile.clone()).await?;
            session.flush().await?;
        }
        Command::SaveOwed(args) => {
            let session = Session::open(
                args.vault(),
                &password,
                clock_ms,
                uuid_seed,
                keyfile.clone(),
            )
            .await?;
            save_owed::run(session, args, false).await?;
        }
        Command::Lock(args) => {
            let session = Session::open(
                args.vault(),
                &password,
                clock_ms,
                uuid_seed,
                keyfile.clone(),
            )
            .await?;
            save_owed::run(session, args, true).await?;
        }
        Command::Reingest { vault } => {
            let session =
                Session::open(&vault, &password, clock_ms, uuid_seed, keyfile.clone()).await?;
            session.reingest().await?;
            session.finish().await?;
        }
        Command::IngestPeer {
            vault,
            peer_kdbx,
            owner,
            peer_password_env,
        } => {
            let peer_password = peer_password_env
                .as_deref()
                .map(read_password)
                .transpose()?;
            let session =
                Session::open(&vault, &password, clock_ms, uuid_seed, keyfile.clone()).await?;
            session
                .ingest_peer(
                    owner,
                    &peer_kdbx,
                    peer_password.unwrap_or_else(|| password.clone()),
                )
                .await?;
            session.finish().await?;
        }
        Command::AdoptPeerKdf {
            vault,
            peer_kdbx,
            owner,
        } => {
            let approved = kdf::approved().context("adopt-peer-kdf needs --approve-kdf")?;
            let session =
                Session::open(&vault, &password, clock_ms, uuid_seed, keyfile.clone()).await?;
            session.adopt_peer_kdf(owner, &peer_kdbx, approved).await?;
            session.finish().await?;
        }
        Command::Kdf {
            vault,
            recorded,
            against,
        } => kdf::print(&vault, recorded, against.as_deref())?,
        Command::Envelope { vault } => kdf::envelope(&vault)?,
        Command::DumpXml { vault, pool } => {
            kdf::dump_xml(&vault, &password, keyfile.as_deref(), pool)?;
        }
        Command::Rewrap {
            vault,
            template,
            out,
            template_password_env,
        } => {
            let template_password = read_password(&template_password_env)?;
            kdf::rewrap(&vault, &template, &out, &password, &template_password)?;
        }
        Command::SetKdf {
            vault,
            kdf,
            argon2_memory_mib,
            argon2_iterations,
            aes_rounds,
        } => kdf::set_kdf(
            &vault,
            &password,
            keyfile.as_deref(),
            kdf.as_deref(),
            argon2_memory_mib,
            argon2_iterations,
            aes_rounds,
        )?,
        Command::ListConflicts { vault } => {
            let session =
                Session::open(&vault, &password, clock_ms, uuid_seed, keyfile.clone()).await?;
            session.list_conflicts()?;
            session.finish().await?;
        }
        Command::ShowConflict {
            vault,
            entry,
            fields,
        } => {
            let session =
                Session::open(&vault, &password, clock_ms, uuid_seed, keyfile.clone()).await?;
            session.show_conflict(entry, fields).await?;
            session.finish().await?;
        }
        Command::ConflictOwners { vault, entry } => {
            let session =
                Session::open(&vault, &password, clock_ms, uuid_seed, keyfile.clone()).await?;
            session.conflict_owners(entry)?;
            session.finish().await?;
        }
        Command::AddCustomIcon { vault, entry, data } => {
            let session =
                Session::open(&vault, &password, clock_ms, uuid_seed, keyfile.clone()).await?;
            session.add_custom_icon(entry, data)?;
            session.finish().await?;
        }
        Command::CustomIconBytes { vault, icon } => {
            let session =
                Session::open(&vault, &password, clock_ms, uuid_seed, keyfile.clone()).await?;
            session.custom_icon_bytes(icon)?;
            session.finish().await?;
        }
        Command::SetField {
            vault,
            entry,
            name,
            value,
            protected,
        } => {
            let session =
                Session::open(&vault, &password, clock_ms, uuid_seed, keyfile.clone()).await?;
            session.set_field(entry, &name, value, protected)?;
            session.finish().await?;
        }
        Command::SetTags { vault, entry, tags } => {
            let session =
                Session::open(&vault, &password, clock_ms, uuid_seed, keyfile.clone()).await?;
            session.set_tags(entry, &tags)?;
            session.finish().await?;
        }
        Command::Fields { vault, entry } => {
            let session =
                Session::open(&vault, &password, clock_ms, uuid_seed, keyfile.clone()).await?;
            session.fields(&entry)?;
            session.finish().await?;
        }
        Command::Tags { vault, entry } => {
            let session =
                Session::open(&vault, &password, clock_ms, uuid_seed, keyfile.clone()).await?;
            session.tags(entry)?;
            session.finish().await?;
        }
        Command::Totp {
            vault,
            entry,
            field,
        } => {
            let session =
                Session::open(&vault, &password, clock_ms, uuid_seed, keyfile.clone()).await?;
            session.totp(&entry, &field, clock_ms)?;
            session.finish().await?;
        }
        Command::Recycled { vault, entry } => {
            let session =
                Session::open(&vault, &password, clock_ms, uuid_seed, keyfile.clone()).await?;
            session.recycled(&entry)?;
            session.finish().await?;
        }
        Command::HasTotp { vault, entry } => {
            let session =
                Session::open(&vault, &password, clock_ms, uuid_seed, keyfile.clone()).await?;
            session.has_totp(&entry)?;
            session.finish().await?;
        }
        Command::RecycledEntries { vault } => {
            let session =
                Session::open(&vault, &password, clock_ms, uuid_seed, keyfile.clone()).await?;
            session.recycled_entries()?;
            session.finish().await?;
        }
        Command::Times { vault, entry } => {
            let session =
                Session::open(&vault, &password, clock_ms, uuid_seed, keyfile.clone()).await?;
            session.times(&entry)?;
            session.finish().await?;
        }
        Command::History {
            vault,
            entry,
            tags,
            ids,
            fields,
        } => {
            let session =
                Session::open(&vault, &password, clock_ms, uuid_seed, keyfile.clone()).await?;
            if fields {
                session.history_fields(entry)?;
            } else {
                session.history(entry, tags, ids)?;
            }
            session.finish().await?;
        }
        Command::DeleteHistory {
            vault,
            entry,
            version,
        } => {
            let session =
                Session::open(&vault, &password, clock_ms, uuid_seed, keyfile.clone()).await?;
            session.delete_history(entry, version)?;
            session.finish().await?;
        }
        Command::RestoreHistory {
            vault,
            entry,
            version,
        } => {
            let session =
                Session::open(&vault, &password, clock_ms, uuid_seed, keyfile.clone()).await?;
            session.restore_history(entry, version)?;
            session.finish().await?;
        }
        Command::SetHistoryMax { vault, items } => {
            let session =
                Session::open(&vault, &password, clock_ms, uuid_seed, keyfile.clone()).await?;
            session.set_history_max(items)?;
            session.finish().await?;
        }
        Command::MarkTestVault { vault, unmark } => {
            keys_ffi::mark_test_vault_file(
                vault.to_string_lossy().into_owned(),
                password.clone(),
                keyfile.clone(),
                !unmark,
                None,
                kdf::approved(),
            )
            .await
            .map_err(|e| anyhow::anyhow!("mark_test_vault_file: {e:?}"))?;
            println!(
                "test-vault marker {} in {}",
                if unmark { "absent" } else { "present" },
                vault.display()
            );
        }
        Command::IsTestVault { vault } => {
            let session =
                Session::open(&vault, &password, clock_ms, uuid_seed, keyfile.clone()).await?;
            println!("{}", session.is_test_vault()?);
            session.finish().await?;
        }
        Command::ForgeKdf {
            vault,
            out,
            argon2_memory_mib,
            argon2_iterations,
            aes_rounds,
        } => {
            forge_kdf(
                &vault,
                &out,
                argon2_memory_mib,
                argon2_iterations,
                aes_rounds,
            )?;
        }
        Command::ForgeTree {
            vault,
            out,
            bin_at_root,
            root_uuid_on,
            repeat_names_on,
        } => forge_tree(
            &vault,
            &out,
            &password,
            clock_ms,
            &TreeDamage {
                bin_at_root,
                root_uuid_on: root_uuid_on.as_deref(),
                repeat_names_on: repeat_names_on.as_deref(),
            },
        )?,
        Command::Digest { vault } => {
            let session =
                Session::open(&vault, &password, clock_ms, uuid_seed, keyfile.clone()).await?;
            session.digest()?;
            session.finish().await?;
        }
        Command::CreateGroup {
            vault,
            name,
            parent,
        } => {
            let session =
                Session::open(&vault, &password, clock_ms, uuid_seed, keyfile.clone()).await?;
            session.create_group(name, parent)?;
            session.finish().await?;
        }
        Command::RenameGroup { vault, uuid, name } => {
            let session =
                Session::open(&vault, &password, clock_ms, uuid_seed, keyfile.clone()).await?;
            session.rename_group(&uuid, &name)?;
            session.finish().await?;
        }
        Command::MoveGroup { vault, uuid, to } => {
            let session =
                Session::open(&vault, &password, clock_ms, uuid_seed, keyfile.clone()).await?;
            session.move_group(&uuid, &to)?;
            session.finish().await?;
        }
        Command::DeleteGroup { vault, uuid } => {
            let session =
                Session::open(&vault, &password, clock_ms, uuid_seed, keyfile.clone()).await?;
            session.delete_group(&uuid)?;
            session.finish().await?;
        }
        Command::DiscardGroup {
            vault,
            uuid,
            plan,
            expect_bin,
        } => {
            let session =
                Session::open(&vault, &password, clock_ms, uuid_seed, keyfile.clone()).await?;
            session.discard_group(&uuid, plan, permanent_delete(expect_bin))?;
            session.finish().await?;
        }
        Command::ReorderGroup {
            vault,
            uuid,
            position,
        } => {
            let session =
                Session::open(&vault, &password, clock_ms, uuid_seed, keyfile.clone()).await?;
            session.reorder_group(&uuid, position)?;
            session.finish().await?;
        }
        Command::RecycleGroup { vault, uuid } => {
            let session =
                Session::open(&vault, &password, clock_ms, uuid_seed, keyfile.clone()).await?;
            session.recycle_group(&uuid)?;
            session.finish().await?;
        }
        Command::RestoreGroup { vault, uuid, to } => {
            let session =
                Session::open(&vault, &password, clock_ms, uuid_seed, keyfile.clone()).await?;
            session.restore_group(&uuid, to)?;
            session.finish().await?;
        }
        Command::ChildGroups { vault, parent } => {
            let session =
                Session::open(&vault, &password, clock_ms, uuid_seed, keyfile.clone()).await?;
            session.child_groups(parent)?;
            session.finish().await?;
        }
        Command::ListGroups { vault } => {
            let session =
                Session::open(&vault, &password, clock_ms, uuid_seed, keyfile.clone()).await?;
            session.list_groups()?;
            session.finish().await?;
        }
        Command::GroupsInSubtree { vault, uuid } => {
            let session =
                Session::open(&vault, &password, clock_ms, uuid_seed, keyfile.clone()).await?;
            session.groups_in_subtree(&uuid)?;
            session.finish().await?;
        }
        Command::EntriesInSubtree { vault, uuid } => {
            let session =
                Session::open(&vault, &password, clock_ms, uuid_seed, keyfile.clone()).await?;
            session.entries_in_subtree(&uuid)?;
            session.finish().await?;
        }
        Command::MoveEntry { vault, uuid, to } => {
            let session =
                Session::open(&vault, &password, clock_ms, uuid_seed, keyfile.clone()).await?;
            session.move_entry(&uuid, &to)?;
            session.finish().await?;
        }
        Command::MoveEntryToVault {
            vault,
            uuid,
            target,
            to,
            copy,
        } => {
            let source =
                Session::open(&vault, &password, clock_ms, uuid_seed, keyfile.clone()).await?;
            let target =
                Session::open(&target, &password, clock_ms, uuid_seed, keyfile.clone()).await?;
            source.move_entry_to_vault(&uuid, &target, to, copy).await?;
        }
        Command::Restore { vault, uuid } => {
            let session =
                Session::open(&vault, &password, clock_ms, uuid_seed, keyfile.clone()).await?;
            session.restore(&uuid)?;
            session.finish().await?;
        }
        Command::DeleteEntry { vault, uuid } => {
            let session =
                Session::open(&vault, &password, clock_ms, uuid_seed, keyfile.clone()).await?;
            session.delete_entry(&uuid)?;
            session.finish().await?;
        }
        Command::SetAttachment {
            vault,
            uuid,
            name,
            text,
            file,
        } => {
            let bytes = match (text, file) {
                (Some(text), None) => text.into_bytes(),
                (None, Some(file)) => {
                    std::fs::read(&file).with_context(|| format!("read {}", file.display()))?
                }
                _ => unreachable!("clap requires exactly one of --text and --file"),
            };
            let session =
                Session::open(&vault, &password, clock_ms, uuid_seed, keyfile.clone()).await?;
            session.set_attachment(&uuid, &name, bytes)?;
            session.finish().await?;
        }
        Command::LargestAttachments { vault, limit } => {
            let session =
                Session::open(&vault, &password, clock_ms, uuid_seed, keyfile.clone()).await?;
            session.largest_attachments(limit)?;
        }
        Command::CatAttachment { vault, uuid, name } => {
            let session =
                Session::open(&vault, &password, clock_ms, uuid_seed, keyfile.clone()).await?;
            session.cat_attachment(uuid, name)?;
            session.finish().await?;
        }
        Command::RemoveAttachment { vault, uuid, name } => {
            let session =
                Session::open(&vault, &password, clock_ms, uuid_seed, keyfile.clone()).await?;
            session.remove_attachment(&uuid, &name)?;
            session.finish().await?;
        }
        Command::Resolve {
            vault,
            entry,
            choose,
            field,
            while_open_create,
            while_open_notes,
            while_open_ingest,
        } => {
            let side = parse_side(&choose)?;
            let overrides = field
                .iter()
                .map(|spec| {
                    let (key, side_str) = spec
                        .split_once('=')
                        .ok_or_else(|| anyhow::anyhow!("--field wants KEY=SIDE, got {spec:?}"))?;
                    Ok((key.to_owned(), parse_side(side_str)?))
                })
                .collect::<Result<Vec<(String, ConflictSideFfi)>>>()?;
            let session =
                Session::open(&vault, &password, clock_ms, uuid_seed, keyfile.clone()).await?;
            let while_open = WhileResolverOpen {
                create: while_open_create,
                notes: while_open_notes,
                ingest: while_open_ingest,
            };
            let resolved = session.resolve(entry, side, &overrides, while_open).await;
            // Saved even when the resolution is refused, as a client's flush
            // would: anything else that landed meanwhile is still owed.
            let finished = session.finish().await;
            resolved?;
            finished?;
        }
        Command::Rekey {
            vault,
            new_password_env,
            new_keyfile,
            edit,
            die_at,
            die_once_written,
        } => {
            // The new master password is sensitive, so it rides an env
            // var (like the current one) rather than argv.
            let new_password = read_password(&new_password_env)?;
            // The rotation-target keyfile, if any — minted at its path if it
            // doesn't exist yet (keyhole stands in for a client minting one).
            // Omitted → rotate to a password-only vault (drop the keyfile).
            let new_keyfile = match new_keyfile.as_deref() {
                Some(p) => Some(ensure_keyfile(p)?),
                None => None,
            };
            let session =
                Session::open(&vault, &password, clock_ms, uuid_seed, keyfile.clone()).await?;
            if let Some(title) = edit {
                create_entry_in(
                    &session.engine,
                    title,
                    String::new(),
                    String::new(),
                    None,
                    None,
                )?;
            }
            // No destructor runs, so nothing is flushed or closed on the way out.
            if let Some(nth) = die_at {
                adapters::on_key_request(nth, || std::process::abort());
            }
            if die_once_written {
                keys_ffi::once_written(|| std::process::abort());
            }
            session.rekey(new_password, new_keyfile).await?;
            adapters::disarm();
            session.finish().await?;
        }
        Command::SyncAfterKeyChange {
            vault,
            previous_password_env,
            previous_keyfile,
            keep,
        } => {
            let previous_password = read_password(&previous_password_env)?;
            let previous_keyfile = previous_keyfile
                .map(|p| std::fs::read(&p).with_context(|| format!("read keyfile {}", p.display())))
                .transpose()?;
            let session =
                Session::open_mirror(&vault, &password, clock_ms, uuid_seed, keyfile.clone())
                    .await?;
            session
                .sync_after_key_change(previous_password, previous_keyfile, keep)
                .await?;
        }
        Command::SaveAs {
            vault,
            new_path,
            copy,
        } => {
            save_as(&vault, &new_path, password, keyfile, !copy).await?;
        }
        Command::RootUuid { vault } => {
            let session =
                Session::open(&vault, &password, clock_ms, uuid_seed, keyfile.clone()).await?;
            println!("{}", session.root_uuid()?);
            session.finish().await?;
        }
        Command::VerifyIdentity { picked, expect } => {
            verify_identity(&picked, &expect, &password, keyfile.clone())?;
        }
        Command::AccountCreate { .. }
        | Command::BackupSetup { .. }
        | Command::BackupKeyCheck { .. }
        | Command::BackupWrite { .. }
        | Command::BackupForgeWriter { .. }
        | Command::BackupPadChain { .. }
        | Command::BackupReplayChain { .. }
        | Command::BackupRestore { .. }
        | Command::BackupChoose { .. }
        | Command::AccountDeviceKeygen { .. }
        | Command::AccountShow { .. }
        | Command::AccountRecovery { .. }
        | Command::AccountEnrol { .. }
        | Command::AccountOpenEnrolment { .. }
        | Command::PairKeygen
        | Command::PairSim { .. }
        | Command::PairNet { .. }
        | Command::AccountHeads { .. }
        | Command::AccountFleet { .. }
        | Command::AccountVaultSecrets { .. }
        | Command::AccountLastCopy { .. }
        | Command::AccountPeople { .. }
        | Command::AccountFriends { .. }
        | Command::AccountFriendReverify { .. }
        | Command::AccountFleetCreate { .. }
        | Command::DurableWrite { .. }
        | Command::DurableCheck { .. }
        | Command::FleetMissingContent { .. }
        | Command::AccountFleetWriteUnserved { .. }
        | Command::AccountFleetKeepReplacing { .. }
        | Command::AccountPairTrusted { .. }
        | Command::AccountPairNew { .. }
        | Command::AccountPairCheck { .. }
        | Command::AccountFleetRead { .. }
        | Command::AccountRemovalSetup { .. }
        | Command::AccountLostOrStolen { .. }
        | Command::AccountRemove { .. }
        | Command::AccountFollow { .. }
        | Command::AccountRemovedWatch { .. }
        | Command::AccountRemovalUnlock { .. }
        | Command::AccountRemovalRead { .. }
        | Command::PairLink { .. }
        | Command::PairName { .. }
        | Command::DeviceId { .. } => {
            unreachable!("dispatched before the password read")
        }
    }
    Ok(())
}

/// What a `save-entry` changes in the state an editor read.
#[allow(clippy::option_option)] // The three cases `EntryUpdate` takes.
struct EditorEdits {
    username: Option<String>,
    notes: Option<String>,
    field: Option<NewCustomField>,
    /// `Some(None)` switches it off.
    expires_at: Option<Option<i64>>,
    icon: Option<IconEdit>,
}

/// What a `save-entry` does to the entry's icon.
enum IconEdit {
    BuiltIn(u32),
    RemoveCustom,
}

/// The icon an editor saves `e` with, once `edit` is made.
fn icon_to_save(e: &EntryFull, edit: Option<&IconEdit>) -> IconRef {
    match edit {
        Some(IconEdit::BuiltIn(index)) => IconRef::Builtin { index: *index },
        Some(IconEdit::RemoveCustom) => IconRef::Builtin {
            index: e.builtin_icon,
        },
        None => e.icon.clone(),
    }
}

/// An opened vault: the engine over the vault's *persistent* mirror
/// (`<vault>.mirror/`). The mirror outlives the process — that is what
/// carries held-conflict state between invocations. keyhole only ever
/// drives throwaway test vaults, so the mirror is cleaned up by the
/// scenario's temp-dir teardown, not by us.
pub(crate) struct Session {
    pub(crate) engine: Arc<Engine>,
    /// Kept so mutating verbs can `save_to_kdbx` back to the source.
    vault_path: PathBuf,
    password: String,
    /// The vault's keyfile bytes, if it is keyfile-keyed. Threaded into every
    /// open / save / rekey so a keyfile-keyed vault stays openable and is never
    /// silently re-saved as password-only. `None` for a plain password vault.
    keyfile: Option<Vec<u8>>,
}

/// Say on stderr what a self-healing open repaired; scenarios grep these
/// markers. The two reasons are printed distinctly because they are distinct
/// facts: one is a mirror key that no longer opens the sidecar, the other a
/// session key that no longer opens what the sidecar sealed.
fn note_self_heal(outcome: &SelfHealingOpen) {
    match outcome.rebuilt {
        Some(SidecarRebuildReason::StaleDbKey) => {
            eprintln!("note: self-heal: rebuilt mirror from kdbx (stale sidecar db key)");
        }
        Some(SidecarRebuildReason::RotatedSessionKey) => {
            eprintln!("note: self-heal: rebuilt mirror from kdbx (rotated session key)");
        }
        None => {}
    }
    match outcome.lost_conflicts {
        LostConflicts::NothingLost => {}
        LostConflicts::Lost { entries } => {
            eprintln!("note: self-heal: unresolved conflicts lost: {entries}");
        }
        LostConflicts::MayHaveBeenLost => {
            eprintln!("note: self-heal: unresolved conflicts may have been lost");
        }
    }
}

impl Session {
    /// Open the engine over the vault's persistent mirror, then bring
    /// the mirror current the way a real client does on unlock:
    ///
    /// - no recorded signature, nothing owed → fresh mirror →
    ///   `ingest_from_kdbx` (an unsigned mirror that owes a write is
    ///   reconciled instead — never ingested over);
    /// - signature matches the on-disk `(mtime_ms, size)` → mirror is
    ///   current → skip ingest (held conflicts and all other mirror
    ///   state carry over untouched);
    /// - signature differs → the KDBX changed under us →
    ///   `reconcile_with_disk_park_conflicts` (the disk-watcher path:
    ///   merges, parks divergences, never blocks).
    pub(crate) async fn open(
        vault: &Path,
        password: &str,
        clock_ms: Option<i64>,
        uuid_seed: Option<u64>,
        keyfile: Option<Vec<u8>>,
    ) -> Result<Self> {
        let session = Self::open_mirror(vault, password, clock_ms, uuid_seed, keyfile).await?;

        // Scenario hook: open over the mirror as it stands, skipping the
        // open-time sync — the state of a client whose engine was already
        // open when the file changed under it (before its watcher fires).
        // Lets a scenario drive a save / re-key at a file the mirror never
        // reconciled with.
        if std::env::var(SKIP_OPEN_SYNC_ENV).is_ok_and(|v| v == SKIP_OPEN_SYNC_ON) {
            eprintln!("note: open-time sync skipped ({SKIP_OPEN_SYNC_ENV})");
            return Ok(session);
        }

        adapters::arm_file_landing(vault);
        session.sync_on_open().await?;
        Ok(session)
    }

    /// Open the vault's mirror as it stands, without reading the file.
    pub(crate) async fn open_mirror(
        vault: &Path,
        password: &str,
        clock_ms: Option<i64>,
        uuid_seed: Option<u64>,
        keyfile: Option<Vec<u8>>,
    ) -> Result<Self> {
        anyhow::ensure!(vault.exists(), "vault not found: {}", vault.display());

        let mirror_dir = mirror_dir_for(vault);
        std::fs::create_dir_all(&mirror_dir)
            .with_context(|| format!("create mirror dir {}", mirror_dir.display()))?;
        let mirror_db = mirror_db_for(vault);

        // `--at` pins the engine clock and `--uuid-seed` pins entity ids,
        // so the LWW stamps and ids a mutation writes are deterministic;
        // without them we use the system clock + random v4 (production
        // behaviour). The mirror path / key / protector wiring is
        // identical across all three. `--uuid-seed` needs a pinned clock
        // to be meaningfully reproducible, so it requires `--at`.
        let db_path = mirror_db.to_string_lossy().into_owned();
        let engine = match (clock_ms, uuid_seed) {
            (Some(ms), Some(seed)) => Engine::open_deterministic(
                db_path,
                Arc::new(FixedDbKey),
                Arc::new(FixedProtector),
                ms,
                seed,
            )
            .map_err(|e| anyhow::anyhow!("engine open: {e:?}"))?,
            (Some(ms), None) => Engine::open_with_fixed_clock(
                db_path,
                Arc::new(FixedDbKey),
                Arc::new(FixedProtector),
                ms,
            )
            .map_err(|e| anyhow::anyhow!("engine open: {e:?}"))?,
            (None, Some(_)) => {
                anyhow::bail!("--uuid-seed requires --at (a pinned clock) to be reproducible");
            }
            // Production-shaped open (system clock, random ids): drive the
            // self-healing path the GUI clients drive. A sidecar whose
            // cached key no longer decrypts it (a wiped / rotated mirror
            // key) is discarded and rebuilt from the KDBX rather than
            // blocking the unlock. Only this path can meet a real keystore;
            // the deterministic clock/uuid paths above always mint a fresh
            // mirror under the fixed key, so they never hit the heal.
            (None, None) => {
                let outcome = open_vault_self_healing(
                    db_path,
                    vault.to_string_lossy().into_owned(),
                    password.to_owned(),
                    keyfile.clone(),
                    Arc::new(FixedDbKey),
                    Arc::new(FixedProtector),
                    kdf::approved(),
                )
                .await
                .map_err(|e| anyhow::anyhow!("engine open: {e:?}"))?;
                note_self_heal(&outcome);
                outcome.engine
            }
        };

        Ok(Self {
            engine,
            vault_path: vault.to_path_buf(),
            password: password.to_owned(),
            keyfile,
        })
    }

    /// Bring the mirror current with the file, as an unlock does.
    pub(crate) async fn sync_on_open(&self) -> Result<()> {
        // The whole "bring the mirror current" gate — fresh-ingest /
        // signature-skip / reconcile / write-back — lives below the
        // seam now: one verb, no save decision left up here. keyhole
        // only narrates the outcome (stderr; scenarios parse stdout).
        let outcome = self
            .engine
            .sync_with_disk(
                self.vault_path.to_string_lossy().into_owned(),
                self.password.clone(),
                self.keyfile.clone(),
                None,
                kdf::approved(),
            )
            .await
            .map_err(|e| anyhow::anyhow!("sync_with_disk: {e:?}"))?;
        match &outcome {
            SyncWithDiskFfi::FreshIngest | SyncWithDiskFfi::UpToDate => {}
            SyncWithDiskFfi::NoChange | SyncWithDiskFfi::Applied { .. } => {
                eprintln!("note: mirror and KDBX diverged — reconciled");
                eprint_sync_outcome(&outcome);
                if let SyncWithDiskFfi::Applied {
                    wrote_back: true, ..
                } = outcome
                {
                    eprintln!("note: reconcile wrote back merged state");
                }
            }
        }

        Ok(())
    }

    /// Print the engine-owned persistence watermark. Stdout is the
    /// scenario contract: one line, `mutation_seq=<n> persisted_seq=<m>
    /// dirty=<bool>`.
    fn persistence_state(&self) -> Result<()> {
        let st = self
            .engine
            .persistence_state()
            .map_err(|e| anyhow::anyhow!("persistence_state: {e:?}"))?;
        println!(
            "mutation_seq={} persisted_seq={} dirty={}",
            st.mutation_seq, st.persisted_seq, st.is_dirty
        );
        Ok(())
    }

    /// Save iff the engine says a write is owed — the orchestrator
    /// primitive. Prints `flushed` or `clean` on stdout.
    async fn flush(&self) -> Result<()> {
        if self.owes_write()? {
            self.save().await?;
            println!("flushed");
        } else {
            println!("clean");
        }
        Ok(())
    }

    /// Re-ingest the vault file over the mirror (see the `reingest`
    /// verb). A refusal propagates as the verb's error, so the session
    /// teardown flush never runs over it.
    async fn reingest(&self) -> Result<()> {
        self.engine
            .ingest_from_kdbx_with_keyfile(
                self.vault_path.to_string_lossy().into_owned(),
                self.password.clone(),
                self.keyfile.clone(),
                kdf::approved(),
            )
            .await
            .map_err(|e| anyhow::anyhow!("reingest: {e}"))?;
        println!("reingested");
        Ok(())
    }

    /// Session teardown: write the mirror back iff the engine says a
    /// write is owed ([`keys_ffi::Engine::persistence_state`]). The
    /// single save-placement choke point — verbs only mutate; every
    /// session-opening dispatch arm closes with this, read verbs
    /// included (leftover dirt from a crashed predecessor flushes on
    /// the next session). Safe on read arms because the engine settles
    /// the watermark itself when a reconcile's digest-equal adoption
    /// proves the file already current — a flush after that is a
    /// no-op, not byte churn. Exemptions: `persistence-state` (the
    /// observer must not collapse what it reads), `largest-attachments`
    /// (it is for a vault that is over its limit, where a save is
    /// refused) and `recycle --no-save` (the negative-control lever). Quiet on
    /// stdout (that belongs to the verbs); the loud twin is `flush`.
    pub(crate) async fn finish(&self) -> Result<()> {
        if self.owes_write()? {
            self.save().await?;
        }
        Ok(())
    }

    /// Does the engine say the KDBX is owed a write? The one dirty
    /// check, shared by [`Session::finish`], the `flush` verb, and the
    /// verbs whose engine call can be a structural no-op (their stdout
    /// must not claim a save the teardown won't perform).
    pub(crate) fn owes_write(&self) -> Result<bool> {
        Ok(self
            .engine
            .persistence_state()
            .map_err(|e| anyhow::anyhow!("persistence_state: {e:?}"))?
            .is_dirty)
    }

    /// Write the mirror back to the source KDBX — the raw persist used
    /// by [`Session::finish`], the `flush` verb, and the reconcile
    /// write-back in [`Session::open`].
    pub(crate) async fn save(&self) -> Result<()> {
        self.engine
            .save_to_kdbx_with_keyfile(
                self.vault_path.to_string_lossy().into_owned(),
                self.password.clone(),
                self.keyfile.clone(),
                None,
            )
            .await
            .map_err(|e| anyhow::anyhow!("save_to_kdbx: {e:?}"))
    }

    /// Rotate the vault's master key to `new_password` and re-encrypt
    /// the KDBX on disk. Opens under the session's CURRENT password
    /// first (the engine's fail-closed guard), then rotates: afterwards
    /// the OLD password no longer opens the file and the NEW one does,
    /// contents preserved. The honest "did it really rotate on disk?"
    /// proof lives in the scenario, across a `rm -rf <vault>.mirror`
    /// reopen — a fresh ingest from disk is the only test that can't be
    /// answered by carried-over mirror state.
    async fn rekey(&self, new_password: String, new_keyfile: Option<Vec<u8>>) -> Result<()> {
        self.engine
            .rekey_to_kdbx_with_keyfile(
                self.vault_path.to_string_lossy().into_owned(),
                self.password.clone(),
                self.keyfile.clone(),
                new_password,
                new_keyfile,
                None,
            )
            .await
            .map_err(|e| anyhow::anyhow!("rekey_to_kdbx: {e:?}"))?;
        println!("re-keyed {} and saved to disk", self.vault_path.display());
        Ok(())
    }

    /// Take a file whose key isn't the vault's, given both.
    async fn sync_after_key_change(
        &self,
        previous_password: String,
        previous_keyfile: Option<Vec<u8>>,
        keep: Keep,
    ) -> Result<()> {
        self.engine
            .sync_after_key_change(
                self.vault_path.to_string_lossy().into_owned(),
                self.password.clone(),
                self.keyfile.clone(),
                previous_password,
                previous_keyfile,
                match keep {
                    Keep::Previous => KeyToKeep::Previous,
                    Keep::File => KeyToKeep::FromFile,
                },
                None,
                kdf::approved(),
            )
            .await
            .map_err(|e| anyhow::anyhow!("sync_after_key_change: {e:?}"))?;
        println!("synced {}", self.vault_path.display());
        Ok(())
    }

    fn inspect(&self) -> Result<()> {
        let total = self
            .engine
            .entry_count(None)
            .map_err(|e| anyhow::anyhow!("entry_count: {e:?}"))?;
        let live = self
            .engine
            .entry_count_excluding_recycle_bin()
            .map_err(|e| anyhow::anyhow!("entry_count_excluding_recycle_bin: {e:?}"))?;
        let groups = self
            .engine
            .group_tree()
            .map_err(|e| anyhow::anyhow!("group_tree: {e:?}"))?;
        let bin = self
            .engine
            .recycle_bin_enabled()
            .map_err(|e| anyhow::anyhow!("recycle_bin_enabled: {e:?}"))?;
        let bin_uuid = self
            .engine
            .recycle_bin_uuid()
            .map_err(|e| anyhow::anyhow!("recycle_bin_uuid: {e:?}"))?;
        let bin_present = bin_uuid.is_some();
        let keeps = self
            .engine
            .recycling_keeps_entries()
            .map_err(|e| anyhow::anyhow!("recycling_keeps_entries: {e:?}"))?;
        let recycled = self.recycled_count()?;
        let pool = self
            .engine
            .attachment_blob_stats()
            .map_err(|e| anyhow::anyhow!("attachment_blob_stats: {e:?}"))?;

        println!("entries:      {total}");
        println!("live entries: {live}");
        println!("groups:       {}", groups.len());
        println!("recycle bin:  {}", if bin { "enabled" } else { "disabled" });
        println!(
            "bin group:    {}",
            if bin_present { "present" } else { "absent" }
        );
        println!("bin uuid:     {}", bin_uuid.as_deref().unwrap_or("none"));
        println!("recycle keeps: {}", if keeps { "yes" } else { "no" });
        println!("recycled:     {recycled}");
        println!(
            "blob pool:    {} blob(s), {} byte(s)",
            pool.count, pool.bytes
        );
        Ok(())
    }

    /// Print the live (recycle-bin-excluded) entry count as a bare
    /// integer — the greppable assertion surface for the tile / "All
    /// Items" count a client shows.
    fn live_count(&self) -> Result<()> {
        let live = self
            .engine
            .entry_count_excluding_recycle_bin()
            .map_err(|e| anyhow::anyhow!("entry_count_excluding_recycle_bin: {e:?}"))?;
        println!("{live}");
        Ok(())
    }

    /// Number of entries currently sitting in the recycle bin group
    /// (0 if no bin exists yet). The assertion surface for "did the
    /// recycle actually persist?".
    fn recycled_count(&self) -> Result<u64> {
        let bin = self
            .engine
            .recycle_bin_uuid()
            .map_err(|e| anyhow::anyhow!("recycle_bin_uuid: {e:?}"))?;
        match bin {
            Some(uuid) => self
                .engine
                .entry_count(Some(uuid))
                .map_err(|e| anyhow::anyhow!("entry_count: {e:?}")),
            None => Ok(0),
        }
    }

    /// UUID of the vault's root group (the parentless node).
    fn root_uuid(&self) -> Result<String> {
        root_group_uuid(&self.engine)
    }

    /// Create an entry under `group` (root if `None`) and persist it.
    fn create_entry(
        &self,
        title: String,
        username: String,
        entry_password: String,
        group: Option<String>,
        expires_at: Option<i64>,
    ) -> Result<()> {
        let uuid = create_entry_in(
            &self.engine,
            title,
            username,
            entry_password,
            group,
            expires_at,
        )?;
        println!("created entry {uuid}");
        Ok(())
    }

    /// Create an entry together with an initial set of attachments in one
    /// atomic call, then persist. Prints `<uuid> <revision-hex>`.
    fn create_entry_with_attachments(
        &self,
        title: String,
        username: String,
        entry_password: String,
        group: Option<String>,
        expires_at: Option<i64>,
        attachments: AttachmentEdits,
    ) -> Result<()> {
        let group_uuid = match group {
            Some(g) => g,
            None => root_group_uuid(&self.engine)?,
        };
        let created: CreatedEntry = self
            .engine
            .create_entry_with_attachments(
                group_uuid,
                NewEntryFields {
                    title,
                    username,
                    url: String::new(),
                    notes: String::new(),
                    password: entry_password,
                    icon: IconRef::Builtin { index: 0 },
                    expires_at,
                    custom_fields: Vec::new(),
                    tags: Vec::new(),
                },
                attachments,
            )
            .map_err(|e| anyhow::anyhow!("create_entry_with_attachments: {e:?}"))?;
        println!("{} {}", created.uuid, pairing::hex(&created.revision));
        Ok(())
    }

    /// Patch an entry and persist.
    fn update_entry(&self, uuid: &str, update: EngineEntryUpdate) -> Result<()> {
        self.engine
            .update_entry(uuid.to_owned(), update)
            .map_err(|e| anyhow::anyhow!("update_entry: {e:?}"))?;
        println!("updated {uuid} and saved to disk");
        Ok(())
    }

    /// Re-state `uuid`'s full current state (revealing every secret, as an
    /// editor does to populate its fields), apply the overrides, and
    /// `save_entry` it. The watermark tells a real save from a no-op, so
    /// stdout never claims a write the teardown won't perform.
    async fn save_entry(
        &self,
        uuid: &str,
        edits: EditorEdits,
        peer_arrives: Option<(PathBuf, String)>,
        save_anyway: bool,
    ) -> Result<()> {
        let EditorEdits {
            username,
            notes,
            field,
            expires_at,
            icon,
        } = edits;
        // The revision before the state it vouches for: a change landing
        // between the two reads then only gets the save refused, where the
        // other order would let it overwrite that change.
        let base_revision = self.entry_revision(uuid)?;
        let e = self
            .engine
            .entry(uuid.to_owned())
            .map_err(|e| anyhow::anyhow!("entry: {e:?}"))?
            .with_context(|| format!("no entry {uuid}"))?;
        let password = self
            .engine
            .reveal_password(uuid.to_owned())
            .map_err(|e| anyhow::anyhow!("reveal_password: {e:?}"))?;
        let mut custom_fields = Vec::with_capacity(e.custom_fields.len());
        for cf in &e.custom_fields {
            let value = if cf.is_protected {
                self.engine
                    .reveal_custom_field(uuid.to_owned(), cf.name.clone())
                    .map_err(|e| anyhow::anyhow!("reveal_custom_field: {e:?}"))?
            } else {
                self.engine
                    .non_protected_custom_field(uuid.to_owned(), cf.name.clone())
                    .map_err(|e| anyhow::anyhow!("non_protected_custom_field: {e:?}"))?
                    .with_context(|| format!("custom field {} vanished", cf.name))?
            };
            custom_fields.push(NewCustomField {
                name: cf.name.clone(),
                value,
                protected: cf.is_protected,
            });
        }
        if let Some(field) = field {
            custom_fields.retain(|cf| cf.name != field.name);
            custom_fields.push(field);
        }
        if let Some((peer, peer_password)) = peer_arrives {
            self.ingest_peer(DEFAULT_PEER_OWNER.to_owned(), &peer, peer_password)
                .await?;
        }
        let icon = icon_to_save(&e, icon.as_ref());
        let save = EntrySave {
            title: e.title,
            username: username.unwrap_or(e.username),
            url: e.url,
            notes: notes.unwrap_or(e.notes),
            password,
            icon,
            expires_at: expires_at.unwrap_or(e.expires_at),
            custom_fields,
            tags: e.tags,
            base_revision,
        };
        match self.engine.save_entry(uuid.to_owned(), save.clone()) {
            Err(keys_ffi::EngineError::EntryChangedSinceRead) if save_anyway => {
                println!("refused: {uuid} changed since it was read; saving anyway");
                let shown = EntrySave {
                    base_revision: self.entry_revision(uuid)?,
                    ..save
                };
                self.engine
                    .save_entry(uuid.to_owned(), shown)
                    .map_err(|e| anyhow::anyhow!("save_entry: {e:?}"))?;
            }
            result => result.map_err(|e| anyhow::anyhow!("save_entry: {e:?}"))?,
        }
        if self.owes_write()? {
            println!("saved {uuid} (changed — saved to disk)");
        } else {
            println!("saved {uuid} (no change — nothing to save)");
        }
        Ok(())
    }

    /// Like [`Session::save_entry`], but also applies attachment deltas
    /// (`attachments`) in the same atomic call: re-state `uuid`'s full
    /// current state (revealing every secret, as an editor does), apply the
    /// field overrides, and hand the whole state plus the deltas to
    /// `save_entry_with_attachments`. Prints the entry's resulting revision
    /// as hex, then the watermark line that tells a real save from a no-op.
    async fn save_entry_with_attachments(
        &self,
        uuid: &str,
        edits: EditorEdits,
        attachments: AttachmentEdits,
        peer_arrives: Option<(PathBuf, String)>,
        save_anyway: bool,
    ) -> Result<()> {
        let EditorEdits {
            username,
            notes,
            field,
            expires_at,
            icon,
        } = edits;
        // The revision before the state it vouches for — same ordering as
        // `save_entry`, so a change landing between the two reads only gets
        // the save refused, never silently overwritten.
        let base_revision = self.entry_revision(uuid)?;
        let e = self
            .engine
            .entry(uuid.to_owned())
            .map_err(|e| anyhow::anyhow!("entry: {e:?}"))?
            .with_context(|| format!("no entry {uuid}"))?;
        let password = self
            .engine
            .reveal_password(uuid.to_owned())
            .map_err(|e| anyhow::anyhow!("reveal_password: {e:?}"))?;
        let mut custom_fields = Vec::with_capacity(e.custom_fields.len());
        for cf in &e.custom_fields {
            let value = if cf.is_protected {
                self.engine
                    .reveal_custom_field(uuid.to_owned(), cf.name.clone())
                    .map_err(|e| anyhow::anyhow!("reveal_custom_field: {e:?}"))?
            } else {
                self.engine
                    .non_protected_custom_field(uuid.to_owned(), cf.name.clone())
                    .map_err(|e| anyhow::anyhow!("non_protected_custom_field: {e:?}"))?
                    .with_context(|| format!("custom field {} vanished", cf.name))?
            };
            custom_fields.push(NewCustomField {
                name: cf.name.clone(),
                value,
                protected: cf.is_protected,
            });
        }
        if let Some(field) = field {
            custom_fields.retain(|cf| cf.name != field.name);
            custom_fields.push(field);
        }
        if let Some((peer, peer_password)) = peer_arrives {
            self.ingest_peer(DEFAULT_PEER_OWNER.to_owned(), &peer, peer_password)
                .await?;
        }
        let icon = icon_to_save(&e, icon.as_ref());
        let save = EntrySave {
            title: e.title,
            username: username.unwrap_or(e.username),
            url: e.url,
            notes: notes.unwrap_or(e.notes),
            password,
            icon,
            expires_at: expires_at.unwrap_or(e.expires_at),
            custom_fields,
            tags: e.tags,
            base_revision,
        };
        let outcome = match self.engine.save_entry_with_attachments(
            uuid.to_owned(),
            save.clone(),
            attachments.clone(),
        ) {
            Err(keys_ffi::EngineError::EntryChangedSinceRead) if save_anyway => {
                println!("refused: {uuid} changed since it was read; saving anyway");
                let shown = EntrySave {
                    base_revision: self.entry_revision(uuid)?,
                    ..save
                };
                self.engine
                    .save_entry_with_attachments(uuid.to_owned(), shown, attachments)
                    .map_err(|e| anyhow::anyhow!("save_entry_with_attachments: {e:?}"))?
            }
            result => result.map_err(|e| anyhow::anyhow!("save_entry_with_attachments: {e:?}"))?,
        };
        println!("revision {}", pairing::hex(&outcome.revision));
        if outcome.conflicts_unsettled {
            println!("conflicts-unsettled");
        }
        if self.owes_write()? {
            println!("saved {uuid} (changed — saved to disk)");
        } else {
            println!("saved {uuid} (no change — nothing to save)");
        }
        Ok(())
    }

    /// `uuid`'s current revision.
    fn entry_revision(&self, uuid: &str) -> Result<Vec<u8>> {
        self.engine
            .entry_revision(uuid.to_owned())
            .map_err(|e| anyhow::anyhow!("entry_revision: {e:?}"))
    }

    /// Ensure the recycle bin group exists. `ensure_recycle_bin` is a
    /// structural no-op when the bin already exists — the watermark
    /// tells the two cases apart, so stdout never claims a save that
    /// the teardown won't perform.
    fn ensure_bin(&self) -> Result<()> {
        let bin = self
            .engine
            .ensure_recycle_bin()
            .map_err(|e| anyhow::anyhow!("ensure_recycle_bin: {e:?}"))?;
        match &bin {
            Some(uuid) if self.owes_write()? => {
                println!("recycle bin ensured: {uuid} (saved)");
            }
            Some(uuid) => {
                println!("recycle bin ensured: {uuid} (already present — nothing to save)");
            }
            None => println!("recycle bin disabled — nothing to ensure"),
        }
        Ok(())
    }

    /// Toggle the recycle bin and persist. Enable = designate + lazily
    /// create the group (the same `ensure_recycle_bin` the unlock hook
    /// uses); disable = clear the designation, optionally hard-deleting
    /// the old bin group + contents first (tombstoned). The old group
    /// otherwise survives as an ordinary group.
    fn set_bin(&self, enable: bool, delete_contents: bool, group: Option<String>) -> Result<()> {
        if enable {
            let designated = group.is_some();
            self.engine
                .set_recycle_bin(true, group)
                .map_err(|e| anyhow::anyhow!("set_recycle_bin: {e:?}"))?;
            if designated {
                println!("recycle bin designated and saved");
                return Ok(());
            }
            let bin = self
                .engine
                .ensure_recycle_bin()
                .map_err(|e| anyhow::anyhow!("ensure_recycle_bin: {e:?}"))?;
            match bin {
                Some(uuid) => println!("recycle bin enabled (group {uuid}) and saved"),
                None => anyhow::bail!("enable left no bin group — engine contract violated"),
            }
        } else {
            let old = self
                .engine
                .recycle_bin_uuid()
                .map_err(|e| anyhow::anyhow!("recycle_bin_uuid: {e:?}"))?;
            if delete_contents && let Some(bin) = &old {
                self.engine
                    .delete_group(bin.clone())
                    .map_err(|e| anyhow::anyhow!("delete_group(bin): {e:?}"))?;
            }
            self.engine
                .set_recycle_bin(false, None)
                .map_err(|e| anyhow::anyhow!("set_recycle_bin: {e:?}"))?;
            match (&old, delete_contents) {
                (Some(b), true) => {
                    println!("recycle bin disabled; old bin {b} deleted with contents; saved");
                }
                (Some(b), false) => {
                    println!("recycle bin disabled; old bin {b} kept as ordinary group; saved");
                }
                (None, _) => println!("recycle bin disabled (no bin group existed); saved"),
            }
        }
        Ok(())
    }

    /// Permanently purge the recycle bin's contents (each removal
    /// tombstoned so it propagates to peers) and persist. Keeps the bin
    /// group itself — emptying is not disabling. The proof that the purge
    /// hit disk and propagated lives in the scenario, across a mirror-nuked
    /// reopen and a cross-peer sync.
    fn empty_bin(&self) -> Result<()> {
        let before = self.recycled_count()?;
        self.engine
            .empty_recycle_bin()
            .map_err(|e| anyhow::anyhow!("empty_recycle_bin: {e:?}"))?;
        // `empty_recycle_bin` is a structural no-op on an absent or
        // already-empty bin — only claim a save the teardown will do.
        if self.owes_write()? {
            println!(
                "emptied recycle bin ({before} entr{} were directly in it) and saved to disk",
                if before == 1 { "y" } else { "ies" }
            );
        } else {
            println!("recycle bin already empty — nothing to save");
        }
        Ok(())
    }

    /// Recycle an entry. The write-back happens at session teardown
    /// (`finish`, skipped under `--no-save`); `will_persist` only picks
    /// the honest message. The reopen-from-disk check that proves
    /// persistence lives in the scenario script, not here — a fresh
    /// process is the only honest test of "did it hit the disk".
    fn recycle(
        &self,
        uuid: &str,
        permanent: keys_ffi::PermanentDelete,
        will_persist: bool,
    ) -> Result<()> {
        self.engine
            .recycle_entry(uuid.to_owned(), permanent)
            .map_err(|e| anyhow::anyhow!("recycle_entry: {e:?}"))?;

        if will_persist {
            println!("recycled {uuid} and saved to disk");
        } else {
            println!("recycled {uuid} in mirror only — NOT saved (--no-save)");
        }
        Ok(())
    }

    /// Full-text search with an explicit recycle-bin filter. Output
    /// matches `list`: one `uuid  title  <username>` line per hit,
    /// machine-greppable.
    fn search(&self, query: &str, bin: &str) -> Result<()> {
        let bin = match bin {
            "exclude" => RecycleBinFilter::ExcludeRecycled,
            "only" => RecycleBinFilter::RecycledOnly,
            "include" => RecycleBinFilter::IncludeRecycled,
            other => anyhow::bail!("unknown --bin filter: {other}"),
        };
        let page = Page {
            offset: 0,
            limit: u64::MAX,
        };
        let hits = self
            .engine
            .search(query.to_owned(), SearchScope::AnyField, bin, page)
            .map_err(|e| anyhow::anyhow!("search: {e:?}"))?;

        print_summaries(&hits, "(no matches)", "match", "matches");
        Ok(())
    }

    /// AutoFill-style service lookup (`search_by_service` on the
    /// seam). Output matches `list`: one `uuid  title  <username>`
    /// line per hit, machine-greppable.
    fn service(&self, identifier: &str) -> Result<()> {
        let hits = self
            .engine
            .search_by_service(identifier.to_owned(), u64::MAX)
            .map_err(|e| anyhow::anyhow!("search_by_service: {e:?}"))?;

        print_summaries(&hits, "(no matches)", "match", "matches");
        Ok(())
    }

    fn list(&self, group: Option<String>) -> Result<()> {
        let page = Page {
            offset: 0,
            limit: u64::MAX,
        };
        let entries = self
            .engine
            .list_entries(group, page)
            .map_err(|e| anyhow::anyhow!("list_entries: {e:?}"))?;

        print_summaries(&entries, "(no entries)", "entry", "entries");
        Ok(())
    }

    /// Merge the peer copy at `peer` into the mirror under `owner`, opening
    /// it with `peer_password` (the vault's own, unless a scenario says
    /// otherwise); divergences park as held conflicts, and the session's
    /// teardown persists the merged result.
    async fn ingest_peer(&self, owner: String, peer: &Path, peer_password: String) -> Result<()> {
        anyhow::ensure!(peer.exists(), "peer vault not found: {}", peer.display());
        let result = self
            .engine
            .ingest_peer_kdbx(
                owner.clone(),
                peer.to_string_lossy().into_owned(),
                peer_password,
                self.keyfile.clone(),
            )
            .await
            .map_err(|e| anyhow::anyhow!("ingest_peer_kdbx: {e:?}"))?;
        print_park_result(&format!("ingested peer '{owner}'"), &result);
        // A peer whose content is identical (or that only parked held
        // conflicts — conflict rows are mirror-local) advances nothing:
        // the watermark stays settled, the teardown writes nothing, and
        // the KDBX keeps its mtime — the loop-safety win over the old
        // unconditional rewrite. Only claim the save when it will happen.
        if self.owes_write()? {
            println!("merged state saved to disk");
        } else {
            println!("no local advance — nothing to save");
        }
        Ok(())
    }

    /// Adopt the peer replica at `peer`, whose KDF settings differ from
    /// this vault's, under the `approved` settings (see `adopt-peer-kdf`).
    async fn adopt_peer_kdf(
        &self,
        owner: String,
        peer: &Path,
        approved: KdfSettings,
    ) -> Result<()> {
        anyhow::ensure!(peer.exists(), "peer vault not found: {}", peer.display());
        let result = self
            .engine
            .adopt_peer_kdbx(
                owner.clone(),
                peer.to_string_lossy().into_owned(),
                self.vault_path.to_string_lossy().into_owned(),
                self.password.clone(),
                self.keyfile.clone(),
                approved,
                None,
            )
            .await
            .map_err(|e| anyhow::anyhow!("adopt_peer_kdbx: {e:?}"))?;
        print_park_result(&format!("adopted peer '{owner}'"), &result);
        println!("vault saved under the peer's KDF settings");
        Ok(())
    }

    /// Print the UUIDs of entries held in unresolved conflicts — one
    /// per line, machine-greppable.
    fn list_conflicts(&self) -> Result<()> {
        let held = self
            .engine
            .entries_with_parked_conflict()
            .map_err(|e| anyhow::anyhow!("entries_with_parked_conflict: {e:?}"))?;
        if held.is_empty() {
            println!("(no held conflicts)");
            return Ok(());
        }
        for u in &held {
            println!("{u}");
        }
        println!("\n{} held conflict(s)", held.len());
        Ok(())
    }

    /// Print the distinct peer owner ids holding a parked conflict row for
    /// `entry` — one per line, sorted, greppable. Empty set prints a single
    /// `(no parked conflict)` marker (matching `list_conflicts`' style) so a
    /// scenario can assert "this entry diverges from exactly these peers".
    fn conflict_owners(&self, entry: String) -> Result<()> {
        let owners = self
            .engine
            .conflict_owners(entry)
            .map_err(|e| anyhow::anyhow!("conflict_owners: {e:?}"))?;
        if owners.is_empty() {
            println!("(no parked conflict)");
            return Ok(());
        }
        for o in &owners {
            println!("{o}");
        }
        Ok(())
    }

    /// Set a custom (string) field on `entry`, plain or protected, then
    /// persist.
    fn set_field(&self, entry: String, name: &str, value: String, protected: bool) -> Result<()> {
        if protected {
            self.engine
                .set_protected_field(entry, name.to_owned(), value)
                .map_err(|e| anyhow::anyhow!("set_protected_field: {e:?}"))?;
        } else {
            self.engine
                .set_non_protected_custom_field(entry, name.to_owned(), value)
                .map_err(|e| anyhow::anyhow!("set_non_protected_custom_field: {e:?}"))?;
        }
        println!("set field {name:?} and saved to disk");
        Ok(())
    }

    /// Replace `entry`'s tag set (comma-separated; empty string clears), then
    /// persist. Whitespace around each tag is trimmed; empty items dropped.
    fn set_tags(&self, entry: String, tags: &str) -> Result<()> {
        let parsed: Vec<String> = tags
            .split(',')
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty())
            .collect();
        self.engine
            .set_tags(entry, parsed)
            .map_err(|e| anyhow::anyhow!("set_tags: {e:?}"))?;
        println!("set tags and saved to disk");
        Ok(())
    }

    /// Print `entry`'s tags one per line, sorted (`(no tags)` if empty) — the
    /// read side for tag-convergence assertions. A pure read.
    fn tags(&self, entry: String) -> Result<()> {
        let full = self
            .engine
            .entry(entry)
            .map_err(|e| anyhow::anyhow!("entry: {e:?}"))?
            .ok_or_else(|| anyhow::anyhow!("entry not found"))?;
        let mut tags = full.tags;
        tags.sort();
        if tags.is_empty() {
            println!("(no tags)");
            return Ok(());
        }
        for t in &tags {
            println!("{t}");
        }
        Ok(())
    }

    /// Print `entry`'s custom fields as `name=value`, in the entry's order.
    /// A pure read.
    fn fields(&self, entry: &str) -> Result<()> {
        let full = self
            .engine
            .entry(entry.to_owned())
            .map_err(|e| anyhow::anyhow!("entry: {e:?}"))?
            .ok_or_else(|| anyhow::anyhow!("entry not found"))?;
        if full.custom_fields.is_empty() {
            println!("(no fields)");
            return Ok(());
        }
        for field in &full.custom_fields {
            let value = if field.is_protected {
                self.engine
                    .reveal_custom_field(entry.to_owned(), field.name.clone())
                    .map_err(|e| anyhow::anyhow!("reveal_custom_field: {e:?}"))?
            } else {
                self.engine
                    .non_protected_custom_field(entry.to_owned(), field.name.clone())
                    .map_err(|e| anyhow::anyhow!("non_protected_custom_field: {e:?}"))?
                    .with_context(|| format!("custom field {:?} vanished", field.name))?
            };
            println!("{}={value}", field.name);
        }
        Ok(())
    }

    /// A custom field's value, protected or not; `None` if `entry` has no
    /// field called `name`.
    fn custom_field_value(&self, entry: &str, name: &str) -> Result<Option<String>> {
        let plain = self
            .engine
            .non_protected_custom_field(entry.to_owned(), name.to_owned())
            .map_err(|e| anyhow::anyhow!("non_protected_custom_field: {e:?}"))?;
        if plain.is_some() {
            return Ok(plain);
        }
        let full = self
            .engine
            .entry(entry.to_owned())
            .map_err(|e| anyhow::anyhow!("entry: {e:?}"))?
            .ok_or_else(|| anyhow::anyhow!("entry not found"))?;
        if !full
            .custom_fields
            .iter()
            .any(|f| f.is_protected && f.name == name)
        {
            return Ok(None);
        }
        let revealed = self
            .engine
            .reveal_custom_field(entry.to_owned(), name.to_owned())
            .map_err(|e| anyhow::anyhow!("reveal_custom_field: {e:?}"))?;
        Ok(Some(revealed))
    }

    /// `entry`'s custom fields whose names start with `prefix`, revealed, by
    /// name.
    fn custom_fields_with_prefix(
        &self,
        entry: &str,
        prefix: &str,
    ) -> Result<HashMap<String, String>> {
        let full = self
            .engine
            .entry(entry.to_owned())
            .map_err(|e| anyhow::anyhow!("entry: {e:?}"))?
            .ok_or_else(|| anyhow::anyhow!("entry not found"))?;
        let mut fields = HashMap::new();
        for field in full.custom_fields {
            if field.name.starts_with(prefix)
                && let Some(value) = self.custom_field_value(entry, &field.name)?
            {
                fields.insert(field.name, value);
            }
        }
        Ok(fields)
    }

    /// Print the TOTP code for `entry`'s `field` at `clock_ms` (or now). A
    /// pure read.
    fn totp(&self, entry: &str, field: &str, clock_ms: Option<i64>) -> Result<()> {
        let value = self
            .custom_field_value(entry, field)?
            .ok_or_else(|| anyhow::anyhow!("entry has no field {field:?}"))?;
        let params = if value.starts_with(OTPAUTH_SCHEME) {
            keys_ffi::totp_parse_uri(&value)
        } else if field == KEEPASSXC_SEED_FIELD {
            let settings = self.custom_field_value(entry, KEEPASSXC_SETTINGS_FIELD)?;
            keys_ffi::totp_parse_keepassxc(&value, settings)
        } else if field.starts_with(KEEPASS_TOTP_PREFIX) {
            keys_ffi::totp_parse_keepass(
                self.custom_fields_with_prefix(entry, KEEPASS_TOTP_PREFIX)?,
            )
        } else {
            anyhow::bail!("field {field:?} holds no TOTP configuration");
        }
        .ok_or_else(|| anyhow::anyhow!("refused: field {field:?} has unusable TOTP parameters"))?;
        let unix_seconds = match clock_ms {
            Some(ms) => u64::try_from(ms).context("--at is before the epoch")? / 1000,
            None => std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .context("system clock is before the epoch")?
                .as_secs(),
        };
        let code = keys_ffi::totp_generate_code(params, unix_seconds)
            .map_err(|e| anyhow::anyhow!("totp_generate_code: {e}"))?;
        println!("code={code}");
        Ok(())
    }

    /// Print whether `entry` reads as recycled (`EntryFull::is_recycled`).
    /// A pure read.
    fn recycled(&self, entry: &str) -> Result<()> {
        let e = self
            .engine
            .entry(entry.to_owned())
            .map_err(|e| anyhow::anyhow!("entry: {e:?}"))?
            .with_context(|| format!("no entry {entry}"))?;
        println!("recycled={}", e.is_recycled);
        Ok(())
    }

    /// Print whether `entry` reads as having a TOTP code
    /// (`EntryFull::has_totp`). A pure read.
    fn has_totp(&self, entry: &str) -> Result<()> {
        let e = self
            .engine
            .entry(entry.to_owned())
            .map_err(|e| anyhow::anyhow!("entry: {e:?}"))?
            .with_context(|| format!("no entry {entry}"))?;
        println!("has_totp={}", e.has_totp);
        Ok(())
    }

    fn recycled_entries(&self) -> Result<()> {
        let page = Page {
            offset: 0,
            limit: u64::MAX,
        };
        let mut uuids: Vec<String> = self
            .engine
            .list_entries(None, page)
            .map_err(|e| anyhow::anyhow!("list_entries: {e:?}"))?
            .into_iter()
            .filter(|e| e.is_recycled)
            .map(|e| e.uuid)
            .collect();
        uuids.sort();
        for uuid in uuids {
            println!("{uuid}");
        }
        Ok(())
    }

    /// Print `entry`'s live `modified_at`. A pure read.
    fn times(&self, entry: &str) -> Result<()> {
        let e = self
            .engine
            .entry(entry.to_owned())
            .map_err(|e| anyhow::anyhow!("entry: {e:?}"))?
            .with_context(|| format!("no entry {entry}"))?;
        println!("modified_at={}", e.modified_at);
        match e.expires_at {
            Some(ms) => println!("expires_at={ms}"),
            None => println!("expires_at=never"),
        }
        Ok(())
    }

    /// Print `entry`'s history snapshots — `<index>  <username>` per line in
    /// index order (plus `  [<tags>]` with `with_tags`; the version's id in
    /// place of the username with `with_ids`), then a count. The
    /// history-convergence read oracle (the digest excludes history). A pure
    /// read.
    fn history(&self, entry: String, with_tags: bool, with_ids: bool) -> Result<()> {
        let hist = self
            .engine
            .history(entry)
            .map_err(|e| anyhow::anyhow!("history: {e:?}"))?;
        if hist.is_empty() {
            println!("(no history)");
            return Ok(());
        }
        for h in &hist {
            if with_ids {
                println!("{}  {}", h.history_index, h.id);
            } else if with_tags {
                let mut tags = h.tags.clone();
                tags.sort();
                println!("{}  {}  [{}]", h.history_index, h.username, tags.join(","));
            } else {
                println!("{}  {}", h.history_index, h.username);
            }
        }
        println!("\n{} snapshot(s)", hist.len());
        Ok(())
    }

    /// Print the custom fields of each of `entry`'s old versions, as the
    /// listing gives them.
    fn history_fields(&self, entry: String) -> Result<()> {
        let hist = self
            .engine
            .history(entry)
            .map_err(|e| anyhow::anyhow!("history: {e:?}"))?;
        for h in &hist {
            for field in &h.custom_fields {
                match field {
                    keys_ffi::HistoricCustomField::Plain { name, value } => {
                        println!("{}  {name}={value}", h.history_index);
                    }
                    keys_ffi::HistoricCustomField::Withheld { name, .. } => {
                        println!("{}  {name} withheld", h.history_index);
                    }
                }
            }
        }
        Ok(())
    }

    /// Delete history snapshot `version` from `entry`, then persist.
    fn delete_history(&self, entry: String, version: String) -> Result<()> {
        self.engine
            .delete_history_version(entry, version)
            .map_err(|e| anyhow::anyhow!("delete_history_version: {e:?}"))?;
        println!("deleted the history snapshot and saved to disk");
        Ok(())
    }

    /// Restore history snapshot `version` of `entry` as the live entry, then
    /// persist.
    fn restore_history(&self, entry: String, version: String) -> Result<()> {
        self.engine
            .restore_history_version(entry, version)
            .map_err(|e| anyhow::anyhow!("restore_history_version: {e:?}"))?;
        println!("restored the history snapshot and saved to disk");
        Ok(())
    }

    /// Set the vault-wide `<HistoryMaxItems>` cap, then persist. Subsequent
    /// edits trim each entry's history to this cap (oldest first), locally;
    /// a merge with another copy trims to the merged cap and tombstones what
    /// it drops.
    fn set_history_max(&self, items: i32) -> Result<()> {
        self.engine
            .set_history_max_items(items)
            .map_err(|e| anyhow::anyhow!("set_history_max_items: {e:?}"))?;
        println!("set history_max_items = {items} and saved to disk");
        Ok(())
    }

    fn is_test_vault(&self) -> Result<bool> {
        self.engine
            .is_test_vault()
            .map_err(|e| anyhow::anyhow!("is_test_vault: {e:?}"))
    }

    /// Add `data`'s bytes as a custom icon, link it to `entry`, persist, and
    /// print the content-addressed icon UUID. The link itself doesn't bump
    /// `modified_at` (favicon semantics), so this is a one-sided cosmetic
    /// change for the cross-peer pool-union scenario.
    fn add_custom_icon(&self, entry: String, data: String) -> Result<()> {
        let uuid = self
            .engine
            .add_custom_icon(data.into_bytes())
            .map_err(|e| anyhow::anyhow!("add_custom_icon: {e:?}"))?;
        self.engine
            .link_entry_custom_icon(entry, uuid.clone())
            .map_err(|e| anyhow::anyhow!("link_entry_custom_icon: {e:?}"))?;
        println!("{uuid}");
        Ok(())
    }

    /// Print `present <len>` if the custom icon's bytes are in the pool, else
    /// `(none)` — the honest "did the icon BYTES arrive?" check (a pure read,
    /// like the digest, so it never perturbs state).
    fn custom_icon_bytes(&self, icon: String) -> Result<()> {
        match self
            .engine
            .custom_icon_bytes(icon)
            .map_err(|e| anyhow::anyhow!("custom_icon_bytes: {e:?}"))?
        {
            Some(bytes) => println!("present {}", bytes.len()),
            None => println!("(none)"),
        }
        Ok(())
    }

    /// Print the rich payload for a held conflict (first held entry if
    /// `entry` is `None`).
    async fn show_conflict(&self, entry: Option<String>, fields: bool) -> Result<()> {
        let payload = self
            .engine
            .held_conflict_payload(
                self.vault_path.to_string_lossy().into_owned(),
                self.password.clone(),
                entry,
            )
            .await
            .map_err(|e| anyhow::anyhow!("held_conflict_payload: {e:?}"))?;
        match payload {
            None => println!("(no held conflict)"),
            Some(p) => print_conflict_payload(&p, fields),
        }
        Ok(())
    }

    /// Create a group under `parent` (root if `None`) and persist.
    fn create_group(&self, name: String, parent: Option<String>) -> Result<()> {
        let parent_uuid = match parent {
            Some(p) => p,
            None => self.root_uuid()?,
        };
        let uuid = self
            .engine
            .create_group(
                parent_uuid,
                keys_ffi::NewGroupFields {
                    name,
                    notes: String::new(),
                    icon: IconRef::Builtin { index: 48 },
                },
            )
            .map_err(|e| anyhow::anyhow!("create_group: {e:?}"))?;
        println!("created group {uuid}");
        Ok(())
    }

    /// Rename a group (its `name`), then persist.
    fn rename_group(&self, uuid: &str, name: &str) -> Result<()> {
        self.engine
            .update_group(
                uuid.to_owned(),
                keys_ffi::EngineGroupUpdate {
                    name: Some(name.to_owned()),
                    notes: None,
                    icon: None,
                    expires_at: None,
                },
            )
            .map_err(|e| anyhow::anyhow!("update_group: {e:?}"))?;
        println!("renamed group {uuid} to {name:?} and saved to disk");
        Ok(())
    }

    /// Re-parent a group under `to`, then persist.
    fn move_group(&self, uuid: &str, to: &str) -> Result<()> {
        self.engine
            .move_group(uuid.to_owned(), to.to_owned())
            .map_err(|e| anyhow::anyhow!("move_group: {e:?}"))?;
        println!("moved group {uuid} under {to} and saved to disk");
        Ok(())
    }

    /// Reorder a group among its siblings to final index `position`,
    /// then persist.
    fn reorder_group(&self, uuid: &str, position: u32) -> Result<()> {
        self.engine
            .reorder_group(uuid.to_owned(), position)
            .map_err(|e| anyhow::anyhow!("reorder_group: {e:?}"))?;
        println!("reordered group {uuid} to position {position} and saved to disk");
        Ok(())
    }

    /// Recycle a group (with its subtree) into the bin, then persist.
    fn recycle_group(&self, uuid: &str) -> Result<()> {
        self.engine
            .recycle_group(uuid.to_owned())
            .map_err(|e| anyhow::anyhow!("recycle_group: {e:?}"))?;
        println!("recycled group {uuid} and saved to disk");
        Ok(())
    }

    fn restore_group(&self, uuid: &str, to: Option<String>) -> Result<()> {
        let restore = self
            .engine
            .restore_group(uuid.to_owned(), to)
            .map_err(|e| anyhow::anyhow!("restore_group: {e:?}"))?;
        let placement = match restore.placement {
            keys_ffi::GroupRestorePlacement::ChosenParent => "chosen",
            keys_ffi::GroupRestorePlacement::OriginalParent => "original",
            keys_ffi::GroupRestorePlacement::TopLevelOriginalUnavailable => "top-level",
            keys_ffi::GroupRestorePlacement::NotInBin => "not-in-bin",
        };
        println!("parent={} placement={placement}", restore.parent_uuid);
        Ok(())
    }

    /// Print `parent`'s (root if `None`) direct child groups in sibling
    /// order. `group_tree` is already ordered by `sort_order`, so a
    /// parent filter preserves the order.
    fn child_groups(&self, parent: Option<String>) -> Result<()> {
        let parent_uuid = match parent {
            Some(p) => p,
            None => self.root_uuid()?,
        };
        let groups = self
            .engine
            .group_tree()
            .map_err(|e| anyhow::anyhow!("group_tree: {e:?}"))?;
        if !groups.iter().any(|g| g.uuid == parent_uuid) {
            anyhow::bail!("child-groups: no group {parent_uuid}");
        }
        for g in groups
            .iter()
            .filter(|g| g.parent_uuid.as_deref() == Some(parent_uuid.as_str()))
        {
            println!("{}  {}", g.uuid, g.name);
        }
        Ok(())
    }

    /// Delete a group (cascading), then persist.
    fn delete_group(&self, uuid: &str) -> Result<()> {
        self.engine
            .delete_group(uuid.to_owned())
            .map_err(|e| anyhow::anyhow!("delete_group: {e:?}"))?;
        println!("deleted group {uuid} and saved to disk");
        Ok(())
    }

    /// A user's group delete, or with `plan_only` just its plan.
    fn discard_group(
        &self,
        uuid: &str,
        plan_only: bool,
        permanent: keys_ffi::PermanentDelete,
    ) -> Result<()> {
        let plan = if plan_only {
            self.engine
                .discard_group_plan(uuid.to_owned())
                .map_err(|e| anyhow::anyhow!("discard_group_plan: {e:?}"))?
        } else {
            self.engine
                .discard_group(uuid.to_owned(), permanent)
                .map_err(|e| anyhow::anyhow!("discard_group: {e:?}"))?
        };
        let fate = match plan.fate {
            keys_ffi::GroupDiscardFate::MovedToRecycleBin => "recycled",
            keys_ffi::GroupDiscardFate::DeletedPermanently => "deleted",
        };
        println!(
            "entries={} subgroups={} fate={fate}",
            plan.entry_count, plan.subgroup_count
        );
        Ok(())
    }

    /// Print every group: uuid, name, direct entry count.
    fn list_groups(&self) -> Result<()> {
        let groups = self
            .engine
            .group_tree()
            .map_err(|e| anyhow::anyhow!("group_tree: {e:?}"))?;
        for g in &groups {
            let bin = if g.is_recycle_bin { "  [bin]" } else { "" };
            println!(
                "{}  {}  ({} entries){bin}",
                g.uuid, g.name, g.entry_count_direct
            );
        }
        println!("\n{} group(s)", groups.len());
        Ok(())
    }

    /// Print every group UUID in `root`'s subtree (root included), then
    /// a count. Drives the engine's ancestry-derived subtree primitive.
    fn groups_in_subtree(&self, root: &str) -> Result<()> {
        let uuids = self
            .engine
            .group_uuids_in_subtree(root.to_owned())
            .map_err(|e| anyhow::anyhow!("group_uuids_in_subtree: {e:?}"))?;
        for u in &uuids {
            println!("{u}");
        }
        println!("\n{} group(s) in subtree", uuids.len());
        Ok(())
    }

    /// Print every entry UUID anywhere in `root`'s subtree (root
    /// included), then a count.
    fn entries_in_subtree(&self, root: &str) -> Result<()> {
        let uuids = self
            .engine
            .entry_uuids_in_subtree(root.to_owned())
            .map_err(|e| anyhow::anyhow!("entry_uuids_in_subtree: {e:?}"))?;
        for u in &uuids {
            println!("{u}");
        }
        println!("\n{} entry(ies) in subtree", uuids.len());
        Ok(())
    }

    /// Move an entry to `group_uuid` and persist.
    fn move_entry(&self, uuid: &str, group_uuid: &str) -> Result<()> {
        self.engine
            .move_entry(uuid.to_owned(), group_uuid.to_owned())
            .map_err(|e| anyhow::anyhow!("move_entry: {e:?}"))?;
        println!("moved {uuid} to {group_uuid} and saved to disk");
        Ok(())
    }

    /// Move `uuid` to the vault `target` has open, or copy it there.
    async fn move_entry_to_vault(
        &self,
        uuid: &str,
        target: &Session,
        group: Option<String>,
        copy: bool,
    ) -> Result<()> {
        let group = match group {
            Some(group) => group,
            None => target.root_uuid()?,
        };
        let portable = self
            .engine
            .export_entry(uuid.to_owned())
            .map_err(|e| anyhow::anyhow!("export_entry: {e:?}"))?;
        let taken_modified_at = portable.modified_at();
        let imported = if copy {
            target.engine.import_entry(portable, group)
        } else {
            target.engine.import_moved_entry(portable, group)
        }
        .map_err(|e| anyhow::anyhow!("import: {e:?}"))?;
        target.finish().await?;
        if !copy {
            let deleted = self
                .engine
                .delete_moved_entry(uuid.to_owned(), taken_modified_at)
                .map_err(|e| anyhow::anyhow!("delete_moved_entry: {e:?}"))?;
            anyhow::ensure!(deleted, "the entry changed during the move, so both stay");
            self.finish().await?;
        }
        println!("{imported}");
        Ok(())
    }

    /// Restore a recycled entry and persist.
    fn restore(&self, uuid: &str) -> Result<()> {
        self.engine
            .restore_entry(uuid.to_owned())
            .map_err(|e| anyhow::anyhow!("restore_entry: {e:?}"))?;
        println!("restored {uuid} and saved to disk");
        Ok(())
    }

    /// Permanently delete an entry (tombstoned) and persist.
    fn delete_entry(&self, uuid: &str) -> Result<()> {
        self.engine
            .delete_entry(uuid.to_owned())
            .map_err(|e| anyhow::anyhow!("delete_entry: {e:?}"))?;
        println!("deleted {uuid} permanently (tombstoned) and saved to disk");
        Ok(())
    }

    /// Add or replace an attachment and persist.
    fn set_attachment(&self, uuid: &str, name: &str, bytes: Vec<u8>) -> Result<()> {
        self.engine
            .set_attachment(uuid.to_owned(), name.to_owned(), bytes)
            .map_err(|e| anyhow::anyhow!("set_attachment: {e:?}"))?;
        println!("set attachment {name:?} on {uuid} and saved to disk");
        Ok(())
    }

    /// Print the largest attachments and what holds them. Read-only.
    fn largest_attachments(&self, limit: u32) -> Result<()> {
        let largest = self
            .engine
            .largest_attachments(limit)
            .map_err(|e| anyhow::anyhow!("largest_attachments: {e:?}"))?;
        for attachment in largest {
            for holder in attachment.holders {
                println!(
                    "{}  {}  {}  {}",
                    attachment.size,
                    holder.entry_uuid,
                    holder.name,
                    if holder.on_entry { "live" } else { "history" },
                );
                for id in holder.version_ids {
                    println!("version {id}");
                }
            }
        }
        Ok(())
    }

    /// Remove an attachment by name and persist.
    fn remove_attachment(&self, uuid: &str, name: &str) -> Result<()> {
        self.engine
            .remove_attachment(uuid.to_owned(), name.to_owned())
            .map_err(|e| anyhow::anyhow!("remove_attachment: {e:?}"))?;
        println!("removed attachment {name:?} from {uuid} and saved to disk");
        Ok(())
    }

    /// Write an attachment's raw bytes to stdout. A closed pipe (e.g.
    /// `keyhole cat-attachment … | head`) is a normal way for a reader
    /// to stop early, not an error.
    fn cat_attachment(&self, uuid: String, name: String) -> Result<()> {
        use std::io::Write as _;
        let bytes = self
            .engine
            .attachment_bytes(uuid, name)
            .map_err(|e| anyhow::anyhow!("attachment_bytes: {e:?}"))?;
        match std::io::stdout().write_all(&bytes) {
            Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => Ok(()),
            other => Ok(other?),
        }
    }

    /// Print the content digest — the convergence oracle. One hex line
    /// on stdout so scenarios can capture and compare directly.
    fn digest(&self) -> Result<()> {
        let d = self
            .engine
            .content_digest()
            .map_err(|e| anyhow::anyhow!("content_digest: {e:?}"))?;
        println!("{d}");
        Ok(())
    }

    /// Resolve one held entry's conflict — every delta to `side`,
    /// except fields named in `overrides` — then persist the converged
    /// state.
    async fn resolve(
        &self,
        entry: String,
        side: ConflictSideFfi,
        overrides: &[(String, ConflictSideFfi)],
        while_open: WhileResolverOpen,
    ) -> Result<()> {
        let payload = self
            .engine
            .held_conflict_payload(
                self.vault_path.to_string_lossy().into_owned(),
                self.password.clone(),
                Some(entry.clone()),
            )
            .await
            .map_err(|e| anyhow::anyhow!("held_conflict_payload: {e:?}"))?
            .ok_or_else(|| anyhow::anyhow!("no held conflict for entry {entry}"))?;

        // Reject typo'd overrides up front: every named field must be
        // an actual delta key, or the user is resolving a phantom.
        for (key, _) in overrides {
            let known = payload
                .entry_conflicts
                .iter()
                .any(|c| c.field_deltas.iter().any(|d| &d.key == key));
            anyhow::ensure!(
                known,
                "--field {key}: no such field delta in this conflict (see show-conflict)"
            );
        }

        let resolution = resolution_choosing(&payload, side, overrides);

        if let Some(title) = while_open.create {
            self.create_entry(title, String::new(), String::new(), None, None)?;
        }
        if let Some(notes) = while_open.notes {
            let update = EngineEntryUpdate {
                title: None,
                username: None,
                url: None,
                notes: Some(notes),
                password: None,
                icon: None,
                expires_at: None,
            };
            self.update_entry(&entry, update)?;
        }
        if let Some(peer) = while_open.ingest {
            self.ingest_peer(DEFAULT_PEER_OWNER.to_owned(), &peer, self.password.clone())
                .await?;
        }

        self.engine
            .apply_conflict_resolution(payload.id, resolution)
            .await
            .map_err(|e| anyhow::anyhow!("apply_conflict_resolution: {e:?}"))?;
        println!("resolved {entry} choosing {side:?} and saved to disk");
        Ok(())
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        let _ = self.engine.close();
    }
}

/// What `resolve` does to the mirror between opening the resolver and
/// applying the choice.
struct WhileResolverOpen {
    /// Title of an entry to create.
    create: Option<String>,
    /// Notes to set on the held entry.
    notes: Option<String>,
    /// A peer copy to ingest.
    ingest: Option<PathBuf>,
}

/// UUID of `engine`'s root group (the parentless node).
fn root_group_uuid(engine: &Engine) -> Result<String> {
    engine
        .group_tree()
        .map_err(|e| anyhow::anyhow!("group_tree: {e:?}"))?
        .into_iter()
        .find(|g| g.parent_uuid.is_none())
        .map(|g| g.uuid)
        .ok_or_else(|| anyhow::anyhow!("vault has no root group"))
}

/// Parse `--put NAME=VALUE` specs into attachments. `VALUE` is the bytes
/// inline, unless it starts with `@`, when the rest is a path whose bytes
/// are read (for content too large to pass on the command line). keyhole
/// drives throwaway test vaults only, so any path is the scenario's own.
fn parse_put_specs(put: &[String]) -> Result<Vec<NewAttachment>> {
    put.iter()
        .map(|spec| {
            let (name, value) = spec
                .split_once('=')
                .context("--put takes NAME=VALUE (or NAME=@PATH)")?;
            let bytes = match value.strip_prefix('@') {
                Some(path) => std::fs::read(path)
                    .with_context(|| format!("reading attachment bytes from {path}"))?,
                None => value.as_bytes().to_vec(),
            };
            Ok(NewAttachment {
                name: name.to_owned(),
                bytes,
            })
        })
        .collect()
}

/// Create an entry in `engine` under `group` (root if `None`); returns its
/// UUID.
fn create_entry_in(
    engine: &Engine,
    title: String,
    username: String,
    entry_password: String,
    group: Option<String>,
    expires_at: Option<i64>,
) -> Result<String> {
    let group_uuid = match group {
        Some(g) => g,
        None => root_group_uuid(engine)?,
    };
    engine
        .create_entry(
            group_uuid,
            NewEntryFields {
                title,
                username,
                url: String::new(),
                notes: String::new(),
                password: entry_password,
                icon: IconRef::Builtin { index: 0 },
                expires_at,
                custom_fields: Vec::new(),
                tags: Vec::new(),
            },
        )
        .map_err(|e| anyhow::anyhow!("create_entry: {e:?}"))
}

/// Create an entry titled `title` through a second engine opened on
/// `vault`'s mirror, as another process sharing the mirror would, on its
/// own connection. It writes the mirror only, never the file. A failure is
/// a broken scenario, so it panics rather than letting the run pass without
/// testing anything.
fn sidecar_create_entry(vault: &Path, title: String) {
    let sidecar = Engine::open(
        mirror_db_for(vault).to_string_lossy().into_owned(),
        Arc::new(FixedDbKey),
        Arc::new(FixedProtector),
    )
    .expect("open a second engine on the mirror");
    let uuid = create_entry_in(&sidecar, title, String::new(), String::new(), None, None)
        .expect("create an entry through the second engine");
    eprintln!("note: a second engine on the mirror created entry {uuid}");
}

/// The vault's persistent mirror directory: `<vault-path>.mirror`.
/// Path-keyed so two copies of a vault (a "device" and its "peer") get
/// independent mirrors — two peers for free in conflict scenarios.
fn mirror_dir_for(vault: &Path) -> PathBuf {
    let mut os = vault.as_os_str().to_owned();
    os.push(".mirror");
    PathBuf::from(os)
}

/// The vault's persistent mirror DB file: `<vault>.mirror/mirror.sqlite`.
/// The one place the mirror filename is spelled, shared by `Session::open`
/// (which opens it) and `purge_vault` (which destroys it).
pub(crate) fn mirror_db_for(vault: &Path) -> PathBuf {
    mirror_dir_for(vault).join("mirror.sqlite")
}

/// Render a park-reconcile outcome. `label` names the operation; the
/// parked-conflict UUIDs print one per line for scenario grep.
/// Print entry summaries the way `list` and `search` present them: one
/// `uuid  title  <username>` line per row (machine-greppable), then a
/// `\nN <noun>` count footer; `empty` alone when there are no rows.
fn print_summaries(
    rows: &[keys_ffi::EngineEntrySummary],
    empty: &str,
    singular: &str,
    plural: &str,
) {
    if rows.is_empty() {
        println!("{empty}");
        return;
    }
    for e in rows {
        let user = if e.username.is_empty() {
            String::new()
        } else {
            format!("  <{}>", e.username)
        };
        println!("{}  {}{user}", e.uuid, e.title);
    }
    let noun = if rows.len() == 1 { singular } else { plural };
    println!("\n{} {noun}", rows.len());
}

fn print_park_result(label: &str, r: &ParkConflictsResultFfi) {
    match r {
        ParkConflictsResultFfi::NoChange => println!("{label}: no change"),
        ParkConflictsResultFfi::Applied {
            applied,
            parked,
            needs_write_back,
        } => {
            println!(
                "{label}: entries +{} ~{} -{} moved {}; groups +{} ~{} -{} moved {}; history pruned {}",
                applied.entries_added,
                applied.entries_updated,
                applied.entries_deleted,
                applied.entries_moved,
                applied.groups_added,
                applied.groups_updated,
                applied.groups_deleted,
                applied.groups_moved,
                applied.history_pruned,
            );
            println!(
                "write-back: {}",
                if *needs_write_back {
                    "needed"
                } else {
                    "not needed"
                }
            );
            for u in &parked.entries_with_parked_conflict {
                println!("parked conflict: {u}");
            }
            for u in &parked.entries_restored_from_deletion {
                println!("restored from deletion: {u}");
            }
            for n in &parked.attachments_kept_both {
                println!("attachment kept both: {n}");
            }
        }
    }
}

/// Stderr twin of [`print_park_result`] for open-time reconciles, so
/// verb stdout stays parseable.
fn eprint_sync_outcome(o: &SyncWithDiskFfi) {
    match o {
        SyncWithDiskFfi::FreshIngest | SyncWithDiskFfi::UpToDate => {}
        SyncWithDiskFfi::NoChange => eprintln!("note: reconcile found no change"),
        SyncWithDiskFfi::Applied {
            applied,
            parked,
            wrote_back,
        } => {
            eprintln!(
                "note: reconcile applied entries +{} ~{} -{}; parked {} conflict(s); write-back {}",
                applied.entries_added,
                applied.entries_updated,
                applied.entries_deleted,
                parked.entries_with_parked_conflict.len(),
                if *wrote_back { "needed" } else { "not needed" },
            );
        }
    }
}

/// Print a conflict payload: both sides' title/username plus delta
/// keys/kinds, and with `fields` each side's custom fields as the payload
/// gives them. No other field *value* is printed: a `Password` delta shows
/// as its key only.
fn print_conflict_payload(p: &ConflictPayloadFfi, fields: bool) {
    println!("conflict id: {}", p.id);
    for c in &p.entry_conflicts {
        println!("entry {}", c.entry_uuid);
        println!(
            "  local:  title={:?} username={:?}",
            c.local.title, c.local.username
        );
        println!(
            "  remote: title={:?} username={:?}",
            c.remote.title, c.remote.username
        );
        if fields {
            for (side, snapshot) in [("local", &c.local), ("remote", &c.remote)] {
                for f in &snapshot.custom_fields {
                    if f.is_protected && f.value.is_empty() {
                        println!("  {side} {} withheld", f.name);
                    } else {
                        println!("  {side} {}={}", f.name, f.value);
                    }
                }
            }
        }
        for d in &c.field_deltas {
            println!("  field {}: {:?}", d.key, d.kind);
        }
        for a in &c.attachment_deltas {
            println!("  attachment {}: {:?}", a.name, a.kind);
        }
        if c.icon_delta.is_some() {
            println!("  icon differs");
        }
        for s in &c.settled {
            match s {
                SettledPartFfi::Field { key, kept } => println!("  settled field {key}: {kept:?}"),
                SettledPartFfi::Attachment { name, kept } => {
                    println!("  settled attachment {name}: {kept:?}");
                }
                SettledPartFfi::Icon { kept } => println!("  settled icon: {kept:?}"),
                other => println!("  settled {other:?}"),
            }
        }
    }
    for d in &p.delete_edit_conflicts {
        println!("delete-vs-edit {}", d.entry_uuid);
    }
}

/// Parse a `local` / `remote` CLI token.
fn parse_side(s: &str) -> Result<ConflictSideFfi> {
    match s {
        "local" => Ok(ConflictSideFfi::Local),
        "remote" => Ok(ConflictSideFfi::Remote),
        other => anyhow::bail!("side must be local or remote, got {other}"),
    }
}

/// Build a [`ResolutionFfi`] that takes `side` for every delta in the
/// payload — each field (unless named in `overrides`), each attachment
/// (KeepLocal/KeepRemote), the icon, and delete-vs-edit (local → keep
/// edit, remote → accept delete).
fn resolution_choosing(
    p: &ConflictPayloadFfi,
    side: ConflictSideFfi,
    overrides: &[(String, ConflictSideFfi)],
) -> ResolutionFfi {
    // keyhole only ever constructs Local/Remote (see the --choose
    // parse); the wildcard arms satisfy the upstream #[non_exhaustive]
    // and should stay unreachable until keyhole maps a new variant.
    let attachment_kind = match side {
        ConflictSideFfi::Local => AttachmentChoiceKindFfi::KeepLocal,
        ConflictSideFfi::Remote => AttachmentChoiceKindFfi::KeepRemote,
        _ => unreachable!("ConflictSideFfi variant keyhole doesn't map"),
    };
    let delete_edit_choice = match side {
        ConflictSideFfi::Local => DeleteEditChoiceFfi::KeepLocal,
        ConflictSideFfi::Remote => DeleteEditChoiceFfi::AcceptRemoteDelete,
        _ => unreachable!("ConflictSideFfi variant keyhole doesn't map"),
    };

    let mut field_choices = Vec::new();
    let mut attachment_choices = Vec::new();
    let mut icon_choices = Vec::new();
    for c in &p.entry_conflicts {
        if !c.field_deltas.is_empty() {
            field_choices.push(EntryFieldChoiceFfi::new(
                c.entry_uuid.clone(),
                c.field_deltas
                    .iter()
                    .map(|d| {
                        let chosen = overrides
                            .iter()
                            .find(|(k, _)| *k == d.key)
                            .map_or(side, |(_, s)| *s);
                        FieldChoiceFfi::new(d.key.clone(), chosen)
                    })
                    .collect(),
            ));
        }
        if !c.attachment_deltas.is_empty() {
            attachment_choices.push(EntryAttachmentChoiceFfi::new(
                c.entry_uuid.clone(),
                c.attachment_deltas
                    .iter()
                    .map(|a| AttachmentChoiceFfi::new(a.name.clone(), attachment_kind.clone()))
                    .collect(),
            ));
        }
        if c.icon_delta.is_some() {
            icon_choices.push(EntryIconChoiceFfi::new(c.entry_uuid.clone(), side));
        }
    }
    let delete_edit = p
        .delete_edit_conflicts
        .iter()
        .map(|d| DeleteEditChoiceEntryFfi::new(d.entry_uuid.clone(), delete_edit_choice))
        .collect();

    ResolutionFfi::new(field_choices, attachment_choices, icon_choices, delete_edit)
}

/// Create a fresh empty vault via the same FFI entry point the GUI uses
/// (`keys_ffi::create_vault`; no `Vault` handle — the new file opens
/// through the same `Engine` path as any existing vault).
///
/// With `--uuid-seed` + `--at` the root group + recycle-bin ids and
/// creation timestamps are pinned (via `create_vault_deterministic`)
/// so a fuzz run replays byte-for-byte; without them the production path
/// mints random ids under the system clock. `--uuid-seed` requires `--at`,
/// matching the engine-open contract. `--keyfile` composes with both.
async fn create_vault(
    vault: &Path,
    password: &str,
    clock_ms: Option<i64>,
    uuid_seed: Option<u64>,
    keyfile: Option<&Path>,
) -> Result<()> {
    anyhow::ensure!(
        !vault.exists(),
        "refusing to overwrite existing file: {}",
        vault.display()
    );
    // Mint the keyfile at its path if it doesn't exist yet (keyhole stands in
    // for a client that mints + stores one); an existing file is used as-is,
    // which also lets a scenario point `create` at a foreign client's keyfile.
    let keyfile_bytes = match keyfile {
        Some(p) => Some(ensure_keyfile(p)?),
        None => None,
    };
    let path = vault.to_string_lossy().into_owned();
    match (clock_ms, uuid_seed) {
        (Some(ms), Some(seed)) => {
            ffi_create_vault_deterministic(
                path,
                password.to_owned(),
                keyfile_bytes,
                "keyhole".to_owned(),
                Some(Arc::new(FixedProtector)),
                None,
                seed,
                ms,
            )
            .await
            .map_err(|e| anyhow::anyhow!("create_vault_deterministic: {e:?}"))?;
        }
        (None, Some(_)) => anyhow::bail!("--uuid-seed requires --at on create"),
        (_, None) => {
            ffi_create_vault(
                path,
                password.to_owned(),
                keyfile_bytes,
                "keyhole".to_owned(),
                Some(Arc::new(FixedProtector)),
                None,
            )
            .await
            .map_err(|e| anyhow::anyhow!("create_vault: {e:?}"))?;
        }
    }
    println!("created {}", vault.display());
    Ok(())
}

/// What a delete may do, from whether the user was told it goes to the bin.
fn permanent_delete(expect_bin: bool) -> keys_ffi::PermanentDelete {
    if expect_bin {
        keys_ffi::PermanentDelete::Refuse
    } else {
        keys_ffi::PermanentDelete::Allow
    }
}

/// Destroy a vault's LOCAL-device data: its persistent `SQLCipher`
/// mirror sidecar and the mirror's DB key. The teardown a client drives
/// when a vault is *removed* from the device.
///
/// The source KDBX is deliberately NOT touched — purge is local-only
/// (removing a vault from a device is not the same as deleting it), so
/// after a purge the canonical vault still opens and a reopen re-ingests
/// it from scratch into a fresh mirror.
///
/// Drives the same path-based `keys_ffi::purge_vault_local_data` the GUI
/// clients drive — no engine is opened (keyhole runs one verb per
/// process, so nothing holds the mirror open). keyhole has no real
/// keystore to inspect, so it passes a [`RecordingDbKey`] and asserts
/// its `delete_db_key` fired — proving the engine drove BOTH halves
/// (sidecar-file deletion AND key deletion), not just the files. The
/// honest "is the local copy really gone?" proof — the sidecar file
/// vanished, a fresh process must re-ingest — lives in the scenario.
fn purge_vault(vault: &Path) -> Result<()> {
    anyhow::ensure!(vault.exists(), "vault not found: {}", vault.display());
    let mirror_db = mirror_db_for(vault);

    let provider = Arc::new(RecordingDbKey::new());
    let deleted = provider.deletion_flag();

    let sidecars_removed =
        purge_vault_local_data(mirror_db.to_string_lossy().into_owned(), provider)
            .map_err(|e| anyhow::anyhow!("purge: {e:?}"))?;

    // keyhole's keystore stand-in: the purge must have called
    // delete_db_key, or the key-deletion half of teardown is missing.
    let key_deleted = deleted.load(Ordering::SeqCst);
    anyhow::ensure!(
        key_deleted,
        "purge did not invoke delete_db_key — the key-deletion half of teardown is missing"
    );
    // keyhole always seeds a real mirror before purging, so a zero count
    // means db_path resolved to nothing on disk — a regression here, not
    // a benign already-purged re-run.
    anyhow::ensure!(
        sidecars_removed > 0,
        "purge removed no sidecar files — db_path resolved to nothing on disk (mis-targeted purge)"
    );

    println!("db-key-deleted: {key_deleted}");
    println!("sidecars-removed: {sidecars_removed}");
    println!("purged local data for {}", vault.display());
    Ok(())
}

/// The damages `forge-tree` applies; see `Command::ForgeTree`.
struct TreeDamage<'a> {
    bin_at_root: bool,
    root_uuid_on: Option<&'a str>,
    repeat_names_on: Option<&'a str>,
}

/// See `Command::ForgeTree`.
fn forge_tree(
    vault: &Path,
    out: &Path,
    password: &str,
    clock_ms: Option<i64>,
    damage: &TreeDamage<'_>,
) -> Result<()> {
    use keepass_core::CompositeKey;
    use keepass_core::kdbx::Kdbx;
    use keepass_core::model::{Entry, Group};

    fn find_mut(group: &mut Group, id: uuid::Uuid) -> Option<&mut Group> {
        if group.id.0 == id {
            return Some(group);
        }
        group.groups.iter_mut().find_map(|g| find_mut(g, id))
    }
    fn find_entry_mut(group: &mut Group, id: uuid::Uuid) -> Option<&mut Entry> {
        if let Some(entry) = group.entries.iter_mut().find(|e| e.id.0 == id) {
            return Some(entry);
        }
        group.groups.iter_mut().find_map(|g| find_entry_mut(g, id))
    }

    let TreeDamage {
        bin_at_root,
        root_uuid_on,
        repeat_names_on,
    } = *damage;
    anyhow::ensure!(
        bin_at_root || root_uuid_on.is_some() || repeat_names_on.is_some(),
        "name at least one damage to forge"
    );
    let at = match clock_ms {
        Some(ms) => chrono::DateTime::from_timestamp_millis(ms).context("--at is out of range")?,
        None => chrono::Utc::now(),
    };
    let mut kdbx = Kdbx::open(vault)
        .with_context(|| format!("open {}", vault.display()))?
        .read_header()
        .context("read outer header")?
        .unlock(&CompositeKey::from_password(password.as_bytes()))
        .context("unlock")?;
    let mut forged = kdbx.vault().clone();
    let root = forged.root.id;
    if bin_at_root {
        forged.meta.recycle_bin_enabled = true;
        forged.meta.recycle_bin_uuid = Some(root);
        forged.meta.recycle_bin_changed = Some(at);
    }
    if let Some(target) = root_uuid_on {
        let target = uuid::Uuid::parse_str(target).context("--root-uuid-on is not a UUID")?;
        anyhow::ensure!(target != root.0, "--root-uuid-on names the root itself");
        let group = find_mut(&mut forged.root, target).context("no group with that UUID")?;
        group.id = root;
        group.times.location_changed = Some(at);
    }
    if let Some(target) = repeat_names_on {
        let target = uuid::Uuid::parse_str(target).context("--repeat-names-on is not a UUID")?;
        let entry = find_entry_mut(&mut forged.root, target).context("no entry with that UUID")?;
        anyhow::ensure!(
            entry.custom_fields.len() >= 2 && entry.attachments.len() >= 2,
            "--repeat-names-on needs an entry with two custom fields and two attachments"
        );
        let field_name = entry.custom_fields[0].key.clone();
        for field in &mut entry.custom_fields {
            field.key.clone_from(&field_name);
            field.protected = true;
        }
        let attachment_name = entry.attachments[0].name.clone();
        for attachment in &mut entry.attachments {
            attachment.name.clone_from(&attachment_name);
        }
    }
    kdbx.replace_vault(forged);
    let bytes = kdbx.save_to_bytes().context("save")?;
    std::fs::write(out, bytes).with_context(|| format!("write {}", out.display()))?;
    println!("forged {} from {}", out.display(), vault.display());
    Ok(())
}

/// The `forge-kdf` verb: copy `vault` to `out` with the outer header's KDF
/// work parameters replaced and a KDBX4 header's unkeyed SHA-256 recomputed
/// to match; everything else — salt, payload, header HMAC — byte-for-byte.
/// Refuses an override for the other KDF family, so a typo can't produce a
/// copy that differs in nothing.
fn forge_kdf(
    vault: &Path,
    out: &Path,
    argon2_memory_mib: Option<u64>,
    argon2_iterations: Option<u64>,
    aes_rounds: Option<u64>,
) -> Result<()> {
    use keepass_core::format::{FileSignature, KdfParams, VersionFields, compute_header_hash};
    use keepass_core::kdbx::Kdbx;

    let read = Kdbx::open(vault)
        .with_context(|| format!("open {}", vault.display()))?
        .read_header()
        .context("read outer header")?;
    let mut header = read.header().clone();
    let mut params = header
        .decode_kdf_params()
        .context("decode KDF parameters")?;
    match &mut params {
        KdfParams::Argon2 {
            memory_bytes,
            iterations,
            ..
        } => {
            anyhow::ensure!(aes_rounds.is_none(), "--aes-rounds on an Argon2 vault");
            if let Some(mib) = argon2_memory_mib {
                *memory_bytes = mib
                    .checked_mul(1024 * 1024)
                    .context("--argon2-memory-mib overflows a byte count")?;
            }
            if let Some(passes) = argon2_iterations {
                *iterations = passes;
            }
        }
        KdfParams::AesKdf { rounds, .. } => {
            anyhow::ensure!(
                argon2_memory_mib.is_none() && argon2_iterations.is_none(),
                "--argon2-* on an AES-KDF vault"
            );
            if let Some(r) = aes_rounds {
                *rounds = r;
            }
        }
        other => anyhow::bail!("unsupported KDF family: {other:?}"),
    }
    match &mut header.version_fields {
        VersionFields::V4 { kdf_parameters, .. } => {
            *kdf_parameters = params
                .to_var_dictionary_blob()
                .context("encode KDF parameters")?;
        }
        VersionFields::V3 {
            transform_rounds, ..
        } => {
            let KdfParams::AesKdf { rounds, .. } = params else {
                anyhow::bail!("KDBX3 header with non-AES KDF parameters");
            };
            *transform_rounds = rounds;
        }
    }

    let mut bytes = read.header_bytes()[..FileSignature::LEN].to_vec();
    bytes.extend(header.write().context("write outer header")?);
    let mut payload = read.payload_bytes();
    if matches!(header.version_fields, VersionFields::V4 { .. }) {
        // A KDBX4 payload opens with the header's unkeyed SHA-256.
        let hash = compute_header_hash(&bytes);
        payload = &payload[hash.len()..];
        bytes.extend_from_slice(&hash);
    }
    bytes.extend_from_slice(payload);
    std::fs::write(out, bytes).with_context(|| format!("write {}", out.display()))?;
    println!("forged {} (KDF: {params:?})", out.display());
    Ok(())
}

/// Discard a vault's stale local mirror sidecar and rebuild it from the
/// canonical KDBX, KEEPING the mirror's DB key (the post-open arm of the
/// self-heal — the SE/session-key case). Drives the engine-owned
/// `rebuild_vault_local_data`, which discards the sidecar files, re-opens
/// a fresh mirror under the *same* key, and re-ingests from the KDBX under
/// the master password (so a wrong password fails closed here, just as at
/// a normal open).
///
/// The open-time arm (a wiped/rotated *DB* key) needs no verb — it runs
/// automatically inside every `Session::open`. This verb exists for the
/// post-open arm a real client triggers off its SE-failure signal, which
/// is not observable at open.
async fn rebuild_vault(vault: &Path, password: &str, keyfile: Option<Vec<u8>>) -> Result<()> {
    anyhow::ensure!(vault.exists(), "vault not found: {}", vault.display());
    let mirror_db = mirror_db_for(vault);

    let sidecars_discarded = rebuild_vault_local_data(
        mirror_db.to_string_lossy().into_owned(),
        vault.to_string_lossy().into_owned(),
        password.to_owned(),
        keyfile,
        Arc::new(FixedDbKey),
        Arc::new(FixedProtector),
        kdf::approved(),
    )
    .await
    .map_err(|e| anyhow::anyhow!("rebuild: {e:?}"))?;

    println!("rebuilt: true");
    println!("sidecars-discarded: {sidecars_discarded}");
    println!("rebuilt local mirror for {} from kdbx", vault.display());
    Ok(())
}

/// Read a keyfile's bytes, minting a fresh `.keyx` at `path` if it
/// does not yet exist. keyhole has no keychain, so it stands in for a client by
/// minting the keyfile to a file (via [`keys_ffi::generate_keyfile`]) and
/// reading it back. An existing file is used verbatim — which lets a scenario
/// point keyhole at a foreign client's keyfile to prove interop.
fn ensure_keyfile(path: &Path) -> Result<Vec<u8>> {
    if path.exists() {
        std::fs::read(path).with_context(|| format!("read keyfile {}", path.display()))
    } else {
        let bytes =
            keys_ffi::generate_keyfile().map_err(|e| anyhow::anyhow!("generate_keyfile: {e:?}"))?;
        std::fs::write(path, &bytes)
            .with_context(|| format!("write keyfile {}", path.display()))?;
        Ok(bytes)
    }
}

/// Write the mirror of `vault`, whose own file may be gone, to a new .kdbx.
/// Opens the mirror without [`Session`], which needs the file.
async fn save_as(
    vault: &Path,
    new_path: &Path,
    password: String,
    keyfile: Option<Vec<u8>>,
    becomes_vault_file: bool,
) -> Result<()> {
    let mirror_db = mirror_db_for(vault);
    anyhow::ensure!(mirror_db.exists(), "no mirror for {}", vault.display());
    let engine = Engine::open(
        mirror_db.to_string_lossy().into_owned(),
        Arc::new(FixedDbKey),
        Arc::new(FixedProtector),
    )
    .map_err(|e| anyhow::anyhow!("engine open: {e:?}"))?;
    engine
        .save_to_new_kdbx(
            new_path.to_string_lossy().into_owned(),
            password,
            keyfile,
            becomes_vault_file,
            None,
        )
        .await
        .map_err(|e| anyhow::anyhow!("save_to_new_kdbx: {e:?}"))?;
    println!("saved {} as {}", vault.display(), new_path.display());
    engine.close().map_err(|e| anyhow::anyhow!("close: {e:?}"))
}

/// Verify a picked KDBX file against an `expected` root-group UUID — the
/// recovery-flow guard, headless. Calls the `keys-ffi` `verify_vault_identity`
/// seam (a pure read — no mirror) and surfaces its verdict on stdout
/// + the exit code:
///
/// - `match`         → prints `match`, exits 0 (the same vault; proceed);
/// - `mismatch`      → prints `mismatch`, exits non-zero (a DIFFERENT vault);
/// - `undecryptable` → prints `undecryptable`, exits non-zero — ambiguous
///   (wrong file, a genuine vault re-keyed since this credential was cached,
///   or damage that can't be told from a wrong key), which a real consumer
///   resolves by re-deriving, not by declaring a different vault;
/// - `unreadable`    → prints `unreadable`, exits non-zero — a KDBX4 file
///   damaged past its keyed header HMAC, header damage detected without the
///   key, or a KDBX3 header field holding the wrong value, which no
///   credential will open.
///
/// Only `match` exits 0, so a consumer keying off the exit code can never read
/// a reject as success. A missing / non-KDBX file errors (exit non-zero).
fn verify_identity(
    picked: &Path,
    expected: &str,
    password: &str,
    keyfile: Option<Vec<u8>>,
) -> Result<()> {
    anyhow::ensure!(
        picked.exists(),
        "picked file not found: {}",
        picked.display()
    );
    let verdict = verify_vault_identity(
        picked.to_string_lossy().into_owned(),
        password.to_owned(),
        keyfile,
        expected.to_owned(),
        kdf::approved(),
    )
    .map_err(|e| anyhow::anyhow!("verify: {e}"))?;
    match verdict {
        VaultIdentityVerdict::Match => {
            println!("match");
            Ok(())
        }
        VaultIdentityVerdict::Mismatch => {
            println!("mismatch");
            anyhow::bail!("picked file is a different vault (root-group UUID mismatch)");
        }
        VaultIdentityVerdict::Undecryptable => {
            println!("undecryptable");
            anyhow::bail!(
                "picked file did not decrypt under the supplied credential — wrong file, \
                 damage that can't be told from a wrong key, or a genuine vault re-keyed \
                 since this credential was cached"
            );
        }
        VaultIdentityVerdict::Unreadable => {
            println!("unreadable");
            anyhow::bail!("picked file is a KDBX file that couldn't be read: damaged or malformed");
        }
    }
}

fn read_password(var: &str) -> Result<String> {
    std::env::var(var).map_err(|_| {
        anyhow::anyhow!(
            "master password not set: export {var}=… (keyhole reads it from the \
             environment so it never lands in argv or shell history)"
        )
    })
}
