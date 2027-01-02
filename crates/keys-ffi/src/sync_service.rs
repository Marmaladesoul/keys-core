//! The sync lifecycle across the FFI: [`SyncService`] wraps
//! [`keys_sync::SyncService`] over the iroh transport.
//!
//! The client says which vaults it wants synced and hands over an unlocked
//! [`Engine`] while a vault is unlocked; the core does the rest — binding
//! the node, opening documents, publishing every file the engine vouches
//! for, fetching and merging peers' copies — and reports through
//! [`SyncStatusObserver`] and [`SyncService::status`].
//!
//! The client supplies four things the core can't own: the vault files
//! ([`SyncVaultFiles`]), their key factors ([`SyncVaultKeys`]), the node's
//! secret and the device's sync keys ([`SyncIdentityStore`]), and somewhere to
//! report ([`SyncStatusObserver`]).
//!
//! Ids cross as bytes: vaults by the client's own id string, documents,
//! devices, nodes and content hashes as their 32 bytes.

use std::path::PathBuf;
use std::sync::Arc;

use keys_iroh_sync::IrohBinder;
use keys_sync as ks;
use zeroize::Zeroizing;

use crate::account::DeviceSyncKeys;
use crate::engine::Engine;
use crate::engine_error::EngineError;
use crate::fleet::PeerHead;
use crate::sync_engine::{SyncVaultEngine, failure};
use keys_pairing::vault_seal::KEYFILE_KEY_BYTES;

// ---------------------------------------------------------------------------
// Host traits the client implements
// ---------------------------------------------------------------------------

/// A vault file as read: its bytes and its stat.
#[derive(uniffi::Record)]
pub struct SyncVaultFileSnapshot {
    pub bytes: Vec<u8>,
    pub mtime_ms: i64,
    pub size: u64,
}

/// Why a vault file couldn't be read.
#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum SyncVaultFileError {
    #[error("the vault file isn't available")]
    Unavailable,
    #[error("access to the vault file was denied")]
    Denied,
    #[error("the vault file couldn't be read ({code})")]
    Failed { code: u32 },
}

/// The vault files the client holds. The core reads one to publish it, and
/// only ever publishes bytes that hash to what the engine vouched for.
#[uniffi::export(with_foreign)]
pub trait SyncVaultFiles: Send + Sync {
    /// The file of the vault with id `vault_id`, read once.
    ///
    /// # Errors
    /// [`SyncVaultFileError`].
    fn read(&self, vault_id: String) -> Result<SyncVaultFileSnapshot, SyncVaultFileError>;
}

/// A vault's key factors. Secrets: the core scrubs its copy after use.
#[derive(uniffi::Record)]
pub struct SyncVaultKeyFactors {
    pub password: Vec<u8>,
    pub keyfile: Option<Vec<u8>>,
}

/// What a vault opens with in the account, as sealed to this device: what a
/// re-key ([`SyncService::rekeyed_factors`]) or a switch-on
/// ([`SyncService::switched_on_factors`]) changes this device's copy to.
/// Secrets: never log one (a binding may print a record whole).
#[derive(uniffi::Record)]
pub struct SyncSealedFactors {
    /// The keyfile, as a `KeePass` `.keyx` file's contents: every member's
    /// is the same.
    pub keyfile: Vec<u8>,
    /// The master password, as UTF-8 bytes, or `None` where no record of it
    /// that opens has reached this device: the copy keeps the password it
    /// has.
    pub password: Option<Vec<u8>>,
}

impl From<ks::SealedFactors> for SyncSealedFactors {
    fn from(sealed: ks::SealedFactors) -> Self {
        let keyfile = Zeroizing::new(keepass_core::keyfile_to_keyx_v2(&sealed.keyfile_key));
        Self {
            keyfile: keyfile.as_bytes().to_vec(),
            password: sealed.password.map(|password| password.to_vec()),
        }
    }
}

/// Why a vault's key factors couldn't be had.
#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum SyncVaultKeyError {
    #[error("the vault key is locked")]
    Locked,
    #[error("no key is saved for the vault")]
    NotFound,
    #[error("the vault key couldn't be read ({code})")]
    Failed { code: u32 },
}

/// Where the core gets a vault's key factors, to merge a peer's copy into
/// an unlocked vault, to give the account's other devices its keyfile and
/// password, and to tell whether the vault has a keyfile: only a
/// vault with one is synced. Take a keyfile away only by answering without
/// it from before the vault's file is saved without it.
#[uniffi::export(with_foreign)]
pub trait SyncVaultKeys: Send + Sync {
    /// The key factors of the vault with id `vault_id`.
    ///
    /// # Errors
    /// [`SyncVaultKeyError`].
    fn vault_key(&self, vault_id: String) -> Result<SyncVaultKeyFactors, SyncVaultKeyError>;
}

/// Why the identity store failed.
#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum SyncIdentityError {
    #[error("the identity store is locked")]
    Locked,
    #[error("the identity store failed ({code})")]
    Failed { code: u32 },
}

/// Where the node's secret and this device's sync keys live.
#[uniffi::export(with_foreign)]
pub trait SyncIdentityStore: Send + Sync {
    /// The node's secret, if one was stored. A secret: don't log it.
    ///
    /// # Errors
    /// [`SyncIdentityError`].
    fn load_node_secret(&self) -> Result<Option<Vec<u8>>, SyncIdentityError>;

    /// Stores a fresh node secret, replacing none: the core only stores one
    /// when [`Self::load_node_secret`] had none.
    ///
    /// # Errors
    /// [`SyncIdentityError`].
    fn store_node_secret(&self, secret: Vec<u8>) -> Result<(), SyncIdentityError>;

    /// This device's sync keys, once it is enrolled in an account; `None`
    /// until then, and the node waits.
    ///
    /// # Errors
    /// [`SyncIdentityError`].
    fn device_keys(&self) -> Result<Option<Arc<DeviceSyncKeys>>, SyncIdentityError>;
}

/// Where the core reports. Called from the core's own threads: cheap, and
/// never calling back into the service.
#[uniffi::export(with_foreign)]
pub trait SyncStatusObserver: Send + Sync {
    /// A vault's status changed (`Some`), or the node's (`None`); read it
    /// with [`SyncService::status`] or [`SyncService::node_status`]. Called
    /// only when something changed, never on a schedule: a client that
    /// must try something again later (after
    /// [`SyncVerbError::VaultBusy`], say) keeps its own timer.
    fn status_changed(&self, vault_id: Option<String>);

    /// One line of the activity log. It names no secret, and vaults and
    /// peers only by short tokens.
    fn activity(&self, activity: SyncActivity);
}

// ---------------------------------------------------------------------------
// What the client asks for
// ---------------------------------------------------------------------------

/// A vault the client wants synced, or wants left.
#[derive(Debug, Clone, uniffi::Record)]
pub struct SyncVaultWanted {
    pub vault_id: String,
    /// The vault's document, once it has one.
    pub doc_id: Option<Vec<u8>>,
    pub enabled: bool,
    /// The vault's id in the account's vault index, once the vault has one
    /// ([`SyncService::index_vault`], [`SyncService::take_part`]): the core
    /// acts on the index's entry for the vault's document (its standing, a
    /// release) only when it is this vault's.
    #[uniffi(default = None)]
    pub fleet_vault_id: Option<Vec<u8>>,
}

/// Something the client noticed that may make a round worth running now.
#[derive(Debug, Clone, uniffi::Enum)]
pub enum SyncNudge {
    ScreenUnlocked,
    /// Also to be given when the device wakes.
    NetworkChanged,
    AppForeground,
    AppBackground,
    FileMayHaveChanged {
        vault_id: String,
    },
}

/// What a merge or an adoption did.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum SyncIngestOutcome {
    /// It changed the vault; the client's save path writes it out.
    Merged,
    /// It changed nothing.
    NoChange,
    /// It merged and parked conflicts for the user; the client's save path
    /// writes it out.
    ParkedConflicts,
    /// It held conflicts for the user and changed nothing else.
    ConflictsHeld,
}

/// What the account holds the most it may of: nothing more of it can be
/// added. An account already past one goes on opening, syncing and
/// removing; only adding is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum SyncAccountFull {
    /// It has the most devices it may (16).
    Devices,
    /// It indexes the most vaults it may (50).
    Vaults,
    /// It holds the most entries about People it may (200, each Person
    /// counting for four at least). Someone removed counts for one until a
    /// device is next removed.
    People,
}

impl From<keys_account::fleet::AccountFull> for SyncAccountFull {
    fn from(full: keys_account::fleet::AccountFull) -> Self {
        match full {
            keys_account::fleet::AccountFull::Devices => Self::Devices,
            keys_account::fleet::AccountFull::Vaults => Self::Vaults,
            keys_account::fleet::AccountFull::People => Self::People,
        }
    }
}

/// Whether a removal finished.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum SyncRemoval {
    Done,
    /// The document is still being dropped; the core finishes it later.
    Pending,
}

impl From<ks::Removal> for SyncRemoval {
    fn from(removal: ks::Removal) -> Self {
        match removal {
            ks::Removal::Done => Self::Done,
            ks::Removal::Pending => Self::Pending,
        }
    }
}

// ---------------------------------------------------------------------------
// Status
// ---------------------------------------------------------------------------

/// Why the node, or a vault, is waiting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum SyncWaitReason {
    IdentityLocked,
    IdentityFailed,
    NotEnrolled,
    Offline,
    BindFailed,
    OpenFailed,
    Suspended,
    StateUnavailable,
}

/// A peer of a vault's document.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct SyncPeerPresence {
    pub node_id: Vec<u8>,
    pub connected: bool,
}

/// Where a vault's sync is.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum SyncPhase {
    Off,
    Starting,
    Running {
        peers: Vec<SyncPeerPresence>,
    },
    Waiting {
        reason: SyncWaitReason,
        retry_at_ms: Option<u64>,
    },
    NeedsPairing,
    Leaving,
    Removing,
}

/// Whether peers' copies are merged.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum SyncMergeStatus {
    UpToDate,
    PendingUnlock { heads: u32 },
    Merging,
}

/// Whether this device's copy is published.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum SyncPublishStatus {
    Current,
    Owed,
    /// The next unlock settles it, as the file changed since the engine last
    /// vouched for it. Or nothing has said, since the vault was opened,
    /// whether it opens here with the account's password: the client must ask
    /// ([`SyncService::current_password`]).
    WaitingForUnlock,
    AwaitingFirstMerge,
    /// Joined to take up a switch-on, or a re-key on the user's word
    /// ([`SyncService::take_up_vouched_rekey`]): nothing is published until
    /// a copy from another device merges, standing or not. Don't offer
    /// `establish` here as for `AwaitingFirstMerge`: nothing has shown the
    /// document holds this vault.
    AwaitingSwitchOnCopy,
    /// The account indexes this vault on another document now (a re-key
    /// moved it on): nothing more is published here; take up the re-key.
    MovedOn,
    /// The list names this vault by its id in the account, and the account
    /// hasn't been read since it was named (or none is named), it is
    /// moving to a new fleet document, or its latest read missed entries
    /// and doesn't index the vault here: nothing is published until a read
    /// of where the account now is shows the vault hasn't moved on. The
    /// hold lasts as long as the reason does: while the fleet document
    /// can't be read, while a move waits for the client to name it
    /// ([`SyncService::set_account`]), while an unfinished removal waits to
    /// be asked again, and for good on a successor this device can't open
    /// (it pairs with the account again).
    AwaitingFleetRead,
    /// The list names this vault by its id in the account, the account's
    /// latest read, complete, doesn't index that id at all, and it isn't
    /// the id this device handed out to index the vault under
    /// (`SyncIndexOutcome::ToName`, until a read shows it indexed): a move
    /// wrote the vault off (Remove Device or Lost or Stolen, by the user's
    /// choice or forced by whoever holds the old account identity key), the
    /// index dropped it, or the id isn't this account's. The document may
    /// be one a removed device still reads, so nothing more is published
    /// to it, no ticket for it is given (`share_ticket` refuses
    /// `NotInFleet`), and indexing it again under that id is refused
    /// (`SyncIndexRefused::NotHandedOut`). Merging goes on. Tell the user
    /// the vault left the account, and offer to sync it again
    /// (`SyncService::put_back_vault`: a new document and keyfile, which the
    /// other devices that hold it on this document take up by themselves).
    /// Never clear the vault's id to keep syncing it as it is: a vault the list names by no id is outside the account's
    /// checks, so it would publish to this document again. Derived from
    /// each read, the list and the id this device handed out (kept in the
    /// core's state file until a read shows it indexed), never stored
    /// itself: a read that indexes the id again lifts it, so a read of a fleet document that hasn't all
    /// arrived yet (just after naming a move, say) can show it for a while.
    NotIndexed,
    /// The vault opens without a keyfile, so its newest file isn't
    /// published (a synced copy would rest on the password alone). The core
    /// goes on merging the copies that open. A vault whose newest file was
    /// published before reports `Current` until its next save. Give the
    /// vault a keyfile: the save that does so publishes.
    KeyfileRequired,
    /// The vault's password here isn't the account's current one, so its
    /// newest file isn't published, and this device's last copy stays one the
    /// other devices can open. Merging goes on. Settle it with
    /// [`SyncService::current_password`].
    PasswordDiffers,
}

/// A peer's copy whose KDF settings wait for the user to adopt or decline.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct SyncPeerKdfChange {
    pub owner_device_id: Vec<u8>,
    /// The copy's content hash: what an adoption names.
    pub hash: Vec<u8>,
    pub proposed: String,
    /// Weaker than the vault's in some way: approving needs a fresh
    /// authentication (Touch ID or the password), not a tap.
    pub weakens: bool,
    /// Low-memory processes (`AutoFill`) couldn't open the vault afterwards.
    pub exceeds_constrained: bool,
    /// One of the account's own devices proposes stronger settings, within
    /// what every process can open: adopt them without asking, with
    /// [`SyncService::adopt_peer_kdf`] from the file-write funnel, showing
    /// nothing. False once such an adoption has failed: ask the user.
    pub adopt_without_asking: bool,
}

/// Why a peer's copy was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum SyncRefusalKind {
    VaultIdentityMismatch,
    TestVaultMarkerMismatch,
    KdfOutOfBounds,
    Repeated,
    AuthorMismatch,
    TooLarge,
    Malformed,
    KdfDeclined,
}

/// Why merging a peer's copy failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum SyncMergeFailure {
    WrongKeyForCopy,
    CopyMismatch,
    Engine { code: u32 },
    TimedOut,
    TempFile,
    Crashed,
    NotServed,
}

/// Why the vault file couldn't be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum SyncFileProblem {
    Unavailable,
    Denied,
    Failed { code: u32 },
    TimedOut,
}

/// Something about a vault's sync the user may need to know.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum SyncProblem {
    SendingPaused,
    RoundsFailing {
        node_id: Vec<u8>,
        since_ms: u64,
    },
    MergeFailed {
        owner_device_id: Vec<u8>,
        reason: SyncMergeFailure,
    },
    PeerCopyRefused {
        owner_device_id: Vec<u8>,
        kind: SyncRefusalKind,
    },
    VaultKeyUnavailable,
    VaultFileUnavailable {
        reason: SyncFileProblem,
    },
}

/// A vault's sync, as the user sees it.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct VaultSyncStatus {
    pub phase: SyncPhase,
    pub merge: SyncMergeStatus,
    pub publish: SyncPublishStatus,
    pub kdf_changes: Vec<SyncPeerKdfChange>,
    pub problems: Vec<SyncProblem>,
    pub last_merged_at_ms: Option<u64>,
    /// The copy this device's own head names, once it has published one:
    /// a holding's `own_head`.
    pub own_copy: Option<Vec<u8>>,
    /// What this device has merged from each current device, ascending by
    /// device id: a holding's `peer_heads`. A device is missing until a head
    /// of its is merged and saved (and after a restart, until the vault is
    /// unlocked and the head found again), and all are once the
    /// vault file is replaced by other contents: a holding then must not
    /// repeat what an earlier one said. `None` while a merge waits for
    /// the engine to save it: write no holding from it then.
    pub merged_copies: Option<Vec<PeerHead>>,
}

/// Where the node is.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum SyncNodePhase {
    Unbound,
    Binding,
    Bound {
        node_id: Vec<u8>,
    },
    Waiting {
        reason: SyncWaitReason,
        retry_at_ms: Option<u64>,
    },
    Suspended,
    ShutDown,
}

/// Something about the node the user may need to know.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum SyncNodeProblem {
    StateFileUnreadable,
    StateFileUnwritable,
    Restarted,
}

/// The node, as the user sees it.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct SyncNodeStatus {
    pub phase: SyncNodePhase,
    pub problems: Vec<SyncNodeProblem>,
}

/// What a line of the activity log records.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum SyncActivityKind {
    NodeBound,
    NodeLost,
    NodeShutDown,
    Created,
    Joined,
    Opened,
    DocMissing,
    Left,
    Dropped,
    Published,
    Merged,
    MergedNoChange,
    ConflictsParked,
    CopyRefused { kind: SyncRefusalKind },
    MergeFailed { reason: SyncMergeFailure },
    KdfChangePending,
    KdfAdopted,
    KdfDeclined,
    PeerUp,
    PeerDown,
    RoundFailed,
    StateFileUnreadable,
    Restarted,
    FleetWriterOverAllowance,
    LinesDropped,
}

/// One line of the activity log.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct SyncActivity {
    pub at_ms: u64,
    pub vault_token: Option<String>,
    pub kind: SyncActivityKind,
    pub peer_prefix: Option<String>,
    pub hash_prefix: Option<String>,
    pub count: Option<u64>,
}

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/// What an id given to the service was meant to be.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum SyncIdKind {
    Vault,
    Doc,
    Device,
    Node,
    ContentHash,
    /// An account identity key.
    Account,
    /// One of the account's People.
    Person,
}

/// Why the transport refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum SyncTransportFailure {
    Offline,
    NodeLost,
    DocMissing,
    InvalidTicket,
    /// No other device served the content in time, or answered a join for
    /// its document: most likely they're off, so asking again later can
    /// work.
    ContentUnavailable,
    ContentTooLarge,
    NewerEntryExists,
    TooManyEntries,
    Failed,
}

/// Why a [`SyncService`] verb failed.
#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum SyncVerbError {
    #[error("not a valid {kind:?} id")]
    InvalidId { kind: SyncIdKind },
    #[error("another vault already uses that document")]
    DocInUse,
    #[error("the vault has no document")]
    NoDoc,
    #[error("the sync node isn't running ({reason:?})")]
    NodeUnavailable { reason: SyncWaitReason },
    #[error("the transport refused ({failure:?})")]
    Transport { failure: SyncTransportFailure },
    #[error("the state file couldn't be written")]
    StateUnwritable,
    #[error("too many removals are unfinished")]
    TooManyRemovals,
    #[error("too many vaults")]
    TooManyVaults,
    /// The account holds the most it may of what this would add: nothing
    /// was made or shared (`create_doc`: the vault stays unsynced;
    /// `share_fleet`: no bundle goes).
    #[error("the account holds the most it can ({full:?})")]
    AccountFull { full: SyncAccountFull },
    #[error("the vault was removed, or the caller stopped waiting")]
    Superseded,
    #[error("a create or join for the vault is still running")]
    PairingInFlight,
    #[error("no such KDF change is waiting")]
    NoSuchKdfChange,
    #[error("the vault is locked")]
    VaultLocked,
    #[error("the vault's key isn't available")]
    KeyUnavailable,
    /// The key store has no key saved for the vault, or can't read its
    /// keyfile: asking again won't help until the user sees to it.
    #[error("the vault's key factors can't be used")]
    KeyFactorsUnusable,
    /// The vault opens without a keyfile, and only a vault with one is
    /// synced: add a keyfile to the vault first.
    #[error("the vault has no keyfile")]
    KeyfileRequired,
    #[error("the vault isn't syncing")]
    NotRunning,
    #[error("the copy was refused ({kind:?})")]
    AdoptRefused { kind: SyncRefusalKind },
    #[error("adopting the copy failed ({failure:?})")]
    AdoptFailed { failure: SyncMergeFailure },
    /// Another engine call held the vault, so nothing was tried; adopt it
    /// again later, on the client's own timer: no status change follows to
    /// prompt it.
    #[error("the vault was busy")]
    VaultBusy,
    #[error("the sync service has shut down")]
    ShutDown,
    #[error("no account has been set")]
    NoAccount,
    #[error("this device isn't enrolled in the account yet")]
    NotEnrolled,
    #[error("the record isn't this account's, or can't be sealed")]
    Unsealable,
    #[error("this device has no fleet sequence left")]
    SequenceExhausted,
    /// The account's latest fleet read, a complete one, names no vault on
    /// this vault's document as the list names it
    /// ([`SyncVaultWanted::fleet_vault_id`]). A re-keyed vault is
    /// [`Self::MovedOn`] instead. From a release: name it by
    /// the id `take_part` gives ([`crate::SyncTakenPart::to_name`]), or, if
    /// the account doesn't index it, use `remove`. From `share_ticket`: the
    /// vault left the account ([`SyncPublishStatus::NotIndexed`]), so its
    /// document is shared with no one.
    #[error("the fleet document names no vault on this document")]
    NotInFleet,
    /// The node is still being started, or the account's fleet hasn't been
    /// read enough yet (or not since this device's latest fleet write or, to
    /// take up a vault switched on here, not since another device synced it
    /// with this one, after the node started or the network changed), so
    /// what the verb needs from it can't be told: ask again later, never
    /// fall back to `remove`.
    #[error("the fleet document hasn't been read enough yet")]
    FleetUnread,
    /// The account has moved the vault to another document (a re-key):
    /// take the re-key up (`rekeyed_factors`, then `take_up_rekey`) first. If
    /// it can't be (this device was left out of it, or nobody syncs the new
    /// document), `remove` lets the vault go.
    #[error("the account has moved the vault to another document")]
    MovedOn,
    /// The account has no other current device to hear a release.
    #[error("no other device is in the account")]
    NoOtherDevice,
    /// No other device said it holds the release in time, or the fleet
    /// document couldn't be read whole after one did, or by that read none
    /// that did counts any more; nothing was removed,
    /// so keep the copy. The vault keeps syncing.
    #[error("no other device has the release yet")]
    ReleaseUnseen,
    /// A release of the vault is already waiting to be heard.
    #[error("a release of the vault is already waiting")]
    ReleaseInFlight,
    /// A removal runs or was cut short, a move made elsewhere is being
    /// followed, or a move to a new fleet document waits for the client to
    /// name it ([`crate::SyncFleetMove`]). Nothing cancels a move: a
    /// removal cut short is finished by asking again with the same device,
    /// or gives way once a read names another successor.
    #[error("the account is moving to a new fleet document")]
    MoveInFlight,
    /// A removal can't run as asked; nothing was written to the old fleet
    /// document.
    #[error("the removal was refused: {reason:?}")]
    RemovalRefused {
        reason: crate::sync_succession::SyncRemovalRefused,
    },
    /// A keyfile given is empty, or not in a format a vault's keyfile may
    /// take.
    #[error("a keyfile given can't be read")]
    KeyfileUnreadable,
    /// A vault can't be indexed as asked; nothing was written.
    #[error("indexing the vault was refused: {reason:?}")]
    IndexRefused {
        reason: crate::sync_index::SyncIndexRefused,
    },
    /// A re-key can't be taken up as asked.
    #[error("taking up the re-key was refused: {reason:?}")]
    RekeyRefused {
        reason: crate::sync_rekey::SyncRekeyRefused,
    },
    /// A vault can't be re-keyed as asked; nothing was written.
    #[error("re-keying the vault was refused: {reason:?}")]
    RekeyVaultRefused {
        reason: crate::sync_rekey::SyncRekeyVaultRefused,
    },
    /// A vault's password can't be changed, or a change taken up, as asked;
    /// nothing was written.
    #[error("the vault's password was refused: {reason:?}")]
    PasswordRefused {
        reason: crate::sync_password::SyncPasswordRefused,
    },
    /// A vault can't be switched on for a device as asked; nothing was
    /// written.
    #[error("switching the vault on was refused: {reason:?}")]
    SwitchRefused {
        reason: crate::sync_switch::SyncSwitchRefused,
    },
    /// A vault switched on for this device can't be taken up as asked.
    #[error("taking up the vault switched on here was refused: {reason:?}")]
    TakeUpRefused {
        reason: crate::sync_switch::SyncTakeUpRefused,
    },
    /// No first copy of a vault was kept ([`SyncService::take_first_copy`]).
    #[error("no first copy of the vault was kept: {reason:?}")]
    FirstCopyRefused {
        reason: crate::sync_first_copy::SyncFirstCopyRefused,
    },
    /// A switch intent can't be written as asked; nothing was written.
    #[error("the switch was refused: {reason:?}")]
    SwitchIntentRefused {
        reason: crate::sync_switch::SyncSwitchIntentRefused,
    },
    /// A vault switched off for this device, or let go only if it's held
    /// elsewhere, isn't let go yet; nothing was written.
    #[error("letting the vault go was refused: {reason:?}")]
    SwitchOffRefused {
        reason: crate::sync_switch::SyncSwitchOffRefused,
    },
    /// A friendship can't be made, joined or ended as asked.
    #[error("the friendship was refused: {reason:?}")]
    FriendshipRefused {
        reason: crate::sync_friends::SyncFriendshipRefused,
    },
    /// The vault's mirror was built before it kept every facet of the
    /// vault file, so it can't serve the vault to peers; the engine wasn't
    /// attached. Rebuild the mirror (see
    /// [`crate::EngineError::MirrorNeedsRebuild`]), then attach again.
    #[error("the vault's local data needs rebuilding before it can sync")]
    MirrorNeedsRebuild,
    /// The vault's mirror couldn't be read to check it before attaching;
    /// the engine wasn't attached. `message` is the engine's error.
    #[error("the vault's local data couldn't be read: {message}")]
    MirrorUnreadable { message: String },
}

// ---------------------------------------------------------------------------
// The service
// ---------------------------------------------------------------------------

/// The sync lifecycle for every vault the client syncs: one per process.
#[derive(uniffi::Object)]
pub struct SyncService {
    pub(crate) inner: ks::SyncService<IrohBinder>,
    /// The runtime the service started on, where an attached engine's
    /// async work runs.
    runtime: tokio::runtime::Handle,
}

/// Where the service keeps what it keeps.
#[derive(Debug, Clone, uniffi::Record)]
pub struct SyncDirs {
    /// The service's state file and declined KDF changes.
    pub state_dir: String,
    /// Peers' copies while they are merged or wait for the user.
    pub temp_dir: String,
    /// The transport's content store.
    pub blob_dir: String,
    /// The transport's document store.
    pub doc_dir: String,
}

/// The client's four host traits.
fn host(
    files: Arc<dyn SyncVaultFiles>,
    keys: Arc<dyn SyncVaultKeys>,
    identity: Arc<dyn SyncIdentityStore>,
    observer: Arc<dyn SyncStatusObserver>,
) -> ks::SyncHost {
    ks::SyncHost {
        files: Arc::new(Files(files)),
        keys: Arc::new(Keys(keys)),
        identity: Arc::new(Identity(identity)),
        observer: Arc::new(Observer(observer)),
    }
}

impl SyncService {
    /// [`Self::new`] reaching peers only over loopback, each node finding
    /// the others through files in `peers_dir`: for tests across processes
    /// on one machine. The node never fetches content `never_fetch` (document
    /// author ids) wrote, as when only the device that wrote it served it
    /// and it is gone. `serve_window`, if given, replaces how long a move
    /// taken up serves the fleet document it left
    /// ([`ks::Tunables::previous_doc_serve_window`]), so a test can see it
    /// close. Rust-only, for in-process test drivers; not exported to the
    /// foreign bindings. Call it on a tokio runtime.
    #[cfg(feature = "pairing-test-transport")]
    #[must_use]
    #[allow(clippy::too_many_arguments)] // a test driver's constructor
    pub fn new_loopback(
        dirs: &SyncDirs,
        peers_dir: PathBuf,
        never_fetch: std::collections::BTreeSet<[u8; 32]>,
        serve_window: Option<std::time::Duration>,
        files: Arc<dyn SyncVaultFiles>,
        keys: Arc<dyn SyncVaultKeys>,
        identity: Arc<dyn SyncIdentityStore>,
        observer: Arc<dyn SyncStatusObserver>,
    ) -> Arc<Self> {
        let binder = IrohBinder::loopback(
            PathBuf::from(&dirs.blob_dir),
            PathBuf::from(&dirs.doc_dir),
            peers_dir,
        )
        .never_fetching(never_fetch);
        let mut config = Self::config(dirs);
        if let Some(window) = serve_window {
            config.tunables.previous_doc_serve_window = window;
        }
        Self::start(config, host(files, keys, identity, observer), binder)
    }

    /// Names the other accounts that write `vault`, whose devices' copies
    /// are then read as well as the account's own
    /// ([`ks::SyncService::set_other_accounts_for_testing`]). Rust-only, for
    /// in-process test drivers; not exported to the foreign bindings.
    ///
    /// # Errors
    /// [`SyncVerbError::InvalidId`].
    #[cfg(feature = "pairing-test-transport")]
    pub fn set_other_accounts(
        &self,
        vault: String,
        accounts: keys_account::OtherAccounts,
    ) -> Result<(), SyncVerbError> {
        self.inner
            .set_other_accounts_for_testing(vault_id(vault)?, accounts);
        Ok(())
    }

    fn config(dirs: &SyncDirs) -> ks::SyncConfig {
        ks::SyncConfig::new(
            PathBuf::from(&dirs.state_dir),
            PathBuf::from(&dirs.temp_dir),
        )
    }

    fn start(config: ks::SyncConfig, host: ks::SyncHost, binder: IrohBinder) -> Arc<Self> {
        Arc::new(Self {
            inner: ks::SyncService::start(config, host, binder),
            runtime: tokio::runtime::Handle::current(),
        })
    }
}

#[uniffi::export(async_runtime = "tokio")]
impl SyncService {
    /// Starts the service, reaching peers through `relay_urls` (none: the
    /// transport's defaults). It binds the node once [`SyncIdentityStore`] has
    /// this device's sync keys, and does nothing for a vault until
    /// [`Self::set_desired`] names it.
    #[uniffi::constructor]
    // Async only for the runtime it runs on: the core spawns onto it. The
    // `_trait_impl` lint is the newer toolchain's spelling for uniffi's
    // generated impls.
    #[allow(clippy::unused_async)]
    #[allow(unknown_lints, clippy::unused_async_trait_impl)]
    pub async fn new(
        dirs: SyncDirs,
        relay_urls: Vec<String>,
        files: Arc<dyn SyncVaultFiles>,
        keys: Arc<dyn SyncVaultKeys>,
        identity: Arc<dyn SyncIdentityStore>,
        observer: Arc<dyn SyncStatusObserver>,
    ) -> Arc<Self> {
        let binder = IrohBinder::new(
            PathBuf::from(&dirs.blob_dir),
            PathBuf::from(&dirs.doc_dir),
            relay_urls,
        );
        Self::start(
            Self::config(&dirs),
            host(files, keys, identity, observer),
            binder,
        )
    }

    /// Which vaults the client wants synced. Vaults it no longer names are
    /// left; their documents stay until [`Self::remove`].
    ///
    /// # Errors
    /// [`SyncVerbError`].
    pub async fn set_desired(&self, wanted: Vec<SyncVaultWanted>) -> Result<(), SyncVerbError> {
        let wanted = wanted
            .into_iter()
            .map(|w| {
                Ok(ks::VaultSyncWanted {
                    vault: vault_id(w.vault_id)?,
                    doc: w.doc_id.map(doc_id).transpose()?,
                    enabled: w.enabled,
                    fleet_vault: w
                        .fleet_vault_id
                        .map(|id| {
                            crate::fleet::vault_id(&id).map_err(|_| SyncVerbError::InvalidId {
                                kind: SyncIdKind::Vault,
                            })
                        })
                        .transpose()?,
                })
            })
            .collect::<Result<Vec<_>, SyncVerbError>>()?;
        Ok(self.inner.set_desired(wanted).await?)
    }

    /// Creates the vault's document, returning its id for the client to
    /// keep with the vault once the core has written its own record of it,
    /// as `join` does. With an account named, nothing is made, and the
    /// vault stays unsynced, while the account has the most vaults it may,
    /// or before its first read: ask first
    /// ([`crate::SyncService::room_for_vault`]).
    ///
    /// # Errors
    /// [`SyncVerbError::AccountFull`]; [`SyncVerbError::FleetUnread`] (ask
    /// again); or another [`SyncVerbError`].
    pub async fn create_doc(&self, vault_id: String) -> Result<Vec<u8>, SyncVerbError> {
        let doc = self.inner.create_doc(self::vault_id(vault_id)?).await?;
        Ok(doc.0.to_vec())
    }

    /// Joins the document a peer shared as `ticket`, returning its id once
    /// the core has written its own record of it: an app killed before it
    /// recorded the id finds it with `doc_of`. Should that write fail, it
    /// still returns the id, and the node reports `StateFileUnwritable`
    /// until a retry lands.
    ///
    /// # Errors
    /// [`SyncVerbError`].
    pub async fn join(&self, vault_id: String, ticket: String) -> Result<Vec<u8>, SyncVerbError> {
        let doc = self.inner.join(self::vault_id(vault_id)?, ticket).await?;
        Ok(doc.0.to_vec())
    }

    /// A ticket for the vault's document, to share with another device;
    /// [`SyncVerbError::MovedOn`] once the account has moved the vault off it,
    /// and [`SyncVerbError::FleetUnread`] while the vault holds its edits as
    /// [`crate::SyncPublishStatus::AwaitingFleetRead`].
    ///
    /// # Errors
    /// [`SyncVerbError`].
    pub async fn share_ticket(&self, vault_id: String) -> Result<String, SyncVerbError> {
        Ok(self.inner.share_ticket(self::vault_id(vault_id)?).await?)
    }

    /// Stops syncing the vault and drops its document.
    ///
    /// # Errors
    /// [`SyncVerbError`].
    pub async fn remove(&self, vault_id: String) -> Result<SyncRemoval, SyncVerbError> {
        Ok(match self.inner.remove(self::vault_id(vault_id)?).await? {
            ks::Removal::Done => SyncRemoval::Done,
            ks::Removal::Pending => SyncRemoval::Pending,
        })
    }

    /// Lets the vault go from this device, telling the account first. It
    /// writes this device's switch-off of itself, then its released holding
    /// of the vault's current epoch, to the fleet document and waits until another current device says
    /// its store holds it whole, then for a read of the fleet document begun
    /// after that. Only then does it remove the vault as `remove` does.
    ///
    /// Once this returns `Ok`, never delete the vault's copy: it can hold
    /// entries no other device's file still has. Look at the account
    /// status's read again. If another device still has a copy, keep this
    /// one out of sync but recoverable as a file until the user discards it
    /// (the Trash, or an in-app list where there is none). If none does, it
    /// is the only one, as another device may have let its own go at the
    /// same moment: leave it where it is, keep its keyfile with it and tell
    /// the user the vault no longer syncs until they add it back (see
    /// [`keys_sync::SyncService::release_and_remove`]).
    ///
    /// On any error nothing was removed. Each call writes the release
    /// afresh, so asking again after `ReleaseUnseen` waits for a device to
    /// hold the new one.
    ///
    /// While it waits, `write_fleet` refuses a holding of the vault
    /// (`ReleaseInFlight`); after `Ok`, write none again. If the call is
    /// cancelled (before the removal began), or fails once the release may
    /// be written (`ReleaseUnseen`, `Superseded`, `NodeUnavailable`, a
    /// transport timeout), the vault keeps syncing: write a fresh holding to
    /// say this device still has it. The switch-off stands then until this
    /// device next takes its part, which switches it on again; nothing acts
    /// on it meanwhile. Once it's let go, adding it back here starts with
    /// `write_switch` for this device.
    ///
    /// # Errors
    /// [`SyncVerbError::NotInFleet`] for a vault the fleet doesn't index as
    /// the list names it (name it by its id, or use `remove`),
    /// [`SyncVerbError::MovedOn`] once the account has re-keyed the vault
    /// (take that up first; `remove` only if it can't be), [`SyncVerbError::FleetUnread`]
    /// before the fleet has been read in full since this device's latest
    /// fleet write (ask again; not `remove`), [`SyncVerbError::NoOtherDevice`],
    /// [`SyncVerbError::TooManyRemovals`], [`SyncVerbError::ReleaseUnseen`],
    /// [`SyncVerbError::ReleaseInFlight`], [`SyncVerbError::MoveInFlight`]
    /// (ask again once the move is named; a removed device gets this until
    /// it forgets the account), [`SyncVerbError::Superseded`], or
    /// another [`SyncVerbError`].
    pub async fn release_and_remove(&self, vault_id: String) -> Result<SyncRemoval, SyncVerbError> {
        Ok(self
            .inner
            .release_and_remove(self::vault_id(vault_id)?)
            .await?
            .into())
    }

    /// Vouches for `doc_id` as the vault's document on the client's word,
    /// so this device may publish its copy before any peer's has merged:
    /// for a document handed in that no device has proved yet, pressed on
    /// one device per vault (a "Publish from this device" action). Pass
    /// the document the user was shown. The others prove it by merging
    /// that copy. It lasts until the vault is removed or moves to another
    /// document.
    ///
    /// # Errors
    /// [`SyncVerbError::NoDoc`] unless the vault syncs on that document
    /// (and isn't being removed); [`SyncVerbError::MovedOn`] or
    /// [`SyncVerbError::FleetUnread`] while the vault waits for a copy and
    /// the account has moved it, or can't yet say it hasn't; or another [`SyncVerbError`].
    pub async fn establish(&self, vault_id: String, doc_id: Vec<u8>) -> Result<(), SyncVerbError> {
        Ok(self
            .inner
            .establish(self::vault_id(vault_id)?, self::doc_id(doc_id)?)
            .await?)
    }

    /// Adopts the KDF settings of the copy `owner_device_id` wrote, the one
    /// hashing to `hash`, which the user approved, or which the change says
    /// to adopt without asking ([`SyncPeerKdfChange::adopt_without_asking`]):
    /// the copy merges, and the vault file at `vault_path` is saved under
    /// those settings. Call it from inside the client's own file-write
    /// funnel. If the vault's own settings have changed since the change was
    /// raised, it is refused (`NoSuchKdfChange`) and raised again, judged
    /// afresh. [`SyncVerbError::VaultBusy`] means nothing was tried, so
    /// adopt it again later, on the client's own timer (the vault's status
    /// doesn't change to prompt it); an unasked adoption that fails after the derive
    /// ran ([`SyncVerbError::AdoptFailed`]) clears the change's mark, and it
    /// then waits for the user. `temp_dir` is as for
    /// [`Engine::save_to_kdbx`](crate::Engine::save_to_kdbx): a caller that
    /// may write the vault file but not its folder must give one.
    ///
    /// # Errors
    /// [`SyncVerbError`].
    pub async fn adopt_peer_kdf(
        &self,
        vault_id: String,
        owner_device_id: Vec<u8>,
        hash: Vec<u8>,
        vault_path: String,
        temp_dir: Option<String>,
    ) -> Result<SyncIngestOutcome, SyncVerbError> {
        let outcome = self
            .inner
            .adopt_peer_kdf(
                self::vault_id(vault_id)?,
                device_id(owner_device_id)?,
                content_hash(hash)?,
                PathBuf::from(vault_path),
                temp_dir.map(PathBuf::from),
            )
            .await?;
        Ok(outcome.into())
    }

    /// Declines the KDF settings of the copy `owner_device_id` wrote, the
    /// one hashing to `hash`. Kept across restarts: no copy of that
    /// device's with the same settings is asked about again. For another
    /// account's device, none from any of its account's is, and after the
    /// third settings declined its account isn't asked about at all, until
    /// [`Self::ask_about_peer_kdf_again`].
    ///
    /// # Errors
    /// [`SyncVerbError`].
    pub async fn decline_peer_kdf(
        &self,
        vault_id: String,
        owner_device_id: Vec<u8>,
        hash: Vec<u8>,
    ) -> Result<(), SyncVerbError> {
        Ok(self
            .inner
            .decline_peer_kdf(
                self::vault_id(vault_id)?,
                device_id(owner_device_id)?,
                content_hash(hash)?,
            )
            .await?)
    }

    /// Has the user asked again about the KDF settings of the account that
    /// lists `owner_device_id`, a device of another account, whatever they
    /// declined from it for the vault. The question can take half a minute
    /// to come. For the user to choose beside that device's `KdfDeclined`
    /// problem. Does nothing for one of the account's own devices.
    ///
    /// # Errors
    /// [`SyncVerbError::FleetUnread`] until the account's own devices are
    /// known (ask again), [`SyncVerbError::NoAccount`] where none is named,
    /// or another [`SyncVerbError`].
    pub async fn ask_about_peer_kdf_again(
        &self,
        vault_id: String,
        owner_device_id: Vec<u8>,
    ) -> Result<(), SyncVerbError> {
        Ok(self
            .inner
            .ask_about_peer_kdf_again(self::vault_id(vault_id)?, device_id(owner_device_id)?)
            .await?)
    }

    /// Documents in the store that no wanted vault and no unfinished
    /// removal names, to offer the user.
    ///
    /// # Errors
    /// [`SyncVerbError::MoveInFlight`] while the account moves to a new fleet
    /// document (a removed device gets this until it forgets the account),
    /// [`SyncVerbError::FleetUnread`] while an account is named and
    /// its fleet document hasn't been read in full (ask again), or another
    /// [`SyncVerbError`].
    pub async fn orphaned_docs(&self) -> Result<Vec<Vec<u8>>, SyncVerbError> {
        let docs = self.inner.orphaned_docs().await?;
        Ok(docs.into_iter().map(|d| d.0.to_vec()).collect())
    }

    /// The document (32 bytes) the core keeps `vault_id` on, from its own
    /// record: where `create_doc`, `join`, `take_up_rekey` or
    /// `take_up_switch_on` put it, on disk before the verb returned (unless
    /// the node reports `StateFileUnwritable`). `None` where the core keeps
    /// the vault on no document: no record of one (none yet, or a lost
    /// state file), or it is removing the vault. It waits until the state
    /// file is read, as `set_desired` does, and doesn't see a create, join
    /// or take-up whose pairing hasn't landed yet.
    ///
    /// Ask at launch, before the first `set_desired`, for each vault the
    /// registry keeps: where the answer names a document other than the
    /// registry's (the app was killed before recording what such a verb
    /// returned), record this one, and let go of a keyfile and password kept
    /// aside for a re-key onto it; `None` changes nothing. Send no list
    /// while one of those verbs is in flight, and name what it returned in
    /// the next. Ask too when a repeat is refused as already done
    /// (`NotMovedOn`, `AlreadySynced`). Where the state file couldn't be
    /// written, the answer at a relaunch can be the document a re-key moved
    /// the vault off; the re-key flow then runs again. A document's full id
    /// is enough to ask a peer for the document: keep it out of logs.
    ///
    /// # Errors
    /// [`SyncVerbError`].
    pub async fn doc_of(&self, vault_id: String) -> Result<Option<Vec<u8>>, SyncVerbError> {
        let doc = self.inner.doc_of(self::vault_id(vault_id)?).await?;
        Ok(doc.map(|d| d.0.to_vec()))
    }

    /// Stops the service: the node closes and nothing more is reported.
    pub async fn shutdown(&self) {
        self.inner.shutdown().await;
    }
}

#[uniffi::export]
impl SyncService {
    /// Hands over the vault's unlocked engine, with its file at
    /// `vault_path`. Detach it when the vault locks.
    ///
    /// A client must then ask [`Self::current_password`], every time: this
    /// lets go of what was found of the vault's password, and until it is
    /// found to agree with the account's again, a vault the account indexes
    /// publishes nothing new, so what is saved here stays on this device.
    ///
    /// An engine whose mirror predates facet capture is refused, since
    /// the files it reports would be offered to peers
    /// ([`Engine::ensure_facets_captured`]).
    ///
    /// # Errors
    /// [`SyncVerbError::InvalidId`]; [`SyncVerbError::MirrorNeedsRebuild`];
    /// [`SyncVerbError::VaultLocked`] for an engine already closed;
    /// [`SyncVerbError::MirrorUnreadable`].
    pub fn attach_engine(
        &self,
        vault_id: String,
        engine: Arc<Engine>,
        vault_path: String,
    ) -> Result<(), SyncVerbError> {
        let vault_id = self::vault_id(vault_id)?;
        engine.ensure_facets_captured().map_err(|e| match e {
            EngineError::MirrorNeedsRebuild => SyncVerbError::MirrorNeedsRebuild,
            EngineError::NotFound { .. } => SyncVerbError::VaultLocked,
            other => SyncVerbError::MirrorUnreadable {
                message: other.to_string(),
            },
        })?;
        let adapter = SyncVaultEngine::new(engine, PathBuf::from(vault_path), self.runtime.clone());
        self.inner.attach_engine(vault_id, Arc::new(adapter));
        Ok(())
    }

    /// Takes the vault's engine back, as the vault locks.
    ///
    /// # Errors
    /// [`SyncVerbError::InvalidId`].
    pub fn detach_engine(&self, vault_id: String) -> Result<(), SyncVerbError> {
        self.inner.detach_engine(self::vault_id(vault_id)?);
        Ok(())
    }

    /// Something the client noticed.
    ///
    /// # Errors
    /// [`SyncVerbError::InvalidId`].
    pub fn nudge(&self, nudge: SyncNudge) -> Result<(), SyncVerbError> {
        self.inner.hint(match nudge {
            SyncNudge::ScreenUnlocked => ks::SyncHint::ScreenUnlocked,
            SyncNudge::NetworkChanged => ks::SyncHint::NetworkChanged,
            SyncNudge::AppForeground => ks::SyncHint::AppForeground,
            SyncNudge::AppBackground => ks::SyncHint::AppBackground,
            SyncNudge::FileMayHaveChanged { vault_id } => {
                ks::SyncHint::FileMayHaveChanged(self::vault_id(vault_id)?)
            }
        });
        Ok(())
    }

    /// The vault's status. Cheap; never waits on the core.
    ///
    /// # Errors
    /// [`SyncVerbError::InvalidId`].
    pub fn status(&self, vault_id: String) -> Result<VaultSyncStatus, SyncVerbError> {
        Ok(self.inner.status(&self::vault_id(vault_id)?).into())
    }

    /// The node's status. Cheap; never waits on the core.
    #[must_use]
    pub fn node_status(&self) -> SyncNodeStatus {
        self.inner.node_status().into()
    }
}

// ---------------------------------------------------------------------------
// Ids
// ---------------------------------------------------------------------------

fn id_bytes<const N: usize>(bytes: Vec<u8>, kind: SyncIdKind) -> Result<[u8; N], SyncVerbError> {
    bytes
        .try_into()
        .map_err(|_| SyncVerbError::InvalidId { kind })
}

pub(crate) fn vault_id(id: String) -> Result<ks::VaultId, SyncVerbError> {
    ks::VaultId::new(id).map_err(|_| SyncVerbError::InvalidId {
        kind: SyncIdKind::Vault,
    })
}

pub(crate) fn doc_id(bytes: Vec<u8>) -> Result<ks::DocId, SyncVerbError> {
    Ok(ks::DocId(id_bytes(bytes, SyncIdKind::Doc)?))
}

fn device_id(bytes: Vec<u8>) -> Result<ks::DeviceId, SyncVerbError> {
    Ok(ks::DeviceId(id_bytes(bytes, SyncIdKind::Device)?))
}

fn content_hash(bytes: Vec<u8>) -> Result<ks::ContentHash, SyncVerbError> {
    Ok(ks::ContentHash(id_bytes(bytes, SyncIdKind::ContentHash)?))
}

// ---------------------------------------------------------------------------
// Host bridges: the client's traits as the core's
// ---------------------------------------------------------------------------

struct Files(Arc<dyn SyncVaultFiles>);

impl ks::VaultFiles for Files {
    fn read(&self, vault: &ks::VaultId) -> Result<ks::VaultFileSnapshot, ks::FileError> {
        let file = self
            .0
            .read(vault.as_str().to_owned())
            .map_err(|e| match e {
                SyncVaultFileError::Unavailable => ks::FileError::Unavailable,
                SyncVaultFileError::Denied => ks::FileError::Denied,
                SyncVaultFileError::Failed { code } => ks::FileError::Failed(ks::FailureCode(code)),
            })?;
        Ok(ks::VaultFileSnapshot {
            bytes: file.bytes,
            mtime_ms: file.mtime_ms,
            size: file.size,
        })
    }
}

struct Keys(Arc<dyn SyncVaultKeys>);

impl ks::VaultKeyProvider for Keys {
    fn vault_key(&self, vault: &ks::VaultId) -> Result<ks::VaultKey, ks::KeyError> {
        let factors = self.factors(vault)?;
        Ok(ks::VaultKey {
            password: Zeroizing::new(factors.password),
            keyfile: factors.keyfile.map(Zeroizing::new),
        })
    }

    /// The keyfile's key as a KDBX composite key takes it, from the same
    /// factors the vault opens with.
    fn keyfile_key(
        &self,
        vault: &ks::VaultId,
    ) -> Result<Option<Zeroizing<[u8; KEYFILE_KEY_BYTES]>>, ks::KeyError> {
        let factors = self.factors(vault)?;
        let _password = Zeroizing::new(factors.password);
        factors
            .keyfile
            .map(|keyfile| {
                crate::removal::keyfile_key(&Zeroizing::new(keyfile))
                    .map_err(|_| ks::KeyError::Failed(failure::KEY_UNUSABLE))
            })
            .transpose()
    }
}

impl Keys {
    fn factors(&self, vault: &ks::VaultId) -> Result<SyncVaultKeyFactors, ks::KeyError> {
        self.0
            .vault_key(vault.as_str().to_owned())
            .map_err(|e| match e {
                SyncVaultKeyError::Locked => ks::KeyError::Locked,
                SyncVaultKeyError::NotFound => ks::KeyError::NotFound,
                SyncVaultKeyError::Failed { code } => ks::KeyError::Failed(ks::FailureCode(code)),
            })
    }
}

struct Identity(Arc<dyn SyncIdentityStore>);

fn identity_error(e: &SyncIdentityError) -> ks::IdentityError {
    match e {
        SyncIdentityError::Locked => ks::IdentityError::Locked,
        SyncIdentityError::Failed { code } => ks::IdentityError::Failed(ks::FailureCode(*code)),
    }
}

impl ks::SyncIdentityStore for Identity {
    fn load(&self) -> Result<Option<ks::NodeSecret>, ks::IdentityError> {
        let secret = self.0.load_node_secret().map_err(|e| identity_error(&e))?;
        Ok(secret.map(|s| ks::NodeSecret::new(Zeroizing::new(s))))
    }

    fn store(&self, secret: &ks::NodeSecret) -> Result<(), ks::IdentityError> {
        self.0
            .store_node_secret(secret.expose().to_vec())
            .map_err(|e| identity_error(&e))
    }

    fn device_keys(&self) -> Result<Option<Arc<keys_pairing::DeviceSyncKeys>>, ks::IdentityError> {
        let keys = self.0.device_keys().map_err(|e| identity_error(&e))?;
        Ok(keys.map(|k| Arc::clone(&k.inner)))
    }
}

struct Observer(Arc<dyn SyncStatusObserver>);

impl ks::SyncObserver for Observer {
    fn status_changed(&self, vault: Option<ks::VaultId>) {
        self.0.status_changed(vault.map(|v| v.as_str().to_owned()));
    }

    fn activity(&self, activity: ks::SyncActivity) {
        self.0.activity(activity.into());
    }
}

// ---------------------------------------------------------------------------
// Conversions out
// ---------------------------------------------------------------------------

impl From<ks::IngestOutcome> for SyncIngestOutcome {
    fn from(o: ks::IngestOutcome) -> Self {
        match o {
            ks::IngestOutcome::Merged => Self::Merged,
            ks::IngestOutcome::NoChange => Self::NoChange,
            ks::IngestOutcome::ParkedConflicts => Self::ParkedConflicts,
            ks::IngestOutcome::ConflictsHeld => Self::ConflictsHeld,
        }
    }
}

impl From<ks::WaitReason> for SyncWaitReason {
    fn from(r: ks::WaitReason) -> Self {
        match r {
            ks::WaitReason::IdentityLocked => Self::IdentityLocked,
            ks::WaitReason::IdentityFailed => Self::IdentityFailed,
            ks::WaitReason::NotEnrolled => Self::NotEnrolled,
            ks::WaitReason::Offline => Self::Offline,
            ks::WaitReason::BindFailed => Self::BindFailed,
            ks::WaitReason::OpenFailed => Self::OpenFailed,
            ks::WaitReason::Suspended => Self::Suspended,
            ks::WaitReason::StateUnavailable => Self::StateUnavailable,
        }
    }
}

impl From<ks::RefusalKind> for SyncRefusalKind {
    fn from(k: ks::RefusalKind) -> Self {
        match k {
            ks::RefusalKind::VaultIdentityMismatch => Self::VaultIdentityMismatch,
            ks::RefusalKind::TestVaultMarkerMismatch => Self::TestVaultMarkerMismatch,
            ks::RefusalKind::KdfOutOfBounds => Self::KdfOutOfBounds,
            ks::RefusalKind::Repeated => Self::Repeated,
            ks::RefusalKind::AuthorMismatch => Self::AuthorMismatch,
            ks::RefusalKind::TooLarge => Self::TooLarge,
            ks::RefusalKind::Malformed => Self::Malformed,
            ks::RefusalKind::KdfDeclined => Self::KdfDeclined,
        }
    }
}

impl From<ks::MergeFailure> for SyncMergeFailure {
    fn from(f: ks::MergeFailure) -> Self {
        match f {
            ks::MergeFailure::WrongKeyForCopy => Self::WrongKeyForCopy,
            ks::MergeFailure::CopyMismatch => Self::CopyMismatch,
            ks::MergeFailure::Engine(code) => Self::Engine { code: code.0 },
            ks::MergeFailure::TimedOut => Self::TimedOut,
            ks::MergeFailure::TempFile => Self::TempFile,
            ks::MergeFailure::Crashed => Self::Crashed,
            ks::MergeFailure::NotServed => Self::NotServed,
        }
    }
}

impl From<ks::FileProblem> for SyncFileProblem {
    fn from(p: ks::FileProblem) -> Self {
        match p {
            ks::FileProblem::Unavailable => Self::Unavailable,
            ks::FileProblem::Denied => Self::Denied,
            ks::FileProblem::Failed(code) => Self::Failed { code: code.0 },
            ks::FileProblem::TimedOut => Self::TimedOut,
        }
    }
}

impl From<ks::TransportError> for SyncTransportFailure {
    fn from(e: ks::TransportError) -> Self {
        match e {
            ks::TransportError::Offline => Self::Offline,
            ks::TransportError::NodeLost => Self::NodeLost,
            ks::TransportError::DocMissing => Self::DocMissing,
            ks::TransportError::InvalidTicket => Self::InvalidTicket,
            ks::TransportError::ContentUnavailable => Self::ContentUnavailable,
            ks::TransportError::ContentTooLarge => Self::ContentTooLarge,
            ks::TransportError::NewerEntryExists => Self::NewerEntryExists,
            ks::TransportError::TooManyEntries => Self::TooManyEntries,
            ks::TransportError::Failed => Self::Failed,
        }
    }
}

impl From<ks::VerbError> for SyncVerbError {
    fn from(e: ks::VerbError) -> Self {
        match e {
            ks::VerbError::DocInUse => Self::DocInUse,
            ks::VerbError::NoDoc => Self::NoDoc,
            ks::VerbError::NodeUnavailable(r) => Self::NodeUnavailable { reason: r.into() },
            ks::VerbError::Transport(t) => Self::Transport { failure: t.into() },
            ks::VerbError::StateUnwritable => Self::StateUnwritable,
            ks::VerbError::TooManyRemovals => Self::TooManyRemovals,
            ks::VerbError::TooManyVaults => Self::TooManyVaults,
            ks::VerbError::AccountFull(full) => Self::AccountFull { full: full.into() },
            ks::VerbError::Superseded => Self::Superseded,
            ks::VerbError::PairingInFlight => Self::PairingInFlight,
            ks::VerbError::NoSuchKdfChange => Self::NoSuchKdfChange,
            ks::VerbError::VaultLocked => Self::VaultLocked,
            ks::VerbError::KeyUnavailable => Self::KeyUnavailable,
            ks::VerbError::KeyFactorsUnusable => Self::KeyFactorsUnusable,
            ks::VerbError::KeyfileRequired => Self::KeyfileRequired,
            ks::VerbError::NotRunning => Self::NotRunning,
            ks::VerbError::AdoptRefused(k) => Self::AdoptRefused { kind: k.into() },
            ks::VerbError::AdoptFailed(f) => Self::AdoptFailed { failure: f.into() },
            ks::VerbError::VaultBusy => Self::VaultBusy,
            ks::VerbError::ShutDown => Self::ShutDown,
            ks::VerbError::NoAccount => Self::NoAccount,
            ks::VerbError::NotEnrolled => Self::NotEnrolled,
            ks::VerbError::Unsealable => Self::Unsealable,
            ks::VerbError::SequenceExhausted => Self::SequenceExhausted,
            ks::VerbError::NotInFleet => Self::NotInFleet,
            ks::VerbError::FleetUnread => Self::FleetUnread,
            ks::VerbError::MovedOn => Self::MovedOn,
            ks::VerbError::NoOtherDevice => Self::NoOtherDevice,
            ks::VerbError::ReleaseUnseen => Self::ReleaseUnseen,
            ks::VerbError::ReleaseInFlight => Self::ReleaseInFlight,
            ks::VerbError::MoveInFlight => Self::MoveInFlight,
            ks::VerbError::Rekey(refused) => refused.into(),
            ks::VerbError::TakeUp(refused) => refused.into(),
            ks::VerbError::FirstCopy(refused) => refused.into(),
            ks::VerbError::SwitchIntent(refused) => refused.into(),
            ks::VerbError::SwitchOff(refused) => refused.into(),
            ks::VerbError::Friendship(refused) => refused.into(),
        }
    }
}

impl From<ks::PeerPresence> for SyncPeerPresence {
    fn from(p: ks::PeerPresence) -> Self {
        Self {
            node_id: p.node.0.to_vec(),
            connected: p.connected,
        }
    }
}

impl From<ks::Phase> for SyncPhase {
    fn from(p: ks::Phase) -> Self {
        match p {
            ks::Phase::Off => Self::Off,
            ks::Phase::Starting => Self::Starting,
            ks::Phase::Running { peers } => Self::Running {
                peers: peers.into_iter().map(Into::into).collect(),
            },
            ks::Phase::Waiting {
                reason,
                retry_at_ms,
            } => Self::Waiting {
                reason: reason.into(),
                retry_at_ms,
            },
            ks::Phase::NeedsPairing => Self::NeedsPairing,
            ks::Phase::Leaving => Self::Leaving,
            ks::Phase::Removing => Self::Removing,
        }
    }
}

impl From<ks::MergeStatus> for SyncMergeStatus {
    fn from(m: ks::MergeStatus) -> Self {
        match m {
            ks::MergeStatus::UpToDate => Self::UpToDate,
            ks::MergeStatus::PendingUnlock { heads } => Self::PendingUnlock { heads },
            ks::MergeStatus::Merging => Self::Merging,
        }
    }
}

impl From<ks::PublishStatus> for SyncPublishStatus {
    fn from(p: ks::PublishStatus) -> Self {
        match p {
            ks::PublishStatus::Current => Self::Current,
            ks::PublishStatus::Owed => Self::Owed,
            ks::PublishStatus::WaitingForUnlock => Self::WaitingForUnlock,
            ks::PublishStatus::AwaitingFirstMerge => Self::AwaitingFirstMerge,
            ks::PublishStatus::AwaitingSwitchOnCopy => Self::AwaitingSwitchOnCopy,
            ks::PublishStatus::MovedOn => Self::MovedOn,
            ks::PublishStatus::AwaitingFleetRead => Self::AwaitingFleetRead,
            ks::PublishStatus::NotIndexed => Self::NotIndexed,
            ks::PublishStatus::KeyfileRequired => Self::KeyfileRequired,
            ks::PublishStatus::PasswordDiffers => Self::PasswordDiffers,
        }
    }
}

impl From<ks::PeerKdfChange> for SyncPeerKdfChange {
    fn from(c: ks::PeerKdfChange) -> Self {
        Self {
            owner_device_id: c.owner.0.to_vec(),
            hash: c.hash.0.to_vec(),
            proposed: c.proposed,
            weakens: c.weakens,
            exceeds_constrained: c.exceeds_constrained,
            adopt_without_asking: c.adopt_without_asking,
        }
    }
}

impl From<ks::SyncProblem> for SyncProblem {
    fn from(p: ks::SyncProblem) -> Self {
        match p {
            ks::SyncProblem::SendingPaused => Self::SendingPaused,
            ks::SyncProblem::RoundsFailing { peer, since_ms } => Self::RoundsFailing {
                node_id: peer.0.to_vec(),
                since_ms,
            },
            ks::SyncProblem::MergeFailed { owner, reason } => Self::MergeFailed {
                owner_device_id: owner.0.to_vec(),
                reason: reason.into(),
            },
            ks::SyncProblem::PeerCopyRefused { owner, kind } => Self::PeerCopyRefused {
                owner_device_id: owner.0.to_vec(),
                kind: kind.into(),
            },
            ks::SyncProblem::VaultKeyUnavailable => Self::VaultKeyUnavailable,
            ks::SyncProblem::VaultFileUnavailable { reason } => Self::VaultFileUnavailable {
                reason: reason.into(),
            },
        }
    }
}

impl From<ks::VaultSyncStatus> for VaultSyncStatus {
    fn from(s: ks::VaultSyncStatus) -> Self {
        Self {
            phase: s.phase.into(),
            merge: s.merge.into(),
            publish: s.publish.into(),
            kdf_changes: s.kdf_changes.into_iter().map(Into::into).collect(),
            problems: s.problems.into_iter().map(Into::into).collect(),
            last_merged_at_ms: s.last_merged_at_ms,
            own_copy: s.own_copy.map(|copy| copy.0.to_vec()),
            merged_copies: s.merged_copies.map(|copies| {
                copies
                    .into_iter()
                    .map(|(device, copy)| PeerHead {
                        device_id: device.0.to_vec(),
                        head_hash: copy.0.to_vec(),
                    })
                    .collect()
            }),
        }
    }
}

impl From<ks::NodePhase> for SyncNodePhase {
    fn from(p: ks::NodePhase) -> Self {
        match p {
            ks::NodePhase::Unbound => Self::Unbound,
            ks::NodePhase::Binding => Self::Binding,
            ks::NodePhase::Bound { node } => Self::Bound {
                node_id: node.0.to_vec(),
            },
            ks::NodePhase::Waiting {
                reason,
                retry_at_ms,
            } => Self::Waiting {
                reason: reason.into(),
                retry_at_ms,
            },
            ks::NodePhase::Suspended => Self::Suspended,
            ks::NodePhase::ShutDown => Self::ShutDown,
        }
    }
}

impl From<ks::NodeProblem> for SyncNodeProblem {
    fn from(p: ks::NodeProblem) -> Self {
        match p {
            ks::NodeProblem::StateFileUnreadable => Self::StateFileUnreadable,
            ks::NodeProblem::StateFileUnwritable => Self::StateFileUnwritable,
            ks::NodeProblem::Restarted => Self::Restarted,
        }
    }
}

impl From<ks::NodeStatus> for SyncNodeStatus {
    fn from(s: ks::NodeStatus) -> Self {
        Self {
            phase: s.phase.into(),
            problems: s.problems.into_iter().map(Into::into).collect(),
        }
    }
}

impl From<ks::ActivityKind> for SyncActivityKind {
    fn from(k: ks::ActivityKind) -> Self {
        use ks::ActivityKind as A;
        match k {
            A::NodeBound => Self::NodeBound,
            A::NodeLost => Self::NodeLost,
            A::NodeShutDown => Self::NodeShutDown,
            A::Created => Self::Created,
            A::Joined => Self::Joined,
            A::Opened => Self::Opened,
            A::DocMissing => Self::DocMissing,
            A::Left => Self::Left,
            A::Dropped => Self::Dropped,
            A::Published => Self::Published,
            A::Merged => Self::Merged,
            A::MergedNoChange => Self::MergedNoChange,
            A::ConflictsParked => Self::ConflictsParked,
            A::CopyRefused(kind) => Self::CopyRefused { kind: kind.into() },
            A::MergeFailed(reason) => Self::MergeFailed {
                reason: reason.into(),
            },
            A::KdfChangePending => Self::KdfChangePending,
            A::KdfAdopted => Self::KdfAdopted,
            A::KdfDeclined => Self::KdfDeclined,
            A::PeerUp => Self::PeerUp,
            A::PeerDown => Self::PeerDown,
            A::RoundFailed => Self::RoundFailed,
            A::StateFileUnreadable => Self::StateFileUnreadable,
            A::Restarted => Self::Restarted,
            A::FleetWriterOverAllowance => Self::FleetWriterOverAllowance,
            A::LinesDropped => Self::LinesDropped,
        }
    }
}

impl From<ks::SyncActivity> for SyncActivity {
    fn from(a: ks::SyncActivity) -> Self {
        Self {
            at_ms: a.at_ms,
            vault_token: a.vault_token,
            kind: a.kind.into(),
            peer_prefix: a.peer_prefix,
            hash_prefix: a.hash_prefix,
            count: a.count,
        }
    }
}
