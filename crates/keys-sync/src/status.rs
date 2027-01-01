//! What the core reports: one status snapshot per vault and one for the
//! node, each typed so a client renders it without parsing text.
//!
//! Status is state: a client re-reads it whenever it's told something
//! changed, so a missed notification costs a refresh, not a wrong badge.

use crate::host::FailureCode;
use crate::ids::{ContentHash, DeviceId, NodeId};

/// The most problems one vault's status lists; past it, the oldest go.
pub const MAX_PROBLEMS_PER_VAULT: usize = 16;
/// The most pending KDF changes of the account's own devices one vault's
/// status lists (one per device at most, the latest). Each other account
/// that writes the vault has one more at most.
pub const MAX_KDF_CHANGES_PER_VAULT: usize = 4;

/// Why a vault (or the node) is wanted but not running, which is also what
/// a retry waits on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WaitReason {
    /// The identity store is locked; screen unlock or the back-off retries.
    IdentityLocked,
    /// The identity store failed.
    IdentityFailed,
    /// This device isn't enrolled in an account yet, so it has no key to
    /// sign its head records with.
    NotEnrolled,
    /// The network can't be reached.
    Offline,
    /// Binding the node failed, or nodes keep being lost soon after they
    /// are bound.
    BindFailed,
    /// Opening the vault's document failed.
    OpenFailed,
    /// The app is in the background.
    Suspended,
    /// The state file is there but couldn't be read (the platform refused
    /// it, say, before the device's first unlock). Nothing syncs, and
    /// nothing writes over the file, until a retry or a screen unlock reads
    /// it.
    StateUnavailable,
}

/// A peer of a running vault's document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerPresence {
    pub node: NodeId,
    /// Whether it is in the document's swarm now.
    pub connected: bool,
}

/// Where a vault's session is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Phase {
    /// Not wanted, or wanted with no document yet.
    Off,
    /// The node binding or the document opening.
    Starting,
    /// The document is open and syncing.
    Running { peers: Vec<PeerPresence> },
    /// Wanted, not running, and why; `retry_at_ms` is when it tries again
    /// by itself, if it will.
    Waiting {
        reason: WaitReason,
        retry_at_ms: Option<u64>,
    },
    /// The document isn't in this device's store: pair again, or clear the
    /// vault's document id.
    NeedsPairing,
    /// Leaving the document (sync turned off).
    Leaving,
    /// Deleting the document (the vault was removed).
    Removing,
}

/// Whether peers' copies are merged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MergeStatus {
    UpToDate,
    /// The vault is locked and `heads` peers' copies wait for it to unlock.
    PendingUnlock {
        heads: u32,
    },
    Merging,
}

/// Whether this device's own copy in the document is current.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PublishStatus {
    /// The document holds the file the engine last vouched for.
    Current,
    /// It doesn't, and the next round publishes it.
    Owed,
    /// There's nothing vouched to publish yet, or the file changed since it
    /// was vouched: the next unlock checks it. Or the account indexes the
    /// vault, and nothing has said since it was opened whether it does so with
    /// the account's password: [`crate::SyncService::take_part`], at the next
    /// unlock, does.
    WaitingForUnlock,
    /// The document was joined, and nothing is published to it until a copy
    /// from another device has merged, which proves the other side holds
    /// this vault. A document the account's index signs for the vault the
    /// list names may be published to without one (standing).
    AwaitingFirstMerge,
    /// The document was joined to take up a switch-on, or a re-key on the
    /// user's word ([`crate::MoveWord::User`]) (or a re-key moved such a
    /// vault on before any copy merged), and nothing is published to
    /// it until a copy from another device has merged, standing or not:
    /// the account's index names it on the word of whoever signs as the
    /// account, so only a merge shows it holds the vault this device's copy
    /// is. Establishing the document ([`crate::SyncService::establish`])
    /// publishes without that, so a client doesn't offer it here as it does
    /// for [`Self::AwaitingFirstMerge`].
    AwaitingSwitchOnCopy,
    /// The account indexes this vault on another document now (a re-key
    /// moved it on, perhaps to leave a removed device out): nothing more is
    /// published here, and the client takes up the re-key.
    MovedOn,
    /// The client's list names this vault by its id in the account, and the
    /// account hasn't been read since it was named (or none is named), the
    /// account is moving to a new fleet document, or the latest read missed
    /// entries (incomplete, or too many to list) and doesn't index the
    /// vault on this document: a re-key may have moved the vault on, so
    /// nothing is published here until a read of where the account now is
    /// says otherwise. While the fleet document can't be read (missing, or
    /// its key doesn't match), such vaults wait with it.
    AwaitingFleetRead,
    /// The client's list names this vault by its id in the account, the
    /// account's latest read, complete, doesn't index that id at all, and
    /// it isn't the id this device handed out to index the vault under
    /// ([`crate::IndexOutcome::ToName`]): a move wrote the vault off (or
    /// the index dropped it, or the id isn't this account's), so the
    /// document may be one a removed device still reads, and nothing more
    /// is published to it or shared ([`crate::VerbError::NotInFleet`]).
    /// Indexing it again under that id is refused
    /// ([`crate::IndexVaultError::NotHandedOut`]). The client tells the
    /// user, and once they confirm, re-adds the vault as a new one (a new
    /// document and keyfile, indexed afresh) and stops syncing this one; it
    /// never clears the vault's id to go on syncing it, since a vault the
    /// list names by no id is outside the account's checks and would
    /// publish here again. Derived from each read, the client's list and
    /// the id this device handed out (kept in the state file until a read
    /// shows it indexed), never stored itself: a read that indexes the id
    /// again lifts it, so a read
    /// of a fleet document that hasn't all arrived yet can show it for a
    /// while.
    NotIndexed,
    /// The vault opens without a keyfile, so its newest file isn't
    /// published: a synced copy would rest on the password alone. The core
    /// goes on merging the copies that open, and copies published before
    /// stay where they are: a vault whose newest file is already one of
    /// them reports [`Self::Current`] until its next save. The client gives
    /// the vault a keyfile, and the save that does so is published.
    KeyfileRequired,
    /// The vault's password here isn't the account's current one
    /// ([`crate::password`]), so its newest file isn't published, and this
    /// device's last copy stays one the others can open. Merging goes on.
    PasswordDiffers,
}

/// A peer's changed KDF settings waiting for the user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerKdfChange {
    /// The device whose copy proposes them.
    pub owner: DeviceId,
    /// The copy the user would be approving: an approval covers exactly
    /// this copy.
    pub hash: ContentHash,
    /// The settings, in the engine's display form.
    pub proposed: String,
    /// Weaker than the vault's in some way: approving needs a fresh
    /// authentication.
    pub weakens: bool,
    /// Low-memory processes (`AutoFill`) couldn't open the vault afterwards.
    pub exceeds_constrained: bool,
    /// One of the account's own devices proposes stronger settings (the same
    /// family and parallelism, weaker in no respect and stronger in at least
    /// one), within what every process can open, so the client adopts them
    /// without asking: through
    /// [`SyncService::adopt_peer_kdf`](crate::SyncService::adopt_peer_kdf)
    /// from its file-write funnel, as for an approval. Judged against the
    /// vault's settings when the change was raised: if they have changed
    /// since, the adoption is refused (`NoSuchKdfChange`) and the change is
    /// raised again, judged afresh. False for a copy that merged before and
    /// is read again because the vault's file was replaced: the settings
    /// that file carries may be the user's own later choice. False once such
    /// an adoption has failed:
    /// the change then waits for the user like any other, and isn't tried
    /// again unasked while it waits.
    pub adopt_without_asking: bool,
}

/// Why a peer's copy was refused outright.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefusalKind {
    /// It is a copy of a different vault.
    VaultIdentityMismatch,
    /// It is the other kind of vault (test or real).
    TestVaultMarkerMismatch,
    /// Its KDF settings are above the ceiling or below the floor.
    KdfOutOfBounds,
    /// Its device has used up its merge budget; it is tried again once the
    /// window passes.
    Repeated,
    /// A head record under this device's author that the device didn't
    /// sign: someone else holds its author.
    AuthorMismatch,
    /// Its head or copy is over the size cap: never fetched.
    TooLarge,
    /// Its head record isn't a well-formed head for this document.
    Malformed,
    /// It carries KDF settings the user declined for this device's copies:
    /// none of them merges until the device writes one with other settings,
    /// or one of its copies merges some other way. For another account's
    /// device, settings declined from any of its account's; once
    /// [`crate::state_file::MAX_DECLINED_PER_ACCOUNT`] have been, any but
    /// the vault's own. Those stand until the user asks to be asked again
    /// ([`crate::SyncService::ask_about_peer_kdf_again`]).
    KdfDeclined,
}

/// Why a peer's copy failed to merge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MergeFailure {
    /// The copy doesn't open under the vault's key. A fact about the copy:
    /// the vault's own key is never blamed for a peer's bytes.
    WrongKeyForCopy,
    /// The copy that arrived isn't the one its head names.
    CopyMismatch,
    /// The engine failed.
    Engine(FailureCode),
    /// The merge took too long.
    TimedOut,
    /// The copy couldn't be written to the core's temp directory.
    TempFile,
    /// The engine panicked during the merge.
    Crashed,
    /// The device's head or the copy it names didn't arrive: no peer served
    /// it in time. Each round asks again.
    NotServed,
}

/// Why the vault file couldn't be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileProblem {
    Unavailable,
    Denied,
    Failed(FailureCode),
    /// The read didn't return in time.
    TimedOut,
}

/// The sync problems a vault can have. Each says when it's raised and when
/// it clears; every client shows them the same way.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyncProblem {
    /// This device can't publish: a newer entry under its own author is in
    /// the way (its clock went back, or its author is in other hands).
    /// Clears when a publish succeeds.
    SendingPaused,
    /// Rounds with a neighbour keep failing: at least two failures and no
    /// success for a while. Clears on a successful round.
    RoundsFailing { peer: NodeId, since_ms: u64 },
    /// A device's copy failed to merge. Clears when that device's head
    /// changes and merges.
    MergeFailed {
        owner: DeviceId,
        reason: MergeFailure,
    },
    /// A device's copy was refused. Clears when that device's head changes
    /// (for [`RefusalKind::Repeated`], when the window passes).
    PeerCopyRefused { owner: DeviceId, kind: RefusalKind },
    /// No key is saved for the vault. Clears when a later call succeeds.
    VaultKeyUnavailable,
    /// The vault file couldn't be read. Clears when a later read succeeds.
    VaultFileUnavailable { reason: FileProblem },
}

/// One vault's status.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultSyncStatus {
    pub phase: Phase,
    pub merge: MergeStatus,
    pub publish: PublishStatus,
    pub kdf_changes: Vec<PeerKdfChange>,
    pub problems: Vec<SyncProblem>,
    /// When a peer's copy last merged.
    pub last_merged_at_ms: Option<u64>,
    /// The copy this device's own head names, once it has published one
    /// on the vault's document: a holding's own head.
    pub own_copy: Option<ContentHash>,
    /// What this device has merged from each current device since it
    /// started: the copy that device's last accepted head names, in
    /// ascending order of device id. A holding's peer heads. A device is
    /// missing until a head of its is merged in this run and the vault file
    /// saved with it (so after a restart, until it publishes again), which
    /// says only that this device doesn't claim its copy yet. All are missing
    /// once the file is replaced by other contents: a holding then must not
    /// repeat what an earlier one said. `None` while a merge waits for the
    /// engine to save it: nothing can be claimed then, so write no holding
    /// from it until it says something again.
    pub merged_copies: Option<Vec<(DeviceId, ContentHash)>>,
}

impl VaultSyncStatus {
    /// The status of a vault the core knows nothing about.
    #[must_use]
    pub fn off() -> Self {
        Self {
            phase: Phase::Off,
            merge: MergeStatus::UpToDate,
            publish: PublishStatus::Current,
            kdf_changes: Vec::new(),
            problems: Vec::new(),
            last_merged_at_ms: None,
            own_copy: None,
            merged_copies: Some(Vec::new()),
        }
    }
}

/// Where the process's one node is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NodePhase {
    Unbound,
    Binding,
    Bound {
        node: NodeId,
    },
    Waiting {
        reason: WaitReason,
        retry_at_ms: Option<u64>,
    },
    /// Shut down for the background; the next foreground binds again.
    Suspended,
    /// Shut down for good.
    ShutDown,
}

/// Problems with the core itself rather than one vault.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum NodeProblem {
    /// The state file didn't parse, so the core moved it aside (to
    /// [`UNREADABLE_FILE_NAME`](crate::state_file::UNREADABLE_FILE_NAME))
    /// and started with no record: vaults wait for an unlock before
    /// publishing, every document (one this device created too) waits for
    /// a peer's copy again, and removals it held are no longer pending.
    /// Lasts until the next start.
    StateFileUnreadable,
    /// The state file couldn't be written; the core keeps trying.
    StateFileUnwritable,
    /// The core's loop failed and restarted.
    Restarted,
}

/// The node's status.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeStatus {
    pub phase: NodePhase,
    pub problems: Vec<NodeProblem>,
}
