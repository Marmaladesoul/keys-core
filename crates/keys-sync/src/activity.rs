//! The one stream of activity out of the core, for a client's sync log.
//!
//! Every line is typed: a kind with typed details, a vault token and id
//! prefixes made by [`crate::redact`]. A client renders it; it never
//! composes the line from anything else.

use crate::status::{MergeFailure, RefusalKind};

/// What happened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActivityKind {
    NodeBound,
    NodeLost,
    NodeShutDown,
    /// A document was created for the vault.
    Created,
    /// A document was joined for the vault.
    Joined,
    /// The vault's document opened.
    Opened,
    /// The vault's document isn't in the store.
    DocMissing,
    /// Sync for the vault was turned off: the document was left.
    Left,
    /// The vault was removed: its document was deleted.
    Dropped,
    /// This device's copy was published.
    Published,
    /// A peer's copy merged and changed the vault.
    Merged,
    /// A peer's copy merged and changed nothing.
    MergedNoChange,
    /// A peer's copy merged and parked conflicts.
    ConflictsParked,
    /// A peer's copy was refused.
    CopyRefused(RefusalKind),
    /// A peer's copy failed to merge.
    MergeFailed(MergeFailure),
    /// A peer proposes changed KDF settings for the user to approve.
    KdfChangePending,
    /// The user approved a peer's KDF settings, and the vault took them.
    KdfAdopted,
    /// The user declined a peer's KDF settings.
    KdfDeclined,
    /// A peer joined the document's swarm.
    PeerUp,
    /// A peer left the document's swarm.
    PeerDown,
    /// A round with a peer failed.
    RoundFailed,
    /// The client forgot a peer.
    PeerForgotten,
    /// The state file couldn't be read; the core started with no record.
    StateFileUnreadable,
    /// The core's loop failed and restarted.
    Restarted,
    /// A writer to the account's fleet document wrote more than its
    /// allowance covers, so its newest entries wait (the account reads as
    /// missing them). `peer_prefix` names the writer when it is one of the
    /// account's devices, which is misbehaving if it keeps at it: removing
    /// it is the cure. Without one, it is writers the account doesn't
    /// count, together.
    FleetWriterOverAllowance,
    /// Lines were dropped because the client fell behind; `count` carries
    /// how many.
    LinesDropped,
}

/// One line of activity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncActivity {
    /// When, in milliseconds since the Unix epoch.
    pub at_ms: u64,
    /// The vault it concerns, as [`crate::redact::vault_token`].
    pub vault_token: Option<String>,
    pub kind: ActivityKind,
    /// The peer or device it concerns, as [`crate::redact::id_prefix`].
    pub peer_prefix: Option<String>,
    /// The content it concerns, as [`crate::redact::id_prefix`].
    pub hash_prefix: Option<String>,
    /// A size in bytes, or for [`ActivityKind::LinesDropped`] a count.
    pub count: Option<u64>,
}
