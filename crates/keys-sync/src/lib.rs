//! The per-vault sync session lifecycle for Keys.
//!
//! This is where "a vault" meets "a document". The client says what it
//! wants (which vaults sync, on which document) and what the platform is
//! doing (a vault unlocked, the screen unlocked, the network changed); the
//! core repeatedly compares what is wanted with what is running and acts.
//! An event is only a hint that something may have changed, so a missed one
//! costs a delay, never a vault left out of sync with nothing saying so.
//!
//! # The seam
//!
//! - [`transport`]: the [`Transport`] trait the core drives, implemented
//!   over the document node for real and by an in-memory fake in tests.
//! - [`host`]: the four traits only the platform can implement: reading
//!   vault files ([`VaultFiles`]), handing over a vault's key
//!   ([`VaultKeyProvider`]), keeping the sync identity
//!   ([`SyncIdentityStore`]) and hearing about changes ([`SyncObserver`]).
//! - [`engine`]: an unlocked vault's engine as the core sees it
//!   ([`VaultEngine`]): it merges peers' copies and reports, by content
//!   hash, every vault file it has accepted as the vault's own.
//! - [`status`]: what the core reports, one typed snapshot per vault and one
//!   for the node, with one family of sync problems.
//! - [`activity`]: one typed stream of activity for a client's sync log.
//!
//! # What the core guarantees
//!
//! - **A vault document's copies are attributed by signature.** A copy's
//!   owner is the device whose signing key signed its head record, accepted
//!   only under the author the account's roster binds to that device;
//!   nothing in an entry's key or author alone says who wrote it.
//! - **It reads vault files and never writes them.** It writes only its own
//!   state file and its temp directory.
//! - **Nothing it reports is free text.** Reasons are typed codes and ids
//!   are typed or shortened by [`redact`], so no path, address, ticket or
//!   full id leaves through status or activity.
//! - **It remembers only what isn't secret.** The state file ([`state_file`])
//!   holds ids, hashes, sequences and times, parsed strictly and treated as
//!   absent if it doesn't parse.

pub mod activity;
pub mod config;
pub mod engine;
pub mod host;
pub mod ids;
pub mod redact;
pub mod state_file;
pub mod status;
pub mod transport;

pub use activity::{ActivityKind, SyncActivity};
pub use config::{Clock, SyncConfig, SystemClock, Tunables};
pub use engine::{
    IngestError, IngestOutcome, KdfBounds, PeerKdf, PersistenceTap, VaultEngine, Vouched,
};
pub use host::{
    FailureCode, FileError, IdentityError, KeyError, SyncHost, SyncIdentityStore, SyncObserver,
    VaultFileSnapshot, VaultFiles, VaultKey, VaultKeyProvider,
};
pub use ids::{AuthorId, ContentHash, DeviceId, DocId, NodeId, VaultId, VaultIdError};
pub use status::{
    FileProblem, MergeFailure, MergeStatus, NodePhase, NodeProblem, NodeStatus, PeerKdfChange,
    PeerPresence, Phase, PublishStatus, RefusalKind, SyncProblem, VaultSyncStatus, WaitReason,
};
pub use transport::{
    DocEvent, Entry, EventSink, EventSource, NodeSecret, Transport, TransportBinder,
    TransportError, TransportEvent,
};
