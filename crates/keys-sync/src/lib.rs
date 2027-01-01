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
//! - [`service`]: [`SyncService`], the handle a client holds. Its verbs
//!   enqueue and never block (those with an answer are async); its status
//!   reads a published snapshot.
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
//! - [`fleet`]: the account's fleet document, which the core holds once the
//!   client names the account ([`AccountConfig`]): it reads it whenever it
//!   may have changed, takes the roster from each read, and writes the
//!   records the client gives it, signed with this device's keys.
//! - [`friends`]: the document the account shares with each of its People,
//!   which the core opens, reads and serves once the fleet document links
//!   it, and writes when the client, unlocked, asks.
//!
//! # What the core guarantees
//!
//! - **A vault document's copies are attributed by signature.** A copy's
//!   owner is the device whose signing key signed its head record, accepted
//!   only under the author the account's roster binds to that device (or,
//!   for a vault another account writes too, that account's);
//!   nothing in an entry's key or author alone says who wrote it. Once an
//!   account is named, the roster comes from the core's own read of the
//!   fleet document, whose records are checked against the account
//!   identity key.
//! - **It publishes only bytes the engine vouched for.** A publish reads
//!   the vault file once, hashes that buffer and sends that same buffer,
//!   only if its hash is the one the engine last reported; a file that
//!   matches in size and age but not in bytes waits for an unlock.
//! - **It publishes a vault only while the client says it opens with a
//!   keyfile**, so no copy it publishes rests on a password alone. One known
//!   to have none is given no document either, and a ticket for one's
//!   document is given only while the client says so; while it can't say,
//!   the publish waits.
//! - **A document this device joined publishes nothing until a copy from
//!   another device has merged into it**, so joining never overwrites the
//!   document with a vault that hasn't seen it.
//! - **Nothing a client calls waits on the core, and a stuck client stalls
//!   only its own vault.** Each call into the client runs on the blocking
//!   pool with a deadline, one at a time per vault and kind, and never
//!   while the core holds a lock, so a callback may read status or call a
//!   verb.
//! - **A removal is written down before it starts**, and one cut short
//!   finishes at the next start.
//! - **One document belongs to one vault.** The client's list, a create and
//!   a join can't give a document to a vault while another vault's record
//!   or unfinished removal holds it, and a pairing whose vault was removed
//!   meanwhile, or whose caller stopped waiting, lets its document go.
//! - **It reads vault files and never writes them.** It writes only its own
//!   state file and its temp directory.
//! - **Nothing it reports is free text.** Reasons are typed codes and ids
//!   are typed or shortened by [`redact`], so no path, address, ticket or
//!   full id leaves through status or activity.
//! - **It remembers only what isn't secret, and never writes over what it
//!   can't read.** The state file ([`state_file`]) holds ids, hashes,
//!   sequences and times, parsed strictly. One that doesn't parse is moved
//!   aside and treated as absent; one that can't be read at all is waited
//!   for, with nothing syncing meanwhile.

pub mod activity;
mod actor;
mod board;
mod budget;
pub mod config;
pub mod engine;
pub mod first_copy;
pub mod fleet;
mod foreign;
pub mod friends;
pub mod host;
pub mod ids;
pub mod index;
mod keyfile;
pub mod password;
pub mod redact;
pub mod rekey;
mod round;
pub mod service;
pub mod state_file;
pub mod status;
pub mod succession;
pub mod switch;
pub mod transport;

pub use activity::{ActivityKind, SyncActivity};
pub use config::{ALLOWANCE_UNIT_BYTES, Clock, Rate, SyncConfig, SystemClock, Tunables};
pub use engine::{
    IngestError, IngestOutcome, Ingested, KdfBounds, KdfCostId, MirrorHeld, MirrorPoint, PeerKdf,
    PersistenceTap, VaultEngine, Vouched,
};
pub use first_copy::{CopiesSkipped, CopyOpener, CopyOpens, FirstCopy, FirstCopyRefused};
pub use fleet::{
    AccountConfig, AccountPhase, AccountProblem, AccountStatus, MAX_BYTES_BY_OTHERS,
    MAX_BYTES_PER_KNOWN_WRITER, MAX_BYTES_PER_READ, MAX_ENTRIES_PER_KNOWN_WRITER,
    MAX_FLEET_ENTRIES, MAX_WRITERS_TAKEN_FIRST,
};
pub use friends::{
    FriendshipPhase, FriendshipProblem, FriendshipRefused, FriendshipStatus, PersonEnded, Tended,
};
pub use host::{
    FailureCode, FileError, IdentityError, KeyError, SyncHost, SyncIdentityStore, SyncObserver,
    VaultFileSnapshot, VaultFiles, VaultKey, VaultKeyProvider,
};
pub use ids::{AuthorId, ContentHash, DeviceId, DocId, NodeId, VaultId, VaultIdError};
pub use index::{IndexOutcome, IndexVault, IndexVaultError, IndexedVault, TakePart, TakenPart};
pub use keyfile::SealedFactors;
pub use password::{ChangePassword, PasswordError};
pub use rekey::{
    MoveWord, OfferedMove, RekeyOffer, RekeyRefused, RekeyVault, RekeyVaultError, RekeyedVault,
    RekeyedVaultIs, Vouch,
};
pub use service::{Removal, SyncHint, SyncService, VaultSyncWanted, VerbError};
pub use status::{
    FileProblem, MergeFailure, MergeStatus, NodePhase, NodeProblem, NodeStatus, PeerKdfChange,
    PeerPresence, Phase, PublishStatus, RefusalKind, SyncProblem, VaultSyncStatus, WaitReason,
};
pub use succession::{
    ByCode, FleetMove, KeysReplacedBy, LostOrStolen, RekeyedVaultInput, RemoveDevice,
    RemoveDeviceError,
};
pub use switch::{
    SwitchOffRefused, SwitchOn, SwitchOnError, SwitchedOn, SwitchedOnVault, TakeUpRefused,
};
pub use transport::{
    AuthorOrder, AuthorRank, DocEvent, Entry, EntryPick, EntryQuery, EntryRef, EventSink,
    EventSource, MAX_WRITER_ROLL, NodeSecret, Picked, Picking, RoundEnd, Transport,
    TransportBinder, TransportError, TransportEvent, WriteAccess, WriterRoll, Writers,
};
