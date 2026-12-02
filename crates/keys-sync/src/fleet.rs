//! The account's fleet document, held and read by the core.
//!
//! The fleet document says which devices are the account's: the roster the
//! core reads vault documents by. Once the client names it
//! ([`AccountConfig`]), the core keeps it open whenever the node runs,
//! reads it again whenever it may have changed, and takes the roster from
//! each read itself, so a device added or removed elsewhere changes whose
//! copies are merged here without the client doing anything.
//!
//! # Reading
//!
//! A read lists the document's entries, fetches each one small enough to be
//! a record ([`fleet_entry_to_fetch`]), and hands them, together with the
//! entries the last read kept, to [`read_fleet`]. What that keeps is written
//! to the state file, so the document can't go back across a restart.
//!
//! The writers the account already knows (the roster's authors, the
//! authors of what was kept, and this node) are listed one at a time, each
//! capped ([`MAX_ENTRIES_PER_KNOWN_WRITER`]), and fetched first; every
//! other writer's entries come from one listing of the whole document,
//! capped too ([`MAX_FLEET_ENTRIES`]), and are fetched after. A writer that
//! floods the document past that cap costs only the unknown writers'
//! entries ([`AccountProblem::TooManyEntries`]); a known writer past its own
//! cap, only its own new ones. Fetches run a few at a time, and a read ends
//! at its deadline: what isn't fetched by then waits for the next read,
//! which is then tried again on back-off ([`AccountProblem::Incomplete`]).
//! The roster is taken from whatever a read did fetch.
//!
//! Before any of that, what was kept is read on its own: a kept entry that
//! no longer opens means the account was named with the wrong fleet key or
//! identity, and the read takes nothing ([`AccountProblem::Mismatch`]), so a
//! mistake can't wipe what was kept.
//!
//! Listing every writer's entries is right only for this document: every
//! writer holds its write secret by right (an account device, or one the
//! account let go), unlike a vault document's, which the core reads only
//! under the roster's authors.
//!
//! # Writing
//!
//! A record is signed with this device's signing key at its next sequence
//! there ([`next_sequence`]) and sealed under the fleet key before it is
//! written under this node's author. The sequence is recorded before the
//! write starts, so two writes never share one.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use keys_account::fleet::{
    AccountAnchor, FleetEntry, FleetRead, FleetRecord, FleetRefused, MAX_SEALED_BYTES,
    SealedRecord, fleet_entry_to_fetch, read_fleet, seal_record,
};
use keys_account::next_sequence;
use keys_pairing::keys::PUBLIC_KEY_BYTES;
use keys_pairing::{DeviceSyncKeys, FleetKey};

use crate::ids::{AuthorId, ContentHash, DocId};
use crate::service::VerbError;
use crate::succession::FleetMove;
use crate::transport::{Entry, EntryRef, Transport, TransportError, Writers};

/// The most entries one listing of the whole fleet document takes; past it
/// a read skips the writers it doesn't know
/// ([`AccountProblem::TooManyEntries`]).
pub const MAX_FLEET_ENTRIES: usize = 4096;

/// The most entries a read takes from one writer it knows. No device writes
/// more records than a read keeps in all, so past it the writer is
/// misbehaving, and its new entries are skipped.
pub const MAX_ENTRIES_PER_KNOWN_WRITER: usize = crate::state_file::MAX_KEPT_FLEET_ENTRIES;

/// How many entries a read fetches at once.
const FETCHES_AT_ONCE: usize = 8;

/// The account the device belongs to: its identity key, its fleet key, and
/// its fleet document.
#[derive(Clone)]
pub struct AccountConfig {
    /// The account identity public key.
    pub identity: [u8; PUBLIC_KEY_BYTES],
    /// The account's recovery public key, which can replace the identity
    /// key ([`AccountAnchor`]). A client keeps it beside the identity key,
    /// where it can be read while the app is locked, so a locked device
    /// still follows a replacement.
    pub recovery: [u8; PUBLIC_KEY_BYTES],
    /// The fleet key, which seals every record in the document.
    pub fleet_key: Arc<FleetKey>,
    /// The fleet document.
    pub doc: DocId,
}

impl fmt::Debug for AccountConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AccountConfig")
            .field("doc", &self.doc)
            .finish_non_exhaustive()
    }
}

impl PartialEq for AccountConfig {
    /// The same account and document. The fleet key isn't compared: one
    /// document has one key.
    fn eq(&self, other: &Self) -> bool {
        self.identity == other.identity && self.recovery == other.recovery && self.doc == other.doc
    }
}

impl AccountConfig {
    /// The account the document is read as.
    fn anchor(&self) -> AccountAnchor {
        AccountAnchor {
            identity: self.identity,
            recovery: self.recovery,
        }
    }
}

/// Where the fleet document is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccountPhase {
    /// No account has been named.
    NoAccount,
    /// The node is binding, or the document is opening.
    Opening,
    /// The document is open, and read whenever it changes.
    Open,
    /// The document isn't in this device's store: join it again.
    Missing,
    /// Opening the document failed; it is tried again on back-off.
    Waiting,
}

/// Something wrong with reading the fleet document.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum AccountProblem {
    /// What this device kept doesn't open under the account as named: the
    /// wrong fleet key or identity. Nothing is read until it does.
    Mismatch,
    /// A writer holds more entries than a read takes from it, or the
    /// document more than a read lists, so some were skipped.
    TooManyEntries,
    /// Some entries couldn't be fetched; the read is tried again.
    Incomplete,
    /// The last read kept more than the state file holds, so what it kept
    /// lasts for this run only.
    KeptTooLarge,
}

/// What the client sees of the account.
#[derive(Debug, Clone)]
pub struct AccountStatus {
    /// The account's identity public key; `None` exactly when the phase is
    /// [`AccountPhase::NoAccount`].
    pub identity: Option<[u8; PUBLIC_KEY_BYTES]>,
    pub phase: AccountPhase,
    /// The newest read: the account's devices, vaults, people and settings.
    pub read: Option<Arc<FleetRead>>,
    /// The fleet key `read` was made with; `None` exactly when `read` is.
    /// A key given since for the same document may differ (until a read
    /// with it lands); this is the one to act on `read` with.
    pub read_key: Option<Arc<FleetKey>>,
    pub problems: Vec<AccountProblem>,
    /// When the document was last read in full, in milliseconds since the
    /// Unix epoch.
    pub last_read_ms: Option<u64>,
    /// The account moved to a new fleet document, by a removal run here or
    /// one this device followed: name it ([`crate::SyncService::set_account`]),
    /// then, once that returns `Ok`, store its key and document in place of
    /// the old.
    pub moved: Option<FleetMove>,
}

impl AccountStatus {
    pub(crate) fn none() -> Self {
        Self {
            identity: None,
            phase: AccountPhase::NoAccount,
            read: None,
            read_key: None,
            problems: Vec::new(),
            last_read_ms: None,
            moved: None,
        }
    }
}

/// Fetched entry values by content hash, carried from one read to the next
/// so an unchanged entry isn't fetched again.
pub(crate) type FetchedCache = BTreeMap<ContentHash, Vec<u8>>;

/// How a read went.
pub(crate) struct ReadOutcome {
    pub(crate) read: FleetRead,
    /// Values of the entries fetched this time, for the next read.
    pub(crate) fetched: FetchedCache,
    /// Some entries couldn't be fetched now.
    pub(crate) incomplete: bool,
    /// Some entries were skipped for being past a cap.
    pub(crate) too_many: bool,
}

/// Why a read took nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReadFailure {
    /// What was kept doesn't open under the account as named.
    Mismatch,
    Transport(TransportError),
}

/// What a read is given: the account, what the last read kept, the writers
/// the account knows, and the values fetched last time.
pub(crate) struct ReadInput {
    pub(crate) config: AccountConfig,
    pub(crate) kept: Vec<FleetEntry>,
    pub(crate) known: BTreeSet<AuthorId>,
    pub(crate) previous: Arc<FetchedCache>,
    pub(crate) call_timeout: Duration,
    pub(crate) deadline: Duration,
}

/// Lists, fetches and reads the fleet document.
pub(crate) async fn read<T: Transport>(
    transport: Arc<T>,
    input: ReadInput,
) -> Result<ReadOutcome, ReadFailure> {
    let ReadInput {
        config,
        kept,
        known,
        previous,
        call_timeout,
        deadline,
    } = input;
    let deadline = tokio::time::Instant::now() + deadline;
    if !kept.is_empty() && !kept_still_opens(&config, kept.clone()).await? {
        return Err(ReadFailure::Mismatch);
    }
    let listed = list(&transport, config.doc, &known, call_timeout).await?;
    let mut entries = kept;
    let mut fetched = FetchedCache::new();
    let mut incomplete = listed.incomplete;
    let mut to_fetch = Vec::new();
    for entry in listed.entries {
        if !fleet_entry_to_fetch(entry.size) {
            continue;
        }
        match previous.get(&entry.hash) {
            Some(value) => {
                fetched.insert(entry.hash, value.clone());
                entries.push(fleet_entry(entry, value.clone()));
            }
            None => to_fetch.push(entry),
        }
    }
    let max = u64::try_from(MAX_SEALED_BYTES).unwrap_or(u64::MAX);
    let mut pending = to_fetch.into_iter();
    let mut running = tokio::task::JoinSet::new();
    loop {
        while running.len() < FETCHES_AT_ONCE
            && let Some(entry) = pending.next()
        {
            let transport = Arc::clone(&transport);
            let doc = config.doc;
            running.spawn(async move {
                let entry_ref = EntryRef {
                    author: entry.author,
                    key: entry.key.clone(),
                };
                let result = tokio::time::timeout(
                    call_timeout,
                    transport.fetch(doc, entry_ref, entry.hash, max),
                )
                .await
                .unwrap_or(Err(TransportError::Failed));
                (entry, result)
            });
        }
        let Ok(next) = tokio::time::timeout_at(deadline, running.join_next()).await else {
            // Out of time: the rest waits for the next read.
            running.abort_all();
            incomplete = true;
            break;
        };
        let Some(joined) = next else {
            break;
        };
        let Ok((entry, result)) = joined else {
            incomplete = true;
            continue;
        };
        match result {
            Ok(value) => {
                fetched.insert(entry.hash, value.clone());
                entries.push(fleet_entry(entry, value));
            }
            Err(TransportError::NodeLost) => {
                running.abort_all();
                return Err(ReadFailure::Transport(TransportError::NodeLost));
            }
            // Over the cap: never a record, so skipped.
            Err(TransportError::ContentTooLarge) => {}
            Err(_) => incomplete = true,
        }
    }
    let read = tokio::task::spawn_blocking(move || {
        read_fleet(&config.anchor(), &config.fleet_key, &config.doc.0, entries)
    })
    .await
    .map_err(|_| ReadFailure::Transport(TransportError::Failed))?;
    Ok(ReadOutcome {
        read,
        fetched,
        incomplete,
        too_many: listed.too_many,
    })
}

/// Whether every kept entry still opens under `config`. Each opened once,
/// under the account as it was named then; one that is refused now for
/// anything but its signer's removal or a clash with a newer enrolment says
/// the account is named differently.
async fn kept_still_opens(
    config: &AccountConfig,
    kept: Vec<FleetEntry>,
) -> Result<bool, ReadFailure> {
    let config = config.clone();
    let read = tokio::task::spawn_blocking(move || {
        read_fleet(&config.anchor(), &config.fleet_key, &config.doc.0, kept)
    })
    .await
    .map_err(|_| ReadFailure::Transport(TransportError::Failed))?;
    Ok(read
        .refused
        .iter()
        .all(|r| matches!(r.reason, FleetRefused::Removed | FleetRefused::Clashing)))
}

/// What the listings found, known writers' entries first.
struct Listed {
    entries: Vec<Entry>,
    incomplete: bool,
    too_many: bool,
}

/// Lists each known writer's entries, then every other writer's.
async fn list<T: Transport>(
    transport: &Arc<T>,
    doc: DocId,
    known: &BTreeSet<AuthorId>,
    call_timeout: Duration,
) -> Result<Listed, ReadFailure> {
    let mut listed = Listed {
        entries: Vec::new(),
        incomplete: false,
        too_many: false,
    };
    for author in known {
        listing(
            transport,
            doc,
            &Writers::Only(*author),
            MAX_ENTRIES_PER_KNOWN_WRITER,
            call_timeout,
            &mut listed,
        )
        .await?;
    }
    listing(
        transport,
        doc,
        &Writers::Except(known.clone()),
        MAX_FLEET_ENTRIES,
        call_timeout,
        &mut listed,
    )
    .await?;
    Ok(listed)
}

/// One listing, added to `listed`: `writers`' entries, or a note of why
/// there are none.
async fn listing<T: Transport>(
    transport: &Arc<T>,
    doc: DocId,
    writers: &Writers,
    max_entries: usize,
    call_timeout: Duration,
    listed: &mut Listed,
) -> Result<(), ReadFailure> {
    let result = tokio::time::timeout(
        call_timeout,
        transport.list_all_entries(doc, writers, max_entries),
    )
    .await
    .unwrap_or(Err(TransportError::Failed));
    match result {
        Ok(entries) => listed.entries.extend(entries),
        Err(TransportError::TooManyEntries) => listed.too_many = true,
        Err(e @ (TransportError::NodeLost | TransportError::DocMissing)) => {
            return Err(ReadFailure::Transport(e));
        }
        Err(_) => listed.incomplete = true,
    }
    Ok(())
}

fn fleet_entry(entry: Entry, value: Vec<u8>) -> FleetEntry {
    FleetEntry {
        author: entry.author.0,
        key: entry.key,
        value,
    }
}

/// Why a fleet record couldn't be written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WriteFailure {
    /// The record can't be sealed as given (an account record that isn't
    /// this account's, say).
    Unsealable,
    Transport(TransportError),
}

impl From<WriteFailure> for VerbError {
    fn from(failure: WriteFailure) -> Self {
        match failure {
            WriteFailure::Unsealable => Self::Unsealable,
            WriteFailure::Transport(e) => Self::Transport(e),
        }
    }
}

/// The sequence for this device's next record in the fleet document, after
/// `previous`; `None` once there is none left.
pub(crate) fn next(previous: Option<u64>, now_micros: u64) -> Option<u64> {
    next_sequence(previous, now_micros)
}

/// Seals `record` at `sequence` as this device's, under the fleet key.
pub(crate) fn seal(
    config: &AccountConfig,
    device: &DeviceSyncKeys,
    sequence: u64,
    record: &FleetRecord,
) -> Result<SealedRecord, WriteFailure> {
    seal_record(&config.fleet_key, &config.doc.0, device, sequence, record)
        .map_err(|_| WriteFailure::Unsealable)
}

/// Writes a sealed record under this node's author.
pub(crate) async fn put<T: Transport>(
    transport: Arc<T>,
    doc: DocId,
    sealed: SealedRecord,
    call_timeout: std::time::Duration,
) -> Result<(), WriteFailure> {
    tokio::time::timeout(
        call_timeout,
        transport.set_entry(doc, sealed.key.to_vec(), sealed.value),
    )
    .await
    .map_err(|_| WriteFailure::Transport(TransportError::Failed))?
    .map(|_| ())
    .map_err(WriteFailure::Transport)
}
