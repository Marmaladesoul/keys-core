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
//! a record ([`fleet_entry_to_fetch`]), and hands them, and apart from them
//! the entries the last read kept, to [`read_fleet`]. What that keeps is written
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
//! The roster is taken from whatever a read did fetch. A read notes whose
//! entries it missed (`Missed`) and which listings were past their cap
//! (`Overflowed`), held with the read and never stored: a move needs a
//! read that missed and left unlisted nothing of the devices it waits for
//! (`RemovalSet::may_miss`).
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
use keys_pairing::keys::{RECOVERY_PUBLIC_KEY_BYTES, SIGNING_PUBLIC_KEY_BYTES};
use keys_pairing::{DeviceSyncKeys, FleetKey};
use tokio::time::Instant;

use crate::friends::FriendshipStatus;
use crate::ids::{AuthorId, ContentHash, DocId, NodeId};
use crate::service::VerbError;
use crate::succession::FleetMove;
use crate::transport::{DocEvent, Entry, EntryRef, RoundEnd, Transport, TransportError, Writers};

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
    pub identity: [u8; SIGNING_PUBLIC_KEY_BYTES],
    /// The account's recovery public key, which can replace the identity
    /// key ([`AccountAnchor`]). A client keeps it beside the identity key,
    /// where it can be read while the app is locked, so a locked device
    /// still follows a replacement.
    pub recovery: [u8; RECOVERY_PUBLIC_KEY_BYTES],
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
    pub identity: Option<[u8; SIGNING_PUBLIC_KEY_BYTES]>,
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
    /// The account's other current devices that haven't said what they are
    /// in this document, by device id, ascending: as far as this device can
    /// tell, they haven't followed the account's last move here. Another
    /// removal before they do can leave them behind, since each device
    /// serves only the document just before its current one. Say so before
    /// one, but never refuse it: a device that never comes back stays listed
    /// until it is removed itself. `None` while this device can't tell: no
    /// read yet, or one that missed entries, which may be theirs.
    ///
    /// Empty in the account's first document, which no move made. Empty
    /// too on a device that has taken up no move, until the record of the
    /// one that made this document reaches it. A device whose records haven't
    /// arrived at all isn't named.
    pub yet_to_follow: Option<Vec<keys_account::fleet::DeviceId>>,
    /// The account's other devices, by endpoint, as this device last read
    /// them, that answer it but have gone on saying they don't sync the
    /// document it is on, ascending, while none does. A device the account
    /// moved on without sees this, and so does one removed long enough ago
    /// that nobody serves it its removal: it can't tell which it is, nor
    /// whether a peer forgot the account instead, or hasn't read it in full
    /// since it started. One is enough to raise it while the others are
    /// off, a removed device included, so it is no reason on its own to
    /// forget the account. Empty while none has answered, which says
    /// nothing.
    pub no_longer_served_by: Vec<NodeId>,
    /// The account's friendships, ascending by Person: one for each the
    /// fleet document links, but not those the account has ended.
    pub friendships: Vec<FriendshipStatus>,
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
            yet_to_follow: None,
            no_longer_served_by: Vec::new(),
            friendships: Vec::new(),
        }
    }
}

/// What peers answer when asked to sync the account's document. Never
/// stored, and begun again with each node: a device started or resumed asks
/// them again.
#[derive(Debug, Default)]
pub(crate) struct DocAnswers {
    peers: BTreeMap<NodeId, DocAnswer>,
}

#[derive(Debug, Clone, Copy)]
enum DocAnswer {
    Served,
    /// It answered at each of these times, the first and the latest, that
    /// it isn't syncing the document, and never otherwise between.
    NotServed {
        first: Instant,
        latest: Instant,
    },
}

impl DocAnswers {
    /// Notes what `event`, seen at `now`, says of a peer. A round that failed
    /// any other way is no answer: refusals either side of one aren't a
    /// stretch, so it starts the count again, but a peer that had already
    /// answered so for `after` stands by it. Nor does a peer that synced
    /// once speak for the document once it is out of reach.
    pub(crate) fn note(&mut self, event: &DocEvent, now: Instant, after: Duration) {
        match event {
            DocEvent::NeighborUp(peer)
            | DocEvent::SyncFinished {
                peer,
                end: RoundEnd::Synced,
            } => {
                self.peers.insert(*peer, DocAnswer::Served);
            }
            DocEvent::SyncFinished {
                peer,
                end: RoundEnd::NotServed,
            } => {
                let first = match self.peers.get(peer) {
                    Some(DocAnswer::NotServed { first, .. }) => *first,
                    Some(DocAnswer::Served) | None => now,
                };
                self.peers
                    .insert(*peer, DocAnswer::NotServed { first, latest: now });
            }
            DocEvent::EntriesChanged | DocEvent::ContentReady | DocEvent::NeighborDown(_) => {}
            DocEvent::SyncFinished {
                peer,
                end: RoundEnd::Failed,
            } => {
                let stands = matches!(self.peers.get(peer), Some(DocAnswer::NotServed { first, latest })
                    if lasted(*first, *latest, after));
                if !stands {
                    self.peers.remove(peer);
                }
            }
        }
    }

    /// Which of `devices` have answered for `after` that they aren't
    /// syncing the document, unless another's latest answer is that it is.
    /// Anyone who has the document's ticket can answer as any number of
    /// other peers, so those say nothing.
    pub(crate) fn no_longer_served_by(
        &self,
        after: Duration,
        devices: &BTreeSet<NodeId>,
    ) -> Vec<NodeId> {
        let answers = || self.peers.iter().filter(|(peer, _)| devices.contains(peer));
        if answers().any(|(_, answer)| matches!(answer, DocAnswer::Served)) {
            return Vec::new();
        }
        answers()
            .filter(|(_, answer)| {
                matches!(answer, DocAnswer::NotServed { first, latest }
                    if lasted(*first, *latest, after))
            })
            .map(|(peer, _)| *peer)
            .collect()
    }
}

/// Whether the stretch from `first` to `latest` is at least `after`.
fn lasted(first: Instant, latest: Instant, after: Duration) -> bool {
    latest.saturating_duration_since(first) >= after
}

/// Fetched entry values by content hash, carried from one read to the next
/// so an unchanged entry isn't fetched again.
pub(crate) type FetchedCache = BTreeMap<ContentHash, Vec<u8>>;

/// How a read went.
pub(crate) struct ReadOutcome {
    pub(crate) read: FleetRead,
    /// Values of the entries fetched this time, for the next read.
    pub(crate) fetched: FetchedCache,
    /// What couldn't be fetched now.
    pub(crate) missed: Missed,
    /// Which listings were past their cap, leaving entries unlisted.
    pub(crate) overflowed: Overflowed,
}

impl ReadOutcome {
    /// Some entries couldn't be fetched now.
    pub(crate) fn incomplete(&self) -> bool {
        self.missed != Missed::Nothing
    }
}

/// Which entries a read couldn't fetch.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) enum Missed {
    /// Every entry listed was fetched (or skipped for being over the cap,
    /// which no record is).
    #[default]
    Nothing,
    /// Some of these writers' entries, and only theirs.
    Writers(BTreeSet<AuthorId>),
    /// A listing failed, or a fetch was lost without its entry: whose
    /// entries are missing isn't known.
    Unknown,
}

impl Missed {
    /// Whether every entry missed was written by one of `writers`.
    pub(crate) fn only_by(&self, writers: &BTreeSet<AuthorId>) -> bool {
        match self {
            Self::Nothing => true,
            Self::Writers(missed) => missed.is_subset(writers),
            Self::Unknown => false,
        }
    }

    /// Whether no entry missed was written by one of `writers`.
    pub(crate) fn spares(&self, writers: &BTreeSet<AuthorId>) -> bool {
        match self {
            Self::Nothing => true,
            Self::Writers(missed) => missed.is_disjoint(writers),
            Self::Unknown => false,
        }
    }
}

/// Which listings a read found past their cap, so some entries went
/// unlisted.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct Overflowed {
    /// Known writers past their own cap.
    writers: BTreeSet<AuthorId>,
    /// The listing of every other writer was past its cap: the known
    /// writers it left out, so any writer but these may have entries
    /// unlisted.
    others: Option<BTreeSet<AuthorId>>,
}

impl Overflowed {
    /// Whether any listing was past its cap.
    pub(crate) fn any(&self) -> bool {
        !self.writers.is_empty() || self.others.is_some()
    }

    /// Whether every entry left unlisted was written by one of `writers`.
    pub(crate) fn only_by(&self, writers: &BTreeSet<AuthorId>) -> bool {
        self.writers.is_subset(writers) && self.others.is_none()
    }

    /// Whether every entry `writers` wrote was listed.
    pub(crate) fn spares(&self, writers: &BTreeSet<AuthorId>) -> bool {
        self.writers.is_disjoint(writers)
            && self
                .others
                .as_ref()
                .is_none_or(|known| writers.is_subset(known))
    }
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
    let caps = ListingCaps {
        known_writer: MAX_ENTRIES_PER_KNOWN_WRITER,
        others: MAX_FLEET_ENTRIES,
    };
    let listed = list(&transport, config.doc, &known, caps, call_timeout).await?;
    let fetched = fetch(
        &transport,
        config.doc,
        listed
            .entries
            .into_iter()
            .filter(|e| fleet_entry_to_fetch(e.size)),
        FetchLimits {
            max_bytes: MAX_SEALED_BYTES,
            call_timeout,
            deadline,
        },
        &previous,
    )
    .await?;
    let missed = if listed.incomplete {
        Missed::Unknown
    } else {
        fetched.missed
    };
    let entries = fetched
        .entries
        .into_iter()
        .map(|(entry, value)| fleet_entry(entry, value))
        .collect();
    let read = read_off_thread(config, kept, entries).await?;
    Ok(ReadOutcome {
        read,
        fetched: fetched.values,
        missed,
        overflowed: listed.overflowed,
    })
}

/// What bounds fetching a listing's entries.
#[derive(Clone, Copy)]
pub(crate) struct FetchLimits {
    /// The longest value fetched.
    pub(crate) max_bytes: usize,
    pub(crate) call_timeout: Duration,
    /// When to stop: what isn't fetched by then is missed.
    pub(crate) deadline: tokio::time::Instant,
}

/// The entries fetched, in no order.
pub(crate) struct Fetched {
    pub(crate) entries: Vec<(Entry, Vec<u8>)>,
    /// Their values, for the next read.
    pub(crate) values: FetchedCache,
    pub(crate) missed: Missed,
}

/// Fetches the value of each of `entries` in `doc`, a few at a time, but for
/// those `previous` has.
pub(crate) async fn fetch<T: Transport>(
    transport: &Arc<T>,
    doc: DocId,
    entries: impl IntoIterator<Item = Entry>,
    limits: FetchLimits,
    previous: &FetchedCache,
) -> Result<Fetched, ReadFailure> {
    let mut with_values = Vec::new();
    let mut values = FetchedCache::new();
    let mut outstanding = Outstanding::default();
    let mut to_fetch = Vec::new();
    for entry in entries {
        if let Some(value) = previous.get(&entry.hash) {
            values.insert(entry.hash, value.clone());
            with_values.push((entry, value.clone()));
        } else {
            outstanding.add(entry.author);
            to_fetch.push(entry);
        }
    }
    let max = u64::try_from(limits.max_bytes).unwrap_or(u64::MAX);
    let mut pending = to_fetch.into_iter();
    let mut running = tokio::task::JoinSet::new();
    loop {
        while running.len() < FETCHES_AT_ONCE
            && let Some(entry) = pending.next()
        {
            let transport = Arc::clone(transport);
            running.spawn(async move {
                let entry_ref = EntryRef {
                    author: entry.author,
                    key: entry.key.clone(),
                };
                let result = tokio::time::timeout(
                    limits.call_timeout,
                    transport.fetch(doc, entry_ref, entry.hash, max),
                )
                .await
                .unwrap_or(Err(TransportError::Failed));
                (entry, result)
            });
        }
        let Ok(next) = tokio::time::timeout_at(limits.deadline, running.join_next()).await else {
            // Out of time: the rest waits for the next read.
            running.abort_all();
            break;
        };
        let Some(joined) = next else {
            break;
        };
        let Ok((entry, result)) = joined else {
            outstanding.unknown = true;
            continue;
        };
        let author = entry.author;
        let fetched_or_skipped = match result {
            Ok(value) => {
                values.insert(entry.hash, value.clone());
                with_values.push((entry, value));
                true
            }
            Err(TransportError::NodeLost) => {
                running.abort_all();
                return Err(ReadFailure::Transport(TransportError::NodeLost));
            }
            // Over the cap: never a record, so skipped.
            Err(TransportError::ContentTooLarge) => true,
            Err(_) => false,
        };
        if fetched_or_skipped {
            outstanding.done(author);
        }
    }
    Ok(Fetched {
        entries: with_values,
        values,
        missed: outstanding.missed(),
    })
}

/// What a read hasn't fetched yet: each writer's entries, or that whose
/// entries are missing isn't known.
#[derive(Default)]
struct Outstanding {
    by_writer: BTreeMap<AuthorId, usize>,
    /// A listing failed, or a fetch was lost without its entry.
    unknown: bool,
}

impl Outstanding {
    fn add(&mut self, author: AuthorId) {
        *self.by_writer.entry(author).or_default() += 1;
    }

    fn done(&mut self, author: AuthorId) {
        if let Some(count) = self.by_writer.get_mut(&author) {
            *count -= 1;
            if *count == 0 {
                self.by_writer.remove(&author);
            }
        }
    }

    fn missed(self) -> Missed {
        if self.unknown {
            Missed::Unknown
        } else if self.by_writer.is_empty() {
            Missed::Nothing
        } else {
            Missed::Writers(self.by_writer.into_keys().collect())
        }
    }
}

/// [`read_fleet`] of `kept` and `fetched` under `config`, off the async
/// threads.
async fn read_off_thread(
    config: AccountConfig,
    kept: Vec<FleetEntry>,
    fetched: Vec<FleetEntry>,
) -> Result<FleetRead, ReadFailure> {
    tokio::task::spawn_blocking(move || {
        read_fleet(
            &config.anchor(),
            &config.fleet_key,
            &config.doc.0,
            kept,
            fetched,
        )
    })
    .await
    .map_err(|_| ReadFailure::Transport(TransportError::Failed))
}

/// Whether every kept entry still opens under `config`. Each opened once,
/// under the account as it was named then; one that is refused now for
/// anything but its signer's removal or a clash with a newer enrolment says
/// the account is named differently.
async fn kept_still_opens(
    config: &AccountConfig,
    kept: Vec<FleetEntry>,
) -> Result<bool, ReadFailure> {
    let read = read_off_thread(config.clone(), kept, Vec::new()).await?;
    Ok(read
        .refused
        .iter()
        .all(|r| matches!(r.reason, FleetRefused::Removed | FleetRefused::Clashing)))
}

/// What the listings found, known writers' entries first.
pub(crate) struct Listed {
    pub(crate) entries: Vec<Entry>,
    pub(crate) incomplete: bool,
    pub(crate) overflowed: Overflowed,
}

/// The most entries each listing takes.
#[derive(Clone, Copy)]
pub(crate) struct ListingCaps {
    /// From one writer the account knows.
    pub(crate) known_writer: usize,
    /// From the whole document, for every other writer's.
    pub(crate) others: usize,
}

/// Lists each known writer's entries, then every other writer's.
pub(crate) async fn list<T: Transport>(
    transport: &Arc<T>,
    doc: DocId,
    known: &BTreeSet<AuthorId>,
    caps: ListingCaps,
    call_timeout: Duration,
) -> Result<Listed, ReadFailure> {
    let mut listed = list_by(transport, doc, known, caps.known_writer, call_timeout).await?;
    listing(
        transport,
        doc,
        &Writers::Except(known.clone()),
        caps.others,
        call_timeout,
        &mut listed,
    )
    .await?;
    Ok(listed)
}

/// Lists `doc`'s entries by each of `authors`, each up to a cap.
pub(crate) async fn list_by<T: Transport>(
    transport: &Arc<T>,
    doc: DocId,
    authors: &BTreeSet<AuthorId>,
    max_entries: usize,
    call_timeout: Duration,
) -> Result<Listed, ReadFailure> {
    let mut listed = Listed {
        entries: Vec::new(),
        incomplete: false,
        overflowed: Overflowed::default(),
    };
    for author in authors {
        listing(
            transport,
            doc,
            &Writers::Only(*author),
            max_entries,
            call_timeout,
            &mut listed,
        )
        .await?;
    }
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
        Err(TransportError::TooManyEntries) => match writers {
            Writers::Only(author) => {
                listed.overflowed.writers.insert(*author);
            }
            Writers::Except(known) => listed.overflowed.others = Some(known.clone()),
        },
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

#[cfg(test)]
mod tests {
    use super::*;

    fn author(byte: u8) -> AuthorId {
        AuthorId([byte; 32])
    }

    #[test]
    fn a_writer_is_missed_until_every_entry_of_theirs_is_fetched() {
        let mut outstanding = Outstanding::default();
        outstanding.add(author(1));
        outstanding.add(author(1));
        outstanding.add(author(2));
        outstanding.done(author(1));
        outstanding.done(author(2));
        assert_eq!(
            outstanding.missed(),
            Missed::Writers(BTreeSet::from([author(1)]))
        );
    }

    #[test]
    fn a_read_that_fetched_everything_missed_nothing() {
        let mut outstanding = Outstanding::default();
        outstanding.add(author(1));
        outstanding.done(author(1));
        // A fetch finishing for a writer nothing was listed under changes nothing.
        outstanding.done(author(2));
        assert_eq!(outstanding.missed(), Missed::Nothing);
    }

    #[test]
    fn a_lost_fetch_or_listing_leaves_whose_entries_are_missed_unknown() {
        let mut outstanding = Outstanding::default();
        outstanding.add(author(1));
        outstanding.unknown = true;
        assert_eq!(outstanding.missed(), Missed::Unknown);
    }

    #[test]
    fn a_miss_spares_the_writers_it_missed_nothing_of() {
        let remaining = BTreeSet::from([author(2)]);
        assert!(Missed::Nothing.spares(&remaining));
        assert!(Missed::Writers(BTreeSet::from([author(1)])).spares(&remaining));
        assert!(!Missed::Writers(BTreeSet::from([author(1), author(2)])).spares(&remaining));
        assert!(!Missed::Unknown.spares(&remaining));
        assert!(!Missed::Unknown.spares(&BTreeSet::new()));
    }

    #[test]
    fn only_the_named_writers_misses_and_overflow_count_as_theirs() {
        let removed = BTreeSet::from([author(1)]);
        assert!(Missed::Nothing.only_by(&removed));
        assert!(Missed::Writers(BTreeSet::from([author(1)])).only_by(&removed));
        assert!(!Missed::Writers(BTreeSet::from([author(1), author(2)])).only_by(&removed));
        assert!(!Missed::Unknown.only_by(&removed));

        let mut overflowed = Overflowed::default();
        assert!(overflowed.only_by(&removed));
        overflowed.writers.insert(author(1));
        assert!(overflowed.only_by(&removed));
        overflowed.writers.insert(author(2));
        assert!(!overflowed.only_by(&removed));
        // The listing of every other writer may leave out anyone's.
        let others = Overflowed {
            others: Some(BTreeSet::from([author(1)])),
            ..Overflowed::default()
        };
        assert!(!others.only_by(&removed));
    }

    #[test]
    fn an_overflowed_listing_spares_only_the_writers_it_left_out() {
        let remaining = BTreeSet::from([author(2)]);
        let mut overflowed = Overflowed::default();
        assert!(!overflowed.any());
        assert!(overflowed.spares(&remaining));
        overflowed.writers.insert(author(1));
        assert!(overflowed.any());
        assert!(overflowed.spares(&remaining));
        overflowed.writers.insert(author(2));
        assert!(!overflowed.spares(&remaining));

        let mut others = Overflowed {
            others: Some(BTreeSet::from([author(2), author(3)])),
            ..Overflowed::default()
        };
        assert!(others.any());
        // The remaining writer was listed on its own.
        assert!(others.spares(&remaining));
        // A writer that wasn't known may have entries unlisted.
        others.others = Some(BTreeSet::from([author(3)]));
        assert!(!others.spares(&remaining));
    }
}

#[cfg(test)]
mod answer_tests {
    use super::*;

    const AFTER: Duration = Duration::from_secs(60);

    /// The account's devices are the peers from 1 to this.
    const LISTED: u8 = 2;

    fn ended(peer: u8, end: RoundEnd) -> DocEvent {
        DocEvent::SyncFinished {
            peer: NodeId([peer; 32]),
            end,
        }
    }

    /// The peers said to have let the document go, after these answers at
    /// these seconds.
    fn after(answers: &[(u64, u8, RoundEnd)]) -> Vec<u8> {
        let start = Instant::now();
        let mut heard = DocAnswers::default();
        for (at, peer, end) in answers {
            heard.note(&ended(*peer, *end), start + Duration::from_secs(*at), AFTER);
        }
        let devices = (1..=LISTED).map(|peer| NodeId([peer; 32])).collect();
        let gone = heard.no_longer_served_by(AFTER, &devices);
        gone.iter().map(|peer| peer.0[0]).collect()
    }

    #[test]
    fn a_peer_that_keeps_refusing_has_let_the_document_go() {
        use RoundEnd::{Failed, NotServed};
        assert_eq!(after(&[(0, 1, NotServed)]), [0; 0]);
        assert_eq!(after(&[(0, 1, NotServed), (59, 1, NotServed)]), [0; 0]);
        assert_eq!(after(&[(0, 1, NotServed), (60, 1, NotServed)]), [1]);
        // Being out of reach afterwards takes nothing back.
        assert_eq!(
            after(&[(0, 1, NotServed), (60, 1, NotServed), (90, 1, Failed)]),
            [1]
        );
    }

    #[test]
    fn a_peer_that_cannot_be_reached_says_nothing() {
        use RoundEnd::{Failed, NotServed};
        assert_eq!(after(&[(0, 1, Failed), (600, 1, Failed)]), [0; 0]);
        // Two refusals as it started, days apart, are no stretch.
        assert_eq!(
            after(&[(0, 1, NotServed), (5, 1, Failed), (600, 1, NotServed)]),
            [0; 0]
        );
    }

    #[test]
    fn a_peer_that_synced_and_went_away_speaks_for_nothing() {
        use RoundEnd::{Failed, NotServed, Synced};
        let refusing = [(5, 1, NotServed), (65, 1, NotServed)];
        let heard = |before: &[_]| after(&[before, &refusing[..]].concat());
        assert_eq!(heard(&[(0, 2, Synced)]), [0; 0]);
        assert_eq!(heard(&[(0, 2, Synced), (3, 2, Failed)]), [1]);
    }

    #[test]
    fn a_peer_that_is_none_of_the_accounts_devices_says_nothing() {
        use RoundEnd::{NotServed, Synced};
        const STRANGER: u8 = LISTED + 1;
        let refusing = [(0, STRANGER, NotServed), (60, STRANGER, NotServed)];
        assert_eq!(after(&refusing), [0; 0]);
        let refusing = [
            (0, 1, NotServed),
            (60, 1, NotServed),
            (61, STRANGER, Synced),
        ];
        assert_eq!(after(&refusing), [1]);
    }

    #[test]
    fn one_peer_still_syncing_outweighs_the_rest() {
        use RoundEnd::{NotServed, Synced};
        let refusing = [(0, 1, NotServed), (60, 1, NotServed), (61, 2, Synced)];
        assert_eq!(after(&refusing), [0; 0]);
        let all = [
            refusing.as_slice(),
            &[(70, 2, NotServed), (130, 2, NotServed)],
        ]
        .concat();
        assert_eq!(after(&all), [1, 2]);
        let back = [all.as_slice(), &[(140, 1, Synced)]].concat();
        assert_eq!(after(&back), [0; 0]);
    }
}
