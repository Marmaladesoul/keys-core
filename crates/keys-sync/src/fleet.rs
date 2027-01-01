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
//! cap, only its own new ones.
//!
//! What this node's store already has is read from there, unless its entry
//! was replaced since the listing: then the read missed it. The rest is
//! fetched a few at a time (`Fetching`). A fetch that takes a while goes on,
//! but stops counting among those few, so entries nobody serves don't hold
//! up the rest. The slots are shared evenly between the writers whose
//! entries come, those that have had one late, and those the account
//! doesn't know; within each, writers are tried in turn, first come first
//! served, and go to the back with each fetch. So however many entries a
//! writer leaves unserved, or keeps adding, another's are still tried, and
//! new writers queue behind those already there. A writer's turn comes, as
//! long as this device goes on running, though it takes longer the more
//! writers have unserved entries. The queue starts afresh at each launch,
//! in an order drawn at random. A read ends once nothing has arrived for a
//! while, or at its deadline, and what it was fetching goes on for a later
//! read to take. A read that missed entries says so
//! ([`AccountProblem::Incomplete`]) and is tried again, on back-off, or
//! once an entry arrives. The roster is taken from whatever a read did
//! fetch. A read notes whose
//! entries it missed (`Missed`) and which listings were past their cap
//! (`Overflowed`), held with the read and never stored: a move needs a
//! read that missed and left unlisted nothing of the devices it waits for
//! (`RemovalSet::may_miss`). A removal needs more: before it writes
//! anything, and again just before it writes what the others follow, it
//! lists the document again, and runs only if that finds what the read was
//! made from (`Listing::still_stands`), the removed device's own entries
//! aside.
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
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tokio::time::Instant;

use keys_account::fleet::{
    AccountAnchor, AccountFull, FleetEntry, FleetRead, FleetRecord, FleetRefused, FleetView,
    MAX_SEALED_BYTES, RecoveryChangeAsks, SealedRecord, fleet_entry_to_fetch, read_fleet,
    seal_record,
};
use keys_account::next_sequence;
use keys_pairing::keys::{RECOVERY_PUBLIC_KEY_BYTES, SIGNING_PUBLIC_KEY_BYTES};
use keys_pairing::verified_once::VerifiedOnce;
use keys_pairing::{DeviceSyncKeys, FleetKey};

use crate::budget::{Budget, Rate};
use crate::config::ALLOWANCE_UNIT_BYTES;
use crate::friends::FriendshipStatus;
use crate::ids::{AuthorId, ContentHash, DocId, NodeId};
use crate::service::VerbError;
use crate::succession::FleetMove;
use crate::transport::{
    AuthorOrder, AuthorRank, DocEvent, Entry, EntryRef, RoundEnd, Transport, TransportError,
    Writers,
};

/// The most entries one listing of the whole fleet document takes; past it
/// a read skips the writers it doesn't know
/// ([`AccountProblem::TooManyEntries`]).
pub const MAX_FLEET_ENTRIES: usize = 4096;

/// The most entries a read takes from one writer it knows. No device writes
/// more records than a read keeps in all, so past it the writer is
/// misbehaving, and its new entries are skipped.
pub const MAX_ENTRIES_PER_KNOWN_WRITER: usize = crate::state_file::MAX_KEPT_FLEET_ENTRIES;

const MIB: u64 = 1024 * 1024;

/// The most of its entries' stated sizes a read takes from one writer it
/// knows; past it, as past [`MAX_ENTRIES_PER_KNOWN_WRITER`], its new
/// entries are skipped ([`AccountProblem::TooManyEntries`]). A quarter
/// more than the device that writes the most writes, in an account at its
/// limits.
pub const MAX_BYTES_PER_KNOWN_WRITER: u64 = 16 * MIB;

/// The most of their entries' stated sizes a read takes from the writers
/// it doesn't know, together; past it, it skips them all. A device that has
/// read no roster naming it can't tell its devices from anyone else, so it
/// bounds each writer as a known one instead.
pub const MAX_BYTES_BY_OTHERS: u64 = 8 * MIB;

/// The most of its entries' stated sizes one read takes, besides the
/// writers it must hear from. Those (this device, and the writers a move or
/// a verb that may miss nothing waits for) are always taken, each within
/// [`MAX_BYTES_PER_KNOWN_WRITER`], up to [`MAX_WRITERS_TAKEN_FIRST`] of
/// them, smallest first; then the others it knows, smallest first, so one
/// writing a lot drops out before anyone writing less; then the writers it
/// doesn't know. Those that don't fit are skipped.
pub const MAX_BYTES_PER_READ: u64 = 32 * MIB;

/// The most writers a read takes besides [`MAX_BYTES_PER_READ`]: every
/// device an account may have. Past it (an account over its limit, or
/// devices enrolled by someone holding the account key) the rest are read
/// as other known writers, so what one read holds stays bounded.
pub const MAX_WRITERS_TAKEN_FIRST: usize = keys_account::fleet::MAX_ACCOUNT_DEVICES;

/// How many entries of one document are being tried at once, not counting
/// late ones. Late ones aren't ended for others, as the one ended could be a
/// slow device's: each ends when the transport gives up on it, or at
/// [`FetchLimits::call_timeout`], so what is under way at once is at most
/// this many for each [`FetchLimits::patience`] in that, which anyone who
/// can write to the document can bring about.
pub(crate) const FETCHES_AT_ONCE: usize = 8;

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
    /// A new recovery code the old one didn't sign waits for this device's
    /// user: with a yes ([`crate::SyncService::follow_new_recovery_code`])
    /// this device follows it, and Lost or Stolen run here answers it
    /// without one. Until either, this device publishes nothing. `None` once
    /// the yes is given, or while a move of its own is under way.
    pub new_recovery_code: Option<RecoveryChangeAsks>,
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
    /// since it started. One is enough to raise it while this device reaches
    /// no other, a removed one included, so it is no reason on its own to
    /// forget the account. Empty while none has answered so for long enough
    /// in one run, without a suspension, which says nothing.
    pub no_longer_served_by: Vec<NodeId>,
    /// The account's friendships, ascending by Person: one for each the
    /// fleet document links, but not those the account has ended.
    pub friendships: Vec<FriendshipStatus>,
}

/// Whether `read` leaves `room` for one more: [`VerbError::FleetUnread`]
/// without one.
///
/// Counted from the latest read, whatever it missed. A missed enrolment or
/// index entry lets one more in, which an account past its limits bears,
/// and indexing counts vaults again ([`keys_account::fleet::IndexRefused::Full`]);
/// waiting for a read that missed nothing would hold adding off, at any
/// size, while any device's entries can't be fetched.
pub(crate) fn room_in(
    read: Option<&FleetRead>,
    room: impl Fn(&FleetView) -> Result<(), AccountFull>,
) -> Result<(), VerbError> {
    let read = read.ok_or(VerbError::FleetUnread)?;
    room(&read.view).map_err(VerbError::AccountFull)
}

impl AccountStatus {
    /// Whether the account has room for one more of its own devices: ask
    /// before Add Device begins pairing, as [`crate::SyncService::share_fleet`]
    /// refuses the same way after.
    ///
    /// # Errors
    /// [`VerbError::NoAccount`] with no account named, as `share_fleet`
    /// refuses; [`VerbError::FleetUnread`] before the account's first read
    /// (ask again); [`VerbError::AccountFull`] with [`AccountFull::Devices`].
    pub fn room_for_device(&self) -> Result<(), VerbError> {
        if self.phase == AccountPhase::NoAccount {
            return Err(VerbError::NoAccount);
        }
        room_in(self.read.as_deref(), FleetView::room_for_device)
    }

    /// Whether the account has room for one more vault: ask before offering
    /// to sync one, as [`crate::SyncService::create_doc`] refuses the same
    /// way after. With no account named there is no limit, as `create_doc`
    /// counts nothing then.
    ///
    /// # Errors
    /// [`VerbError::FleetUnread`] before the account's first read (ask
    /// again); [`VerbError::AccountFull`] with [`AccountFull::Vaults`].
    pub fn room_for_vault(&self) -> Result<(), VerbError> {
        if self.phase == AccountPhase::NoAccount {
            return Ok(());
        }
        room_in(self.read.as_deref(), FleetView::room_for_vault)
    }

    /// Whether the account has room for one more Person: ask before issuing
    /// an invite or opening one, as [`crate::SyncService::write_fleet`]
    /// refuses the record of it the same way after.
    ///
    /// # Errors
    /// [`VerbError::NoAccount`]; [`VerbError::FleetUnread`] before the
    /// account's first read (ask again); [`VerbError::AccountFull`] with
    /// [`AccountFull::People`].
    pub fn room_for_person(&self) -> Result<(), VerbError> {
        if self.phase == AccountPhase::NoAccount {
            return Err(VerbError::NoAccount);
        }
        room_in(self.read.as_deref(), FleetView::room_for_person)
    }

    pub(crate) fn none() -> Self {
        Self {
            identity: None,
            phase: AccountPhase::NoAccount,
            read: None,
            read_key: None,
            problems: Vec::new(),
            last_read_ms: None,
            moved: None,
            new_recovery_code: None,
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
    /// once speak for the document once a round with it fails, whichever
    /// side lost the connection.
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

/// How a read went.
pub(crate) struct ReadOutcome {
    pub(crate) read: FleetRead,
    /// What couldn't be fetched now.
    pub(crate) missed: Missed,
    /// The fetches to carry into the next read.
    pub(crate) fetching: Fetching,
    /// Which listings were past their cap, leaving entries unlisted.
    pub(crate) overflowed: Overflowed,
    /// What it was made from.
    pub(crate) listing: Listing,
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
    /// A listing failed: whose entries are missing isn't known.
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

    /// This and one of `author`'s entries.
    fn and_one_by(self, author: AuthorId) -> Self {
        match self {
            Self::Nothing => Self::Writers(BTreeSet::from([author])),
            Self::Writers(mut missed) => {
                missed.insert(author);
                Self::Writers(missed)
            }
            Self::Unknown => Self::Unknown,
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

    /// Whether the listing of every writer the reader didn't know was past
    /// its cap.
    pub(crate) fn others_past_cap(&self) -> bool {
        self.others.is_some()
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

impl From<TransportError> for ReadFailure {
    fn from(error: TransportError) -> Self {
        Self::Transport(error)
    }
}

/// What a read is given: the account, what the last read kept and the
/// writers the account knows. No values are carried between reads: one
/// fetched before is in this node's own store, which a read takes it from.
/// Should the store have lost it (a sweep can, rarely, take a peer's value
/// just fetched), it is fetched again, or missed.
pub(crate) struct ReadInput {
    pub(crate) config: AccountConfig,
    pub(crate) kept: Vec<FleetEntry>,
    pub(crate) known: BTreeSet<AuthorId>,
    /// Whether `known` comes from a roster this device has read, one naming
    /// it, in a read that missed nothing. Until then (a document it was moved or paired into, or after its
    /// state was lost), it can't tell its devices from anyone else, so each
    /// writer listed is bounded as a known one.
    pub(crate) knows_roster: bool,
    /// The writers taken first, should the read be past
    /// [`MAX_BYTES_PER_READ`]: this device's own, and those a move it was
    /// asked for waits for.
    pub(crate) first: BTreeSet<AuthorId>,
    /// The fetches earlier reads began.
    pub(crate) fetching: Fetching,
    pub(crate) call_timeout: Duration,
    pub(crate) patience: Duration,
    pub(crate) deadline: Duration,
    pub(crate) allowances: Allowances,
    /// The signatures this account's reads have found good, so each is
    /// checked once rather than on every read ([`VerifiedOnce`]).
    pub(crate) verified: Arc<Mutex<VerifiedOnce>>,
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
        knows_roster,
        first,
        mut fetching,
        call_timeout,
        patience,
        deadline,
        allowances,
        verified,
    } = input;
    if !kept.is_empty() && !kept_still_opens(&config, kept.clone(), &verified).await? {
        return Err(ReadFailure::Mismatch);
    }
    let (listed, known) = list(
        &transport,
        config.doc,
        &known,
        knows_roster,
        &first,
        FLEET_CAPS,
        call_timeout,
    )
    .await?;
    let listing = Listing {
        entries: listed.entries.iter().map(named).collect(),
        known: known.clone(),
        first,
    };
    fetching.unknown = listed.entries.iter().map(|e| e.author).collect();
    fetching.unknown.retain(|author| !known.contains(author));
    fetching.keep_allowances_of(&known);
    // From here: checking what was kept and listing take what they take, and
    // mustn't leave no time to read the values.
    let deadline = Instant::now() + deadline;
    let limits = FetchLimits {
        max_bytes: MAX_SEALED_BYTES,
        call_timeout,
        patience,
        quiet: patience,
        deadline,
        allowances: Some(allowances),
    };
    let entries = listed
        .entries
        .into_iter()
        .filter(|e| fleet_entry_to_fetch(e.size));
    let fetched = fetch(&transport, config.doc, entries, limits, &mut fetching).await?;
    // Bounded already by the read's byte cap, so gathered at once.
    let fetched = gather(&transport, config.doc, fetched, limits).await?;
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
    let read = read_off_thread(config, kept, entries, verified).await?;
    Ok(ReadOutcome {
        read,
        missed,
        fetching,
        overflowed: listed.overflowed,
        listing,
    })
}

/// The entries a read was made from, whether or not it could fetch them. In
/// memory only.
#[derive(Debug, Default)]
pub(crate) struct Listing {
    entries: BTreeSet<Named>,
    /// The writers listed as known ones.
    known: BTreeSet<AuthorId>,
    /// And those taken first.
    first: BTreeSet<AuthorId>,
}

impl Listing {
    /// Whether listing `doc` again finds these very entries, leaving out
    /// those `but` wrote. A document is listed a writer at a time, so a
    /// listing may hold one writer's older entries beside another's newer
    /// ones, and more arrive once it is over. Two that agree show the
    /// document as it was all through the time between them: an entry is only
    /// ever replaced by a newer one, never put back.
    pub(crate) async fn still_stands<T: Transport>(
        &self,
        transport: &Arc<T>,
        doc: DocId,
        but: &BTreeSet<AuthorId>,
        call_timeout: Duration,
    ) -> Result<bool, TransportError> {
        let (listed, _) = list(
            transport,
            doc,
            &self.known,
            true,
            &self.first,
            FLEET_CAPS,
            call_timeout,
        )
        .await?;
        if listed.incomplete || !listed.overflowed.only_by(but) {
            return Ok(false);
        }
        let now: BTreeSet<Named> = listed.entries.iter().map(named).collect();
        let counts = |entry: &&Named| !but.contains(&entry.0);
        Ok(now
            .iter()
            .filter(counts)
            .eq(self.entries.iter().filter(counts)))
    }
}

/// What bounds fetching a listing's entries.
#[derive(Clone, Copy)]
pub(crate) struct FetchLimits {
    /// The longest value fetched.
    pub(crate) max_bytes: usize,
    pub(crate) call_timeout: Duration,
    /// How long a fetch runs before it is late, and makes room for another.
    pub(crate) patience: Duration,
    /// How long fetching goes on with nothing arriving.
    pub(crate) quiet: Duration,
    /// When to stop: what isn't fetched by then is missed.
    pub(crate) deadline: Instant,
    /// What fetching from each writer may cost, if anything bounds it.
    pub(crate) allowances: Option<Allowances>,
}

/// What newly fetched values may cost, in [`ALLOWANCE_UNIT_BYTES`]: each
/// known writer's its own, the unknown writers' one between them. A value
/// already in this node's store costs nothing.
#[derive(Clone, Copy)]
pub(crate) struct Allowances {
    pub(crate) writer: Rate,
    pub(crate) others: Rate,
}

/// What fetching `entry` costs: the bytes it may take, in
/// [`ALLOWANCE_UNIT_BYTES`].
fn cost(entry: &Entry, limits: FetchLimits) -> u64 {
    max_bytes(entry, limits).div_ceil(ALLOWANCE_UNIT_BYTES)
}

/// The entries this node's own store held whole when fetching ended, in no
/// order, and their values not yet read: [`gather`] reads them.
pub(crate) struct Fetched {
    pub(crate) entries: Vec<Entry>,
    pub(crate) missed: Missed,
}

/// The values of the entries fetched.
pub(crate) struct Gathered {
    pub(crate) entries: Vec<(Entry, Vec<u8>)>,
    pub(crate) missed: Missed,
}

/// Reads back from this node's own store the values `fetched` found there.
/// One no longer there whole, or no longer the one its entry names (replaced
/// or gone since), is missed for its writer, never read as its old value.
pub(crate) async fn gather<T: Transport>(
    transport: &Arc<T>,
    doc: DocId,
    fetched: Fetched,
    limits: FetchLimits,
) -> Result<Gathered, ReadFailure> {
    // One wait on the store for them all, not the fetching's, which may
    // have run out.
    let limits = FetchLimits {
        deadline: Instant::now() + limits.call_timeout,
        ..limits
    };
    gather_by(fetched, |entry| async move {
        held(transport, doc, &entry, limits).await
    })
    .await
}

/// [`gather`], reading each value back with `read_back`.
async fn gather_by<F, Fut>(fetched: Fetched, read_back: F) -> Result<Gathered, ReadFailure>
where
    F: Fn(Entry) -> Fut,
    Fut: std::future::Future<Output = Result<Option<Vec<u8>>, ReadFailure>>,
{
    let mut missed = fetched.missed;
    let mut entries = Vec::with_capacity(fetched.entries.len());
    for entry in fetched.entries {
        match read_back(entry.clone()).await? {
            Some(value) => entries.push((entry, value)),
            None => missed = missed.and_one_by(entry.author),
        }
    }
    Ok(Gathered { entries, missed })
}

/// An entry's place and content: a newer one there is another entry.
type Named = (AuthorId, Vec<u8>, ContentHash);

fn named(entry: &Entry) -> Named {
    (entry.author, entry.key.clone(), entry.hash)
}

/// A fetch under way.
struct Flight {
    entry: Named,
    /// When it is late.
    late_at: Instant,
    is_late: bool,
    task: tokio::task::AbortHandle,
    /// What it was charged, and to whose allowance: given back should it
    /// fail with nothing landed.
    charged: Option<Charge>,
}

#[derive(Clone, Copy)]
struct Charge {
    cost: u64,
    rate: Rate,
    pool: Pool,
}

/// Whose allowance a writer's fetches draw on.
#[derive(Clone, Copy)]
enum Pool {
    /// Its own.
    Writer(AuthorId),
    /// The one the known writers share.
    Known,
    /// The one the unknown writers share.
    Others,
}

/// The fetches under way from one document, and whose turn is next. It
/// outlives a read, so an entry slower than a read still arrives. In memory
/// only. Dropping it ends its fetches.
pub(crate) struct Fetching {
    running: tokio::task::JoinSet<FetchEnd>,
    flights: BTreeMap<tokio::task::Id, Flight>,
    /// How many tries at each entry failed.
    tries: BTreeMap<Named, u32>,
    /// Each writer's place in the queue, lowest first: taken when it first
    /// has an entry to fetch, and again at the back whenever a fetch of its
    /// starts, however that ends.
    places: BTreeMap<AuthorId, u64>,
    last_place: u64,
    /// The order in which writers first listed together take their places.
    first_places: AuthorOrder,
    /// The writers with a fetch that was late or failed, an honest one's
    /// replaced or slow entry included. Never taken back, so a writer gains
    /// nothing by serving some of its entries.
    failing: BTreeSet<AuthorId>,
    /// The writers the account, or this friendship, doesn't know.
    pub(crate) unknown: BTreeSet<AuthorId>,
    /// What each known writer's newly fetched values may still cost. Kept
    /// while the writer is known, listed or not, so deleting and writing
    /// entries again earns nothing.
    allowances: BTreeMap<AuthorId, Budget>,
    /// The unknown writers', together.
    others_allowance: Option<Budget>,
    /// A friendship's: the known writers share one allowance, rather than
    /// have one each, and the unknown writers are fetched a whole turn at a
    /// time. Fixed when made.
    friendship: bool,
    /// When the unknown writers' allowance will cover the turn the last
    /// fetching left out, if it left one out.
    pub(crate) turn_covered_at: Option<Instant>,
    /// The known writers', together, should they share one.
    known_allowance: Option<Budget>,
    /// The writers whose fetches are never charged nor held back.
    pub(crate) exempt: BTreeSet<AuthorId>,
    /// The writers with an entry the last fetching left waiting because
    /// their allowance couldn't cover it.
    pub(crate) over_allowance: BTreeSet<AuthorId>,
    /// Entries that arrived and no read has taken yet.
    arrived: Arc<AtomicUsize>,
    /// Told as each arrives.
    on_arrival: Arc<dyn Fn() + Send + Sync>,
}

impl Default for Fetching {
    fn default() -> Self {
        Self::telling(|| {})
    }
}

impl Fetching {
    /// Fetches that call `on_arrival` as each entry arrives.
    pub(crate) fn telling(on_arrival: impl Fn() + Send + Sync + 'static) -> Self {
        Self {
            running: tokio::task::JoinSet::new(),
            flights: BTreeMap::new(),
            tries: BTreeMap::new(),
            places: BTreeMap::new(),
            last_place: 0,
            first_places: AuthorOrder::default(),
            failing: BTreeSet::new(),
            unknown: BTreeSet::new(),
            allowances: BTreeMap::new(),
            others_allowance: None,
            friendship: false,
            turn_covered_at: None,
            known_allowance: None,
            exempt: BTreeSet::new(),
            over_allowance: BTreeSet::new(),
            arrived: Arc::default(),
            on_arrival: Arc::new(on_arrival),
        }
    }

    /// A friendship's fetches, which tell no one as entries arrive.
    pub(crate) fn friendship() -> Self {
        Self {
            friendship: true,
            ..Self::default()
        }
    }

    /// Ends every fetch under way, keeping the allowances and what they were
    /// charged: for fetches begun on a node that is gone.
    pub(crate) fn end_fetches(&mut self) {
        self.running = tokio::task::JoinSet::new();
        self.flights.clear();
        self.tries.clear();
        self.failing.clear();
    }

    /// Whether an entry arrived that no read has taken.
    pub(crate) fn has_arrivals(&self) -> bool {
        self.arrived.load(Ordering::SeqCst) > 0
    }

    fn lane(&self, author: &AuthorId) -> Lane {
        if self.unknown.contains(author) {
            Lane::Unknown
        } else if self.failing.contains(author) {
            Lane::Failing
        } else {
            Lane::Sound
        }
    }

    fn queue_last(&mut self, author: AuthorId) {
        self.last_place += 1;
        self.places.insert(author, self.last_place);
    }

    /// Gives back what a fetch that came to nothing was charged.
    fn give_back(&mut self, charge: Charge) {
        let budget = match charge.pool {
            Pool::Writer(author) => self.allowances.get_mut(&author),
            Pool::Known => self.known_allowance.as_mut(),
            Pool::Others => self.others_allowance.as_mut(),
        };
        if let Some(budget) = budget {
            budget.give_back(charge.rate, charge.cost);
        }
    }

    fn failed(&mut self, entry: Named) {
        self.failing.insert(entry.0);
        *self.tries.entry(entry).or_default() += 1;
    }

    /// Clears away the fetches that ended since the last read. What arrived
    /// is in this node's own store.
    fn clear_ended(&mut self) -> Result<(), ReadFailure> {
        while let Some(ended) = self.running.try_join_next_with_id() {
            if let Some((_, Err(TransportError::NodeLost))) = self.settle(ended) {
                return Err(node_lost());
            }
        }
        Ok(())
    }

    /// Ends the fetches of what is no longer wanted, forgets the writers no
    /// longer listed, and gives those new to the queue a place, in an
    /// order drawn at random, so nobody's id puts them first at every launch.
    fn take_on(&mut self, wanted: &[Entry], writers: &BTreeSet<AuthorId>) {
        let names: BTreeSet<Named> = wanted.iter().map(named).collect();
        self.flights.retain(|_, flight| {
            let keep = names.contains(&flight.entry);
            if !keep {
                flight.task.abort();
            }
            keep
        });
        self.tries.retain(|entry, _| names.contains(entry));
        self.places.retain(|author, _| writers.contains(author));
        self.failing.retain(|author| writers.contains(author));
        let new: BTreeSet<AuthorRank> = wanted
            .iter()
            .filter(|entry| !self.places.contains_key(&entry.author))
            .map(|entry| self.first_places.rank(&entry.author))
            .collect();
        for (_, author) in new {
            self.queue_last(author);
        }
    }

    fn is_fetching(&self, entry: &Entry) -> bool {
        let name = named(entry);
        self.flights.values().any(|flight| flight.entry == name)
    }

    /// The fetches that aren't late.
    fn timely(&self) -> impl Iterator<Item = &Flight> {
        self.flights.values().filter(|flight| !flight.is_late)
    }

    fn next_late_at(&self) -> Option<Instant> {
        self.timely().map(|flight| flight.late_at).min()
    }

    /// Counts as late the fetches that now are. They go on.
    fn mark_late(&mut self, now: Instant) {
        for flight in self.flights.values_mut() {
            if !flight.is_late && flight.late_at <= now {
                flight.is_late = true;
                self.failing.insert(flight.entry.0);
            }
        }
    }

    /// Which of `waiting` to try next, if there is room: the slots are
    /// shared evenly, first between the lanes with an entry waiting, then
    /// between a lane's writers, in the order of their places. So no
    /// writer's entries, nor any number of new writers, keep out another's.
    /// Only entries whose writer's allowance covers them are tried; the
    /// rest wait, and their writers are noted
    /// ([`Self::over_allowance`]).
    fn next(&mut self, waiting: &[Entry], limits: FetchLimits, now: Instant) -> Option<usize> {
        if self.timely().count() >= FETCHES_AT_ONCE {
            return None;
        }
        let affordable: Vec<bool> = waiting
            .iter()
            .map(|entry| self.affords(entry, limits, now))
            .collect();
        let mut by_lane: BTreeMap<Lane, usize> = BTreeMap::new();
        let mut by_writer: BTreeMap<AuthorId, usize> = BTreeMap::new();
        for flight in self.timely() {
            *by_lane.entry(self.lane(&flight.entry.0)).or_default() += 1;
            *by_writer.entry(flight.entry.0).or_default() += 1;
        }
        let rank = |(index, entry): &(usize, &Entry)| {
            let (author, lane) = (entry.author, self.lane(&entry.author));
            (
                by_lane.get(&lane).copied().unwrap_or(0),
                lane,
                by_writer.get(&author).copied().unwrap_or(0),
                self.places.get(&author).copied(),
                self.tries.get(&named(entry)).copied().unwrap_or(0),
                *index,
            )
        };
        let first = waiting
            .iter()
            .enumerate()
            .filter(|(index, _)| affordable[*index])
            .min_by_key(rank)?;
        Some(first.0)
    }

    /// Whose allowance `author`'s fetches draw on, if any.
    fn pool(&self, author: AuthorId) -> Option<Pool> {
        if self.exempt.contains(&author) {
            None
        } else if self.unknown.contains(&author) {
            Some(Pool::Others)
        } else if self.friendship {
            Some(Pool::Known)
        } else {
            Some(Pool::Writer(author))
        }
    }

    /// The allowance `pool` is, and its rate.
    fn allowance(
        &mut self,
        pool: Pool,
        allowances: Allowances,
        now: Instant,
    ) -> (&mut Budget, Rate) {
        let rate = match pool {
            Pool::Writer(_) | Pool::Known => allowances.writer,
            Pool::Others => allowances.others,
        };
        let fresh = || Budget::new(rate, now);
        let budget = match pool {
            Pool::Writer(author) => self.allowances.entry(author).or_insert_with(fresh),
            Pool::Known => self.known_allowance.get_or_insert_with(fresh),
            Pool::Others => self.others_allowance.get_or_insert_with(fresh),
        };
        (budget, rate)
    }

    /// Charges `entry`'s cost to its writer's allowance, if it has one.
    fn charge(&mut self, entry: &Entry, limits: FetchLimits, now: Instant) -> Option<Charge> {
        let (allowances, pool) = limits.allowances.zip(self.pool(entry.author))?;
        let cost = cost(entry, limits);
        let (budget, rate) = self.allowance(pool, allowances, now);
        budget.take_some(rate, now, cost);
        Some(Charge { cost, rate, pool })
    }

    /// Leaves the entries by writers it doesn't know out of `waiting`, all
    /// of them, unless their allowance covers them all (those already being
    /// fetched aside): fetched a whole turn at a time, none of them can take
    /// what another's turn needs. Left out, they aren't missed; when they can
    /// be fetched is noted.
    fn hold_back_turn(
        &mut self,
        waiting: &mut Vec<Entry>,
        outstanding: &mut Outstanding,
        limits: FetchLimits,
    ) {
        let Some(allowances) = limits.allowances else {
            return;
        };
        let in_turn = |f: &Self, e: &Entry| f.unknown.contains(&e.author) && !f.is_fetching(e);
        let turn = waiting
            .iter()
            .filter(|e| in_turn(self, e))
            .map(|e| cost(e, limits))
            .sum();
        let now = Instant::now();
        let (budget, rate) = self.allowance(Pool::Others, allowances, now);
        if budget.affords(rate, now, turn) {
            return;
        }
        self.turn_covered_at = Some(budget.covers_at(rate, turn));
        waiting.retain(|e| {
            let keep = !in_turn(self, e);
            if !keep {
                outstanding.done(e.author);
            }
            keep
        });
    }

    /// Whether `entry`'s writer can afford it, noting the writer if not.
    fn affords(&mut self, entry: &Entry, limits: FetchLimits, now: Instant) -> bool {
        let (Some(allowances), Some(pool)) = (limits.allowances, self.pool(entry.author)) else {
            return true;
        };
        let cost = cost(entry, limits);
        let (budget, rate) = self.allowance(pool, allowances, now);
        let affords = budget.affords(rate, now, cost);
        if !affords {
            self.over_allowance.insert(entry.author);
        }
        affords
    }

    /// Forgets the allowances of writers no longer `known`.
    pub(crate) fn keep_allowances_of(&mut self, known: &BTreeSet<AuthorId>) {
        self.allowances.retain(|author, _| known.contains(author));
    }

    /// Whether one of `waiting` is by a sound writer nothing is being
    /// fetched from.
    fn untried(&self, waiting: &[Entry]) -> bool {
        waiting.iter().any(|entry| {
            self.lane(&entry.author) == Lane::Sound
                && !self.over_allowance.contains(&entry.author)
                && !self.timely().any(|flight| flight.entry.0 == entry.author)
        })
    }

    fn start<T: Transport>(
        &mut self,
        transport: &Arc<T>,
        doc: DocId,
        entry: &Entry,
        limits: FetchLimits,
    ) {
        let (reference, hash, max) = (entry_ref(entry), entry.hash, max_bytes(entry, limits));
        let charged = self.charge(entry, limits, Instant::now());
        let transport = Arc::clone(transport);
        let arrived = Arc::clone(&self.arrived);
        let on_arrival = Arc::clone(&self.on_arrival);
        let task = self.running.spawn(async move {
            let fetch = transport.fetch(doc, reference, hash, max);
            let result = tokio::time::timeout(limits.call_timeout, fetch)
                .await
                .unwrap_or(Err(TransportError::Failed))
                .map(drop);
            if result.is_ok() {
                arrived.fetch_add(1, Ordering::SeqCst);
                on_arrival();
            }
            // A store that can't say counts as having taken it.
            let landed = result.is_ok() || transport.landed_any(hash).await.unwrap_or(true);
            FetchEnd { result, landed }
        });
        self.under_way(entry, limits.patience, &task, charged);
    }

    /// Notes `task` as the fetch of `entry`, whose writer has had its turn.
    fn under_way(
        &mut self,
        entry: &Entry,
        patience: Duration,
        task: &tokio::task::AbortHandle,
        charged: Option<Charge>,
    ) {
        let flight = Flight {
            entry: named(entry),
            late_at: Instant::now() + patience,
            is_late: false,
            task: task.clone(),
            charged,
        };
        self.flights.insert(task.id(), flight);
        self.queue_last(entry.author);
    }

    /// The next fetch to end: `None` if none is under way, or the one that
    /// ended isn't wanted.
    async fn ended(&mut self) -> Option<(Named, Result<(), TransportError>)> {
        let ended = self.running.join_next_with_id().await?;
        self.settle(ended)
    }

    fn settle(&mut self, ended: Ended) -> Option<(Named, Result<(), TransportError>)> {
        let (id, FetchEnd { result, landed }) = match ended {
            Ok((id, end)) => (id, end),
            // It panicked, or was ended here, and then it isn't listed.
            Err(lost) => (
                lost.id(),
                FetchEnd {
                    result: Err(TransportError::Failed),
                    landed: true,
                },
            ),
        };
        if result.is_ok() {
            self.arrived.fetch_sub(1, Ordering::SeqCst);
        }
        let flight = self.flights.remove(&id)?;
        if let Some(charge) = flight.charged.filter(|_| !landed) {
            self.give_back(charge);
        }
        let entry = flight.entry;
        // (One over the cap is never a record, and no fault in fetching.)
        if !matches!(result, Ok(()) | Err(TransportError::ContentTooLarge)) {
            self.failed(entry.clone());
        }
        Some((entry, result))
    }
}

/// How a fetch ended, and whether any of the value landed in this node's
/// store: one that failed with nothing landed cost nothing.
struct FetchEnd {
    result: Result<(), TransportError>,
    landed: bool,
}

/// A fetch's task, ended.
type Ended = Result<(tokio::task::Id, FetchEnd), tokio::task::JoinError>;

/// What is known of a writer. Each shares the slots evenly with the others.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Lane {
    /// Known, with no fetch that was late or failed.
    Sound,
    /// Known, with one that was.
    Failing,
    Unknown,
}

fn node_lost() -> ReadFailure {
    ReadFailure::Transport(TransportError::NodeLost)
}

fn entry_ref(entry: &Entry) -> EntryRef {
    EntryRef {
        author: entry.author,
        key: entry.key.clone(),
        writer: None,
    }
}

/// The most of `entry`'s value taken: the size the entry states, so a
/// writer can't state little and send more ([`TransportError::ContentTooLarge`],
/// never a record), and never past the longest value fetched.
fn max_bytes(entry: &Entry, limits: FetchLimits) -> u64 {
    entry
        .size
        .min(u64::try_from(limits.max_bytes).unwrap_or(u64::MAX))
}

/// The value of `entry` in `doc`, if this node's own store has it whole and
/// the entry still names it. A value that isn't the one the entry names (cut
/// short, say) is taken as not had, so it is fetched or missed, never read
/// as a damaged record.
async fn held<T: Transport>(
    transport: &Arc<T>,
    doc: DocId,
    entry: &Entry,
    limits: FetchLimits,
) -> Result<Option<Vec<u8>>, ReadFailure> {
    let held = transport.held(doc, entry_ref(entry), entry.hash, max_bytes(entry, limits));
    match tokio::time::timeout_at(limits.deadline, held).await {
        Ok(Err(TransportError::NodeLost)) => Err(node_lost()),
        Ok(Ok(value)) => Ok(value.filter(|value| ContentHash::of(value) == entry.hash)),
        // Not to be had here now.
        Ok(Err(_)) | Err(_) => Ok(None),
    }
}

/// Fetches the value of each of `entries` in `doc`, but for those this
/// node's own store has, each tried at most once. One the store can't give
/// (missing, replaced since it was listed, unreadable or not whole) is
/// fetched like any other, and missed if that fails: never taken as no
/// entry. A store that counts a value complete but can't read it back may
/// not fetch it again, and then it is missed until its entry is replaced.
/// One whose entry was replaced by the time it arrived is missed. It ends
/// once every fetch has, at the deadline, or once nothing has arrived for
/// [`FetchLimits::quiet`] and no sound writer is still to be tried. What
/// `fetching` has under way then goes on, for a later call to take. Should
/// the deadline pass while the store is still being asked, what is left is
/// missed, and nothing is fetched nor any writer counted failing for it:
/// it was the store that was slow, not they.
pub(crate) async fn fetch<T: Transport>(
    transport: &Arc<T>,
    doc: DocId,
    entries: impl IntoIterator<Item = Entry>,
    limits: FetchLimits,
    fetching: &mut Fetching,
) -> Result<Fetched, ReadFailure> {
    fetching.turn_covered_at = None;
    fetching.clear_ended()?;
    fetching.over_allowance.clear();
    let mut held_whole = Vec::new();
    let mut outstanding = Outstanding::default();
    let mut writers = BTreeSet::new();
    let mut waiting = Vec::new();
    let mut entries = entries.into_iter();
    while let Some(entry) = entries.next() {
        writers.insert(entry.author);
        if held(transport, doc, &entry, limits).await?.is_some() {
            held_whole.push(entry);
        } else {
            outstanding.add(entry.author);
            waiting.push(entry);
        }
        if limits.deadline <= Instant::now() {
            entries.for_each(|entry| outstanding.add(entry.author));
            return Ok(Fetched {
                entries: held_whole,
                missed: outstanding.missed(),
            });
        }
    }
    if fetching.friendship {
        fetching.hold_back_turn(&mut waiting, &mut outstanding, limits);
    }
    fetching.take_on(&waiting, &writers);
    let mut wanted: BTreeMap<Named, Entry> =
        waiting.iter().map(|e| (named(e), e.clone())).collect();
    waiting.retain(|entry| !fetching.is_fetching(entry));
    let mut quiet_at = Instant::now() + limits.quiet;
    loop {
        let now = Instant::now();
        fetching.mark_late(now);
        while let Some(index) = fetching.next(&waiting, limits, now) {
            fetching.start(transport, doc, &waiting.remove(index), limits);
        }
        let quiet = quiet_at <= now && !fetching.untried(&waiting);
        if fetching.flights.is_empty() || quiet || limits.deadline <= now {
            break;
        }
        let mut wake = limits.deadline;
        if now < quiet_at {
            wake = wake.min(quiet_at);
        }
        if let Some(late_at) = fetching.next_late_at() {
            wake = wake.min(late_at);
        }
        let Ok(Some((name, result))) = tokio::time::timeout_at(wake, fetching.ended()).await else {
            continue;
        };
        let author = name.0;
        match result {
            Ok(()) => {
                quiet_at = Instant::now() + limits.quiet;
                let Some(entry) = wanted.remove(&name) else {
                    continue;
                };
                // Its fetch may have begun long before this read listed it.
                if held(transport, doc, &entry, limits).await?.is_some() {
                    outstanding.done(author);
                    held_whole.push(entry);
                }
            }
            // Over the cap: never a record, so skipped.
            Err(TransportError::ContentTooLarge) => {
                if wanted.remove(&name).is_some() {
                    outstanding.done(author);
                }
            }
            Err(TransportError::NodeLost) => return Err(node_lost()),
            Err(_) => {}
        }
    }
    Ok(Fetched {
        entries: held_whole,
        missed: outstanding.missed(),
    })
}

/// What a read hasn't fetched yet: how many of each writer's entries.
#[derive(Default)]
struct Outstanding {
    by_writer: BTreeMap<AuthorId, usize>,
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
        if self.by_writer.is_empty() {
            Missed::Nothing
        } else {
            Missed::Writers(self.by_writer.into_keys().collect())
        }
    }
}

/// [`read_fleet`] of `kept` and `fetched` under `config`, off the async
/// threads, checking each signature `verified` hasn't found good already.
async fn read_off_thread(
    config: AccountConfig,
    kept: Vec<FleetEntry>,
    fetched: Vec<FleetEntry>,
    verified: Arc<Mutex<VerifiedOnce>>,
) -> Result<FleetRead, ReadFailure> {
    tokio::task::spawn_blocking(move || {
        with_verified(&verified, || {
            read_fleet(
                &config.anchor(),
                &config.fleet_key,
                &config.doc.0,
                kept,
                fetched,
            )
        })
    })
    .await
    .map_err(|_| ReadFailure::Transport(TransportError::Failed))
}

/// Runs `read`, on this thread, checking each signature `verified` hasn't
/// found good already ([`VerifiedOnce::scope`]).
pub(crate) fn with_verified<R>(verified: &Mutex<VerifiedOnce>, read: impl FnOnce() -> R) -> R {
    verified
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .scope(read)
}

/// Whether every kept entry still opens under `config`. Each opened once,
/// under the account as it was named then; one that is refused now for
/// anything but its signer's removal or a clash with a newer enrolment says
/// the account is named differently.
async fn kept_still_opens(
    config: &AccountConfig,
    kept: Vec<FleetEntry>,
    verified: &Arc<Mutex<VerifiedOnce>>,
) -> Result<bool, ReadFailure> {
    let read = read_off_thread(config.clone(), kept, Vec::new(), Arc::clone(verified)).await?;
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

/// The most entries, and bytes their entries state, a listing takes.
#[derive(Clone, Copy)]
pub(crate) struct ListingCaps {
    /// Entries from one writer the account knows.
    pub(crate) known_writer: usize,
    /// Entries from the whole document, for every other writer's.
    pub(crate) others: usize,
    pub(crate) known_writer_bytes: u64,
    pub(crate) others_bytes: u64,
    pub(crate) read_bytes: u64,
}

/// What listing a fleet document takes.
const FLEET_CAPS: ListingCaps = ListingCaps {
    known_writer: MAX_ENTRIES_PER_KNOWN_WRITER,
    others: MAX_FLEET_ENTRIES,
    known_writer_bytes: MAX_BYTES_PER_KNOWN_WRITER,
    others_bytes: MAX_BYTES_BY_OTHERS,
    read_bytes: MAX_BYTES_PER_READ,
};

/// Lists each known writer's entries, then every other writer's, within
/// `caps`: `first` are taken first under [`ListingCaps::read_bytes`]. With
/// no roster read (`knows_roster` false), every writer listed is then
/// bounded as a known one. Gives the writers bounded as known.
pub(crate) async fn list<T: Transport>(
    transport: &Arc<T>,
    doc: DocId,
    known: &BTreeSet<AuthorId>,
    knows_roster: bool,
    first: &BTreeSet<AuthorId>,
    caps: ListingCaps,
    call_timeout: Duration,
) -> Result<(Listed, BTreeSet<AuthorId>), TransportError> {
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
    let known = bound(
        &mut listed,
        transport.author_id(),
        known,
        knows_roster,
        first,
        caps,
    );
    Ok((listed, known))
}

/// [`bound_bytes`] for a listing: with no roster read, every writer listed
/// is bounded as a known one. Gives the writers bounded as known.
fn bound(
    listed: &mut Listed,
    me: AuthorId,
    known: &BTreeSet<AuthorId>,
    knows_roster: bool,
    first: &BTreeSet<AuthorId>,
    caps: ListingCaps,
) -> BTreeSet<AuthorId> {
    let vouched = known;
    let mut known = known.clone();
    if !knows_roster {
        known.extend(listed.entries.iter().map(|entry| entry.author));
    }
    bound_bytes(listed, &known, vouched, me, first, caps);
    known
}

/// Skips, as overflowed, each known writer whose entries state more than
/// [`ListingCaps::known_writer_bytes`], and the others if theirs state more
/// than [`ListingCaps::others_bytes`]; then, while what is left states more
/// than [`ListingCaps::read_bytes`], whoever doesn't fit: up to
/// [`MAX_WRITERS_TAKEN_FIRST`] of `first`, `me` first then smallest first,
/// are kept besides it, then known writers smallest first (those `vouched`
/// for, by a roster or a record kept, before those only just listed), then
/// the others. An entry too
/// long ever to be a record is never fetched, so it costs nothing here.
fn bound_bytes(
    listed: &mut Listed,
    known: &BTreeSet<AuthorId>,
    vouched: &BTreeSet<AuthorId>,
    me: AuthorId,
    first: &BTreeSet<AuthorId>,
    caps: ListingCaps,
) {
    let cost = |entry: &Entry| {
        if fleet_entry_to_fetch(entry.size) {
            entry.size
        } else {
            0
        }
    };
    let mut by_writer: BTreeMap<AuthorId, u64> = BTreeMap::new();
    let mut others: u64 = 0;
    for entry in &listed.entries {
        let total = if known.contains(&entry.author) {
            by_writer.entry(entry.author).or_default()
        } else {
            &mut others
        };
        *total = total.saturating_add(cost(entry));
    }
    let mut skipped: BTreeSet<AuthorId> = by_writer
        .iter()
        .filter(|(_, bytes)| **bytes > caps.known_writer_bytes)
        .map(|(author, _)| *author)
        .collect();
    let mut by_size: Vec<(bool, bool, bool, u64, AuthorId)> = by_writer
        .iter()
        .filter(|(author, _)| !skipped.contains(author))
        .map(|(author, bytes)| {
            (
                *author != me,
                !first.contains(author),
                !vouched.contains(author),
                *bytes,
                *author,
            )
        })
        .collect();
    by_size.sort_unstable();
    let mut taken_first: usize = 0;
    // What the writers not taken first take.
    let mut total: u64 = 0;
    for (_, later, _, bytes, author) in by_size {
        if !later && taken_first < MAX_WRITERS_TAKEN_FIRST {
            taken_first += 1;
        } else if total.saturating_add(bytes) > caps.read_bytes {
            skipped.insert(author);
        } else {
            total = total.saturating_add(bytes);
        }
    }
    let others_skipped = others > 0
        && (others > caps.others_bytes || total.saturating_add(others) > caps.read_bytes);
    listed.entries.retain(|entry| {
        if known.contains(&entry.author) {
            !skipped.contains(&entry.author)
        } else {
            !others_skipped
        }
    });
    listed.overflowed.writers.extend(skipped);
    if others_skipped {
        listed.overflowed.others = Some(known.clone());
    }
}

/// Lists `doc`'s entries by each of `authors`, each up to a cap.
pub(crate) async fn list_by<T: Transport>(
    transport: &Arc<T>,
    doc: DocId,
    authors: &BTreeSet<AuthorId>,
    max_entries: usize,
    call_timeout: Duration,
) -> Result<Listed, TransportError> {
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
) -> Result<(), TransportError> {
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
            return Err(e);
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
mod fetching_tests {
    use super::*;

    pub(super) const PATIENCE: Duration = Duration::from_secs(5);

    /// Limits with nothing metered.
    pub(super) fn unmetered() -> FetchLimits {
        FetchLimits {
            max_bytes: MAX_SEALED_BYTES,
            call_timeout: PATIENCE,
            patience: PATIENCE,
            quiet: PATIENCE,
            deadline: Instant::now() + PATIENCE,
            allowances: None,
        }
    }

    fn entry(author: u8, index: u8) -> Entry {
        Entry {
            author: AuthorId([author; 32]),
            key: vec![index],
            hash: ContentHash([index; 32]),
            size: 1,
            timestamp_micros: 0,
        }
    }

    /// Takes on `waiting`, then fills the free slots with fetches that never
    /// end, and says whose they are.
    fn fill(fetching: &mut Fetching, waiting: &mut Vec<Entry>) -> Vec<u8> {
        let writers = waiting.iter().map(|e| e.author).collect();
        let under_way: Vec<_> = fetching.flights.values().map(|f| f.entry.clone()).collect();
        let mut wanted = waiting.clone();
        wanted.extend(under_way.into_iter().map(|(author, key, hash)| Entry {
            author,
            key,
            hash,
            size: 1,
            timestamp_micros: 0,
        }));
        fetching.take_on(&wanted, &writers);
        let mut started = Vec::new();
        while let Some(index) = fetching.next(waiting, unmetered(), Instant::now()) {
            let entry = waiting.remove(index);
            started.push(entry.author.0[0]);
            let task = fetching.running.spawn(std::future::pending());
            fetching.under_way(&entry, PATIENCE, &task, None);
        }
        started
    }

    /// A value found whole but gone or replaced by the time it is read back
    /// is missed for its writer, never read.
    #[tokio::test]
    async fn a_value_gone_before_it_is_gathered_is_missed() {
        let fetched = Fetched {
            entries: vec![entry(1, 0), entry(2, 0), entry(2, 1)],
            missed: Missed::Writers(BTreeSet::from([AuthorId([3; 32])])),
        };
        let gone = entry(2, 1);
        let gathered = gather_by(fetched, |e| {
            let held = (e != gone).then(|| vec![e.key[0]]);
            async move { Ok(held) }
        })
        .await
        .expect("gathered");
        let read: Vec<_> = gathered.entries.iter().map(|(e, _)| e.clone()).collect();
        assert_eq!(read, [entry(1, 0), entry(2, 0)]);
        assert_eq!(
            gathered.missed,
            Missed::Writers(BTreeSet::from([AuthorId([2; 32]), AuthorId([3; 32])]))
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_late_fetch_goes_on_without_its_slot() {
        let mut fetching = Fetching::default();
        let mut waiting: Vec<_> = (0..20).map(|i| entry(1, i)).collect();
        assert_eq!(fill(&mut fetching, &mut waiting).len(), FETCHES_AT_ONCE);
        assert_eq!(fill(&mut fetching, &mut waiting), []);
        tokio::time::advance(PATIENCE).await;
        fetching.mark_late(Instant::now());
        assert_eq!(fill(&mut fetching, &mut waiting).len(), FETCHES_AT_ONCE);
        assert_eq!(fetching.flights.len(), 2 * FETCHES_AT_ONCE);
    }

    #[tokio::test(start_paused = true)]
    async fn slots_are_shared_between_writers_and_between_kinds_of_writer() {
        let mut fetching = Fetching::default();
        // Listed first, and with more to fetch than there are slots.
        let mut waiting: Vec<_> = (0..20).map(|i| entry(1, i)).collect();
        waiting.push(entry(2, 0));
        assert!(fill(&mut fetching, &mut waiting)[..2].contains(&2));

        let mut fetching = Fetching::default();
        fetching.failing.insert(AuthorId([3; 32]));
        fetching.unknown.insert(AuthorId([4; 32]));
        let mut waiting: Vec<_> = (10..30).map(|author| entry(author, 0)).collect();
        waiting.extend([entry(3, 0), entry(4, 0)]);
        let started = fill(&mut fetching, &mut waiting);
        assert!(started.contains(&3) && started.contains(&4), "{started:?}");
    }

    #[tokio::test(start_paused = true)]
    async fn new_writers_queue_behind_those_already_waiting() {
        let mut fetching = Fetching::default();
        let mut waiting: Vec<_> = (100..120).map(|author| entry(author, 0)).collect();
        let mut started = fill(&mut fetching, &mut waiting);
        // Ever more writers, each listed ahead of every one before.
        for round in 1..=3 {
            let newer = (0..20).map(|i| entry(100 - 20 * round + i, 0));
            waiting.splice(0..0, newer);
            tokio::time::advance(PATIENCE).await;
            fetching.mark_late(Instant::now());
            started.extend(fill(&mut fetching, &mut waiting));
        }
        let first: BTreeSet<u8> = started[..20].iter().copied().collect();
        assert_eq!(first, (100..120).collect());
    }

    /// Writers whose entries keep arriving, in time, take turns too: as
    /// many as there are slots, each with ever more to fetch, don't keep
    /// another waiting past one turn each.
    #[tokio::test(start_paused = true)]
    async fn writers_whose_entries_arrive_take_turns_with_the_rest() {
        let busy = u8::try_from(FETCHES_AT_ONCE).expect("few");
        let late_comer = busy;
        let mut fetching = Fetching::default();
        let mut waiting: Vec<_> = (0..busy)
            .flat_map(|author| (0..20).map(move |i| entry(author, i)))
            .collect();
        fill(&mut fetching, &mut waiting);
        waiting.push(entry(late_comer, 0));
        for _ in 0..=busy {
            // One arrives, and its slot is filled.
            fetching.arrived.fetch_add(1, Ordering::SeqCst);
            let id = *fetching.flights.keys().next().expect("under way");
            let arrived = FetchEnd {
                result: Ok(()),
                landed: true,
            };
            assert!(fetching.settle(Ok((id, arrived))).is_some());
            if fill(&mut fetching, &mut waiting).contains(&late_comer) {
                return;
            }
        }
        panic!("the late comer never had its turn");
    }

    #[tokio::test(start_paused = true)]
    async fn a_late_fetch_isnt_ended_for_others() {
        let mut fetching = Fetching::default();
        let first = entry(0, 0);
        let mut waiting = vec![first.clone()];
        fill(&mut fetching, &mut waiting);
        waiting.extend((1..=100).map(|author| entry(author, 0)));
        for _ in 0..10 {
            tokio::time::advance(PATIENCE).await;
            fetching.mark_late(Instant::now());
            fill(&mut fetching, &mut waiting);
        }
        assert!(fetching.is_fetching(&first));
        assert_eq!(fetching.timely().count(), FETCHES_AT_ONCE);
    }
}

#[cfg(test)]
mod tests {
    use super::fetching_tests::{PATIENCE, unmetered};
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

    /// The caps against the largest account supported
    /// ([`keys_account::fleet::MAX_ACCOUNT_DEVICES`] devices,
    /// [`keys_account::fleet::MAX_ACCOUNT_VAULTS`] vaults and
    /// [`keys_account::fleet::MAX_PEOPLE_ENTRIES`] entries about People, of
    /// which the biggest are People every device has verified), at the sealed
    /// sizes post-quantum records were measured at. The biggest honest
    /// writer is a device that removed another and re-keyed every vault:
    /// the successor and tombstone, every account record, and per vault the
    /// epoch, carried members, look, its holding, the vault's password (in
    /// both its slots, once it has re-keyed the vault again since), the
    /// vault's secrets for each member and a switch intent for each device
    /// (all it carries over as its own). Every other device writes a holding,
    /// its own seal of the secrets and the password per vault, and its own
    /// name and info. The remover's entries must also leave the room a move
    /// keeps free for its taking part after.
    ///
    /// It counts one removal's tombstone, and that is all a new document has
    /// of any device removed. It counts live
    /// records only: those a later epoch made moot, such as an earlier re-key's
    /// seals and password, still count against the caps until a removal starts
    /// a new document.
    #[test]
    fn the_largest_account_supported_fits_every_cap() {
        use keys_account::fleet::{MAX_ACCOUNT_DEVICES, MAX_ACCOUNT_VAULTS, MAX_PEOPLE_ENTRIES};
        const ENROLMENT: u64 = 14_691;
        const VAULT_SECRETS_FOR_ONE: u64 = 7_463;
        const CARRIED_MEMBERS: u64 = 7_214;
        const VAULT_EPOCH: u64 = 7_022;
        const SEALED_ACCOUNT_KEYS: u64 = 6_747;
        const HOLDING: u64 = 4_130;
        const VAULT_PASSWORD: u64 = 4_106;
        // Both of its writer's slots for the vault.
        const PASSWORDS_BY_REMOVER: u64 = 2;
        const VAULT_LOOK: u64 = 3_511;
        const DEVICE_NAME: u64 = 3_518;
        // Not measured: a device name's size bounds it, the same signature
        // over a shorter payload (a vault id, a device id and a flag).
        const SWITCH_INTENT: u64 = DEVICE_NAME;
        const PERSON_PIN: u64 = 13_530;
        const FRIENDSHIP_LINK: u64 = 10_664;
        const PERSON_NAME: u64 = 3_527;
        // Naming every device.
        const PERSON_REMOVED: u64 = 7_382;
        // Settings, each at a holding's size, generously many.
        const SETTINGS: u64 = 10;
        // The byte caps leave room for records to grow, a quarter as much
        // again; the entry cap is the one the account's size was chosen to
        // fit.
        const BYTES_HEADROOM_PERCENT: u64 = 125;
        const WHOLE_PERCENT: u64 = 100;

        let devices = MAX_ACCOUNT_DEVICES as u64;
        let vaults = MAX_ACCOUNT_VAULTS as u64;
        // Epoch, carried members, look, holding and passwords.
        let vault_bytes = VAULT_EPOCH
            + CARRIED_MEMBERS
            + VAULT_LOOK
            + HOLDING
            + PASSWORDS_BY_REMOVER * VAULT_PASSWORD;
        let vault_entries = 4 + PASSWORDS_BY_REMOVER;
        let people_entries = MAX_PEOPLE_ENTRIES as u64;
        // A Person every device has verified: a pin each, a link and a name.
        let person_bytes = devices * PERSON_PIN + FRIENDSHIP_LINK + PERSON_NAME;
        let people_bytes = (people_entries * person_bytes).div_ceil(devices + 2);
        // So any mix of People and removals of them fits where these do.
        assert!(PERSON_REMOVED * (devices + 2) <= person_bytes);
        let remover_bytes = 2 * HOLDING
            + devices * (ENROLMENT + SEALED_ACCOUNT_KEYS + 2 * DEVICE_NAME)
            + SETTINGS * HOLDING
            + people_bytes
            + vaults * (vault_bytes + devices * (VAULT_SECRETS_FOR_ONE + SWITCH_INTENT));
        let remover_entries =
            2 + devices * 4 + SETTINGS + people_entries + vaults * (vault_entries + 2 * devices);
        let other_bytes =
            vaults * (HOLDING + VAULT_SECRETS_FOR_ONE + VAULT_PASSWORD) + 2 * DEVICE_NAME;
        let account_bytes = remover_bytes + (devices - 1) * other_bytes;

        assert!(
            remover_entries + crate::succession::MOVE_HEADROOM_ENTRIES as u64
                <= MAX_ENTRIES_PER_KNOWN_WRITER as u64
        );
        assert!(
            remover_bytes * BYTES_HEADROOM_PERCENT <= MAX_BYTES_PER_KNOWN_WRITER * WHOLE_PERCENT
        );
        assert!(account_bytes * BYTES_HEADROOM_PERCENT <= MAX_BYTES_PER_READ * WHOLE_PERCENT);
        // A device reading the whole account for the first time fetches
        // each writer's records within its first burst, each entry's cost
        // rounded up to a whole unit.
        assert!(
            remover_bytes + remover_entries * ALLOWANCE_UNIT_BYTES
                <= crate::config::FLEET_WRITER_ALLOWANCE.burst * ALLOWANCE_UNIT_BYTES
        );
    }

    /// `count` entries by `writer`, each stating `size` bytes.
    fn entries_of(writer: u8, count: usize, size: u64) -> Vec<Entry> {
        (0..count)
            .map(|i| Entry {
                author: author(writer),
                key: u32::try_from(i).expect("few").to_be_bytes().to_vec(),
                hash: ContentHash([writer; 32]),
                size,
                timestamp_micros: 0,
            })
            .collect()
    }

    fn listed(entries: Vec<Vec<Entry>>) -> Listed {
        Listed {
            entries: entries.into_iter().flatten().collect(),
            incomplete: false,
            overflowed: Overflowed::default(),
        }
    }

    fn writers_listed(listed: &Listed) -> BTreeSet<AuthorId> {
        listed.entries.iter().map(|e| e.author).collect()
    }

    /// A full-sized record, and how many of them make `bytes`.
    const RECORD: u64 = MAX_SEALED_BYTES as u64;
    fn records_in(bytes: u64) -> usize {
        usize::try_from(bytes.div_ceil(RECORD)).expect("fits")
    }

    #[test]
    fn a_known_writer_past_its_bytes_is_skipped_alone() {
        let known = BTreeSet::from([author(1), author(2)]);
        let mut listed = listed(vec![
            entries_of(1, records_in(MAX_BYTES_PER_KNOWN_WRITER) + 1, RECORD),
            entries_of(2, 10, RECORD),
        ]);
        bound_bytes(
            &mut listed,
            &known,
            &known,
            author(0),
            &BTreeSet::new(),
            FLEET_CAPS,
        );
        assert_eq!(writers_listed(&listed), BTreeSet::from([author(2)]));
        assert!(listed.overflowed.only_by(&BTreeSet::from([author(1)])));
        assert!(listed.overflowed.spares(&BTreeSet::from([author(2)])));
    }

    #[test]
    fn unknown_writers_past_their_bytes_are_skipped_together() {
        let known = BTreeSet::from([author(1)]);
        let mut listed = listed(vec![
            entries_of(1, 10, RECORD),
            entries_of(7, records_in(MAX_BYTES_BY_OTHERS) / 2 + 1, RECORD),
            entries_of(8, records_in(MAX_BYTES_BY_OTHERS) / 2 + 1, RECORD),
        ]);
        bound_bytes(
            &mut listed,
            &known,
            &known,
            author(0),
            &BTreeSet::new(),
            FLEET_CAPS,
        );
        assert_eq!(writers_listed(&listed), known);
        assert!(listed.overflowed.spares(&known));
        assert!(!listed.overflowed.spares(&BTreeSet::from([author(7)])));
    }

    #[test]
    fn past_the_read_s_bytes_the_writers_waited_for_come_first_then_the_smallest() {
        let known: BTreeSet<_> = (1..=5).map(author).collect();
        // Four writers each under their own cap, past the read's together,
        // and one small. Writer 3 is waited for.
        let per_writer = records_in(MAX_BYTES_PER_KNOWN_WRITER);
        let entries = || {
            listed(vec![
                entries_of(1, per_writer * 7 / 10, RECORD),
                entries_of(2, per_writer * 65 / 100, RECORD),
                entries_of(3, per_writer * 7 / 10, RECORD),
                entries_of(4, 1, RECORD),
                entries_of(5, per_writer * 7 / 10, RECORD),
            ])
        };
        let mut smallest_first = entries();
        bound_bytes(
            &mut smallest_first,
            &known,
            &known,
            author(0),
            &BTreeSet::new(),
            FLEET_CAPS,
        );
        assert_eq!(
            writers_listed(&smallest_first),
            BTreeSet::from([author(1), author(2), author(4)]),
            "the smallest first, then by id among those as big"
        );
        let mut waited_for = entries();
        let first = BTreeSet::from([author(3)]);
        bound_bytes(
            &mut waited_for,
            &known,
            &known,
            author(0),
            &first,
            FLEET_CAPS,
        );
        assert_eq!(
            writers_listed(&waited_for),
            BTreeSet::from([author(1), author(2), author(3), author(4)]),
            "the writer waited for is taken besides the read's bytes"
        );
        assert!(waited_for.overflowed.spares(&first));
    }

    #[test]
    fn with_no_roster_read_each_writer_is_bounded_on_its_own() {
        // A device whose first read of a document finds its other devices'
        // records, more than unknown writers may write together.
        let me = BTreeSet::from([author(1)]);
        let each = records_in(MAX_BYTES_BY_OTHERS) * 3 / 4;
        let entries = || {
            listed(vec![
                entries_of(1, 1, RECORD),
                entries_of(2, each, RECORD),
                entries_of(3, each, RECORD),
            ])
        };
        let mut first_read = entries();
        let known = bound(
            &mut first_read,
            author(0),
            &me,
            false,
            &BTreeSet::new(),
            FLEET_CAPS,
        );
        assert_eq!(known, (1..=3).map(author).collect());
        assert_eq!(writers_listed(&first_read), known);
        assert!(!first_read.overflowed.any());
        let mut with_roster = entries();
        bound(
            &mut with_roster,
            author(0),
            &me,
            true,
            &BTreeSet::new(),
            FLEET_CAPS,
        );
        assert_eq!(writers_listed(&with_roster), me, "as unknown writers");
    }

    #[test]
    fn with_no_roster_read_writers_already_vouched_for_come_before_strangers() {
        // A device restarting with another device's records kept, while
        // strangers flood the document with one small entry each, enough
        // to fill a read.
        let vouched = BTreeSet::from([author(1), author(2)]);
        let strangers = u8::try_from(records_in(MAX_BYTES_PER_READ) / 200 + 1).expect("few");
        let mut entries = vec![entries_of(
            2,
            records_in(MAX_BYTES_PER_KNOWN_WRITER) / 2,
            RECORD,
        )];
        for stranger in 0..strangers {
            entries.push(entries_of(10 + stranger, 200, RECORD));
        }
        let mut listed = listed(entries);
        bound(
            &mut listed,
            author(1),
            &vouched,
            false,
            &BTreeSet::from([author(1)]),
            FLEET_CAPS,
        );
        assert!(writers_listed(&listed).contains(&author(2)));
        assert!(listed.overflowed.any(), "some strangers were left out");
    }

    #[test]
    fn writers_waited_for_past_the_read_s_bytes_leave_no_unknown_writer_unlisted() {
        let known: BTreeSet<_> = (1..=3).map(author).collect();
        let per_writer = records_in(MAX_BYTES_PER_KNOWN_WRITER) * 9 / 10;
        let mut listed = listed(vec![
            entries_of(1, per_writer, RECORD),
            entries_of(2, per_writer, RECORD),
            entries_of(3, per_writer, RECORD),
        ]);
        bound_bytes(&mut listed, &known, &known, author(0), &known, FLEET_CAPS);
        assert_eq!(writers_listed(&listed), known);
        assert!(
            !listed.overflowed.any(),
            "no unknown writer wrote, so none was left out"
        );
    }

    #[test]
    fn only_so_many_writers_are_taken_besides_the_read_s_bytes() {
        let count = u8::try_from(MAX_WRITERS_TAKEN_FIRST + 4).expect("few");
        let known: BTreeSet<_> = (1..=count).map(author).collect();
        let each = records_in(MAX_BYTES_PER_KNOWN_WRITER) * 9 / 10;
        let mut listed = listed((1..=count).map(|w| entries_of(w, each, RECORD)).collect());
        // This device, the last by id, comes before the rest as big.
        let me = author(count);
        bound_bytes(&mut listed, &known, &known, me, &known, FLEET_CAPS);
        // Two more fit in the read's own bytes; the last two don't.
        assert_eq!(writers_listed(&listed).len(), MAX_WRITERS_TAKEN_FIRST + 2);
        assert!(writers_listed(&listed).contains(&me));
        assert!(listed.overflowed.any());
    }

    #[test]
    fn an_entry_too_long_to_be_a_record_costs_nothing() {
        let known = BTreeSet::from([author(1)]);
        let mut listed = listed(vec![entries_of(1, 4, MAX_BYTES_PER_KNOWN_WRITER)]);
        bound_bytes(
            &mut listed,
            &known,
            &known,
            author(0),
            &BTreeSet::new(),
            FLEET_CAPS,
        );
        assert!(!listed.overflowed.any());
    }

    #[test]
    fn a_fetch_takes_no_more_than_its_entry_states() {
        let mut entry = entries_of(1, 1, 10).remove(0);
        assert_eq!(max_bytes(&entry, unmetered()), 10);
        entry.size = u64::MAX;
        assert_eq!(max_bytes(&entry, unmetered()), RECORD);
    }

    /// Limits where each writer's allowance is `burst` KiB, refilled one a
    /// second.
    fn metered(burst: u64) -> FetchLimits {
        let rate = Rate {
            burst,
            refill: Duration::from_secs(1),
        };
        FetchLimits {
            allowances: Some(Allowances {
                writer: rate,
                others: rate,
            }),
            ..unmetered()
        }
    }

    /// Known writers that share an allowance wait together once it is
    /// spent; exempt ones are never charged nor held back.
    #[tokio::test(start_paused = true)]
    async fn known_writers_together_wait_and_exempt_ones_never_do() {
        let limits = metered(2);
        let mut fetching = Fetching::friendship();
        fetching.exempt.insert(author(3));
        // A KiB each: writers 1 and 2 share two KiB; writer 3 is exempt.
        let mut waiting = entries_of(1, 2, 1024);
        waiting.extend(entries_of(2, 1, 1024));
        waiting.extend(entries_of(3, 3, 1024));
        let writers = waiting.iter().map(|e| e.author).collect();
        fetching.take_on(&waiting, &writers);
        let now = Instant::now();
        let mut started = Vec::new();
        while let Some(index) = fetching.next(&waiting, limits, now) {
            let entry = waiting.remove(index);
            started.push(entry.author);
            let task = fetching.running.spawn(std::future::pending());
            let charged = fetching.charge(&entry, limits, now);
            assert_eq!(charged.is_none(), entry.author == author(3));
            fetching.under_way(&entry, PATIENCE, &task, charged);
        }
        let exempt = started.iter().filter(|w| **w == author(3)).count();
        let shared = started.len() - exempt;
        assert_eq!(shared, 2, "two KiB between writers 1 and 2: {started:?}");
        assert_eq!(exempt, 3);
        assert!(!fetching.over_allowance.contains(&author(3)));
    }

    /// At the shipped rates, with the unknown writers' allowance spent: their
    /// turn is left out whole, and not missed, until the allowance covers it,
    /// at the time it says; then it is fetched, and fetches that land nothing
    /// give back all they took.
    #[tokio::test(start_paused = true)]
    async fn a_turn_waits_whole_for_the_shipped_allowance_and_unserved_costs_nothing() {
        let allowances = Allowances {
            writer: crate::config::FRIENDSHIP_FRIEND_ALLOWANCE,
            others: crate::config::FRIENDSHIP_OTHERS_ALLOWANCE,
        };
        let limits = FetchLimits {
            allowances: Some(allowances),
            ..unmetered()
        };
        let strangers = 1..=8;
        let turn_of = || -> Vec<Entry> {
            strangers
                .clone()
                .flat_map(|w| entries_of(w, 2, 64 * 1024))
                .collect()
        };
        let mut fetching = Fetching::friendship();
        fetching.unknown.extend(strangers.clone().map(author));
        let turn: u64 = turn_of().iter().map(|e| cost(e, limits)).sum();
        let begun = Instant::now();
        let (budget, rate) = fetching.allowance(Pool::Others, allowances, begun);
        assert!(budget.take_some(rate, begun, rate.burst), "spent");

        // What a fetch with the whole turn waiting leaves to fetch, and when
        // the allowance covers what it leaves out.
        let held_back = |fetching: &mut Fetching| {
            let mut waiting = turn_of();
            let mut outstanding = Outstanding::default();
            for entry in &waiting {
                outstanding.add(entry.author);
            }
            fetching.turn_covered_at = None;
            fetching.hold_back_turn(&mut waiting, &mut outstanding, limits);
            let missed = outstanding.missed();
            if waiting.is_empty() {
                assert_eq!(missed, Missed::Nothing, "left out isn't missed");
            }
            (waiting, fetching.turn_covered_at)
        };
        let (waiting, covered_at) = held_back(&mut fetching);
        assert!(waiting.is_empty(), "all of the turn or none");
        let refills = u32::try_from(turn).expect("fits");
        assert_eq!(covered_at, Some(begun + rate.refill * refills));

        tokio::time::advance(rate.refill * (refills - 1)).await;
        assert!(held_back(&mut fetching).0.is_empty(), "one short");
        tokio::time::advance(rate.refill).await;
        let (mut waiting, covered_at) = held_back(&mut fetching);
        assert_eq!((waiting.len(), covered_at), (turn_of().len(), None));

        // Fetched, and none of it landed: all given back.
        let writers = waiting.iter().map(|e| e.author).collect();
        fetching.take_on(&waiting, &writers);
        let now = Instant::now();
        while !waiting.is_empty() {
            while let Some(index) = fetching.next(&waiting, limits, now) {
                let entry = waiting.remove(index);
                let task = fetching.running.spawn(std::future::pending());
                let charged = fetching.charge(&entry, limits, now);
                assert!(charged.is_some(), "charged as it starts");
                fetching.under_way(&entry, PATIENCE, &task, charged);
            }
            let ids: Vec<_> = fetching.flights.keys().copied().collect();
            assert!(!ids.is_empty(), "the turn's allowance stays whole");
            for id in ids {
                let failed = FetchEnd {
                    result: Err(TransportError::ContentUnavailable),
                    landed: false,
                };
                assert!(fetching.settle(Ok((id, failed))).is_some());
            }
        }
        let (budget, rate) = fetching.allowance(Pool::Others, allowances, now);
        assert!(budget.affords(rate, now, turn) && !budget.affords(rate, now, turn + 1));
    }

    #[tokio::test(start_paused = true)]
    async fn a_writer_past_its_allowance_waits_and_its_failures_cost_nothing() {
        let limits = metered(2);
        let mut fetching = Fetching::default();
        // Two KiB entries by writer 1, one by writer 2.
        let mut waiting = entries_of(1, 3, 1024);
        waiting.extend(entries_of(2, 1, 1024));
        let writers = waiting.iter().map(|e| e.author).collect();
        fetching.take_on(&waiting, &writers);
        let now = Instant::now();
        let mut started = Vec::new();
        while let Some(index) = fetching.next(&waiting, limits, now) {
            let entry = waiting.remove(index);
            started.push(entry.author.0[0]);
            let task = fetching.running.spawn(std::future::pending());
            let charged = fetching.charge(&entry, limits, now);
            fetching.under_way(&entry, PATIENCE, &task, charged);
        }
        started.sort_unstable();
        assert_eq!(started, vec![1, 1, 2], "writer 1's third waits");
        assert_eq!(fetching.over_allowance, BTreeSet::from([author(1)]));

        // One of writer 1's fails with nothing landed: given back.
        let id = *fetching
            .flights
            .iter()
            .find(|(_, f)| f.entry.0 == author(1))
            .expect("under way")
            .0;
        let failed = FetchEnd {
            result: Err(TransportError::ContentUnavailable),
            landed: false,
        };
        assert!(fetching.settle(Ok((id, failed))).is_some());
        assert_eq!(fetching.next(&waiting, limits, now), Some(0));

        // Had some of it landed, it would have cost what it was charged.
        let id = *fetching.flights.keys().next().expect("under way");
        let charge = fetching.flights[&id].charged;
        let author_of = fetching.flights[&id].entry.0;
        let landed = FetchEnd {
            result: Err(TransportError::ContentUnavailable),
            landed: true,
        };
        let (budget, rate) = fetching.allowance(
            Pool::Writer(author_of),
            metered(2).allowances.expect("metered"),
            now,
        );
        let before = budget.affords(rate, now, 2);
        assert!(fetching.settle(Ok((id, landed))).is_some());
        let (budget, rate) = fetching.allowance(
            Pool::Writer(author_of),
            metered(2).allowances.expect("metered"),
            now,
        );
        assert_eq!(budget.affords(rate, now, 2), before);
        assert!(charge.is_some());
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
