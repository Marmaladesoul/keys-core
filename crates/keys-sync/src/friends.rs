//! The account's friendships: the document it shares with each of its
//! People, held and read by the core.
//!
//! The fleet document links each verified Person to their friendship's
//! document and gives its key ([`keys_account::fleet::FriendshipLink`]), so
//! once the account is named and its fleet read, every device of it, locked
//! or not, keeps each friendship's document open, reads it
//! ([`keys_account::friendship`]), and serves it to both accounts' devices.
//!
//! # Which document a friendship's is
//!
//! **A device keeps to the place it first took up for a Person**: the
//! document, the friendship's id and its key, which the state file
//! remembers by a fingerprint
//! ([`PlaceFingerprint`](keys_account::friendship::PlaceFingerprint)). It
//! takes up one it made, one it joined from the verified session, or the
//! first the fleet links, and only a friendship's first document (epoch 0):
//! a link that gives another document, id or key, or a later epoch, isn't
//! followed ([`FriendshipPhase::Elsewhere`]).
//! A device that was reading the friendship goes on until it next starts;
//! from then it has no key, as the fleet document gives only the one link.
//! A device that never held the friendship has only the link to go by. Led
//! astray, whether to another document or to the same one under another key,
//! it reads nothing of the other account's: each account signs its records
//! for the document, the key and the epoch together. It can't tell that from
//! a friendship whose other side has yet to write: both are open, with
//! nothing read of theirs. Removing the Person and verifying again puts any
//! of these right.
//!
//! **A link counts while the device that made it is in the account**, by that
//! device's signature. Once none does, a device that has the friendship on
//! record at the place a removed one's link gives reads on there, and is owed
//! a link of its own ([`FriendshipStatus::owed`]); a device that hasn't waits
//! for that one.
//!
//! **Only a verified Person's friendship is read.** Once every device that
//! verified somebody has left the account, their friendship is paused: its
//! document is kept, and nothing is read or written there until a device
//! verifies them again. If the account's document has nothing of them at all,
//! because it moved and their removal wasn't brought along, their friendship
//! is forgotten here once the document it moved from is no longer served.
//!
//! # Reading
//!
//! The other account holds the document's write secret and the key, so it
//! can fill the document with entries, and so could anyone it gave them to.
//! A read fetches only entries under the keys a record it wants would be
//! under ([`FriendshipRead::wanted`]): first those by the writers it knows,
//! each up to a cap, then, under each key, a few by writers it doesn't
//! ([`UNKNOWN_WRITERS_PER_READ`]). It does so twice: the first pass finds
//! each account's device list, the second the enrolments the lists call for.
//!
//! The first record from a device this reader hasn't been told of is always
//! among the unknown writers' (all of the other account's are, on a first
//! read), and anyone holding the write secret can put others in front of it.
//! So while there are more unknown writers than one read looks at, the reads
//! that follow go through the rest of those there at the first, and then
//! those that came meanwhile (a sweep). Filling the document puts a record
//! off for as long as it takes to go through the writers there when the
//! sweep that finds it began; up to [`MAX_WRITER_ROLL`] writers, those who
//! come once it has begun wait for the next, and hide it no longer.
//!
//! What fetching may cost is metered: the friend's known devices share one
//! allowance, the writers this reader doesn't know another, and this
//! account's own devices none. A device the friend's known devices list is
//! read in their lane, whatever the others spend. The unknown writers are
//! fetched a whole turn at a time, or not at all until their allowance
//! covers the turn, so none of them can spend what another's turn needs,
//! and a sweep that waits for its allowance goes on where it was.
//!
//! # Writing
//!
//! Every record is signed by the account, so a device removed from it, which
//! still holds the key, the write secret and the account's identity key, can
//! write any of them until the friendship moves to a new document, which
//! nothing does yet: a device list at the highest counter there is, which
//! no later one outranks, or an end the user never asked for.
//!
//! The core writes none by itself: it says when a friendship is owed one
//! ([`FriendshipStatus::owed`]), and the client, unlocked, asks for it to
//! be written ([`crate::SyncService::tend_friendships`]).
//!
//! # Ending
//!
//! Removing a Person writes the account's end to the document and then its
//! removal to the fleet document. Each device that reads the removal stops
//! reading the friendship, but serves its document for a window
//! ([`crate::Tunables::ended_friendship_serve_window`]), since the other
//! account can read the end nowhere else; then it deletes the document.
//!
//! # New account keys
//!
//! A friendship is between two identity keys. Once either account replaces
//! its own, what was kept no longer reads as theirs
//! ([`FriendshipProblem::Mismatch`]), and the end can't be told to the other
//! account: the Person is removed and verified again, though the account's own
//! devices, taken over by a replacement, still have them as verified.

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use keys_account::fleet::{DeviceId, PersonId};
use keys_account::friendship::{
    FriendEntry, FriendRecord, FriendSide, Friendship, FriendshipPlace, FriendshipRead,
    MAX_FRIEND_DEVICES, MAX_FRIENDSHIP_VALUE_BYTES, read_friendship,
};
use keys_account::{DeviceEnrolment, Roster};
use keys_pairing::AccountKeys;
use keys_pairing::verified_once::VerifiedOnce;

use crate::fleet::{self, Allowances, FetchLimits, Fetching, Missed, ReadFailure};
use crate::ids::{AuthorId, DocId};
use crate::state_file::MAX_KEPT_FRIENDSHIP_ENTRIES;
use crate::transport::{
    self, AuthorOrder, AuthorRank, Entry, EntryPick, MAX_WRITER_ROLL, Picked, Transport,
    TransportError, WriterRoll, Writers,
};

/// The most entries a read lists from one writer it knows. An honest one
/// writes at most every record a reader keeps.
const MAX_ENTRIES_PER_KNOWN_WRITER: usize = MAX_KEPT_FRIENDSHIP_ENTRIES;
/// How many writers it doesn't know a read fetches one record from. A device
/// not yet listed to this reader writes its account's records too, so there
/// may be honest ones.
pub const UNKNOWN_WRITERS_PER_READ: usize = 8;
/// How many times one read fetches: what it wants once it has the lists it
/// fetched first is all it will want.
const FETCH_PASSES: usize = 2;

/// Where a friendship's document is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FriendshipPhase {
    /// The node is binding, or the document is being opened or joined.
    Opening,
    /// Opening or joining it failed; it is tried again on back-off. A
    /// document joined needs one of the ticket's devices online the first
    /// time.
    Waiting,
    /// The document is open, and read whenever it changes. While nothing of
    /// theirs has been read ([`FriendshipRead::theirs`] is empty), either
    /// they have yet to write or be reached, or this device was led astray
    /// by a link it had only the account's word for (see the module's docs).
    Open,
    /// The fleet document links the Person to a place this device doesn't
    /// follow it to (see the module's docs). What it has read stands, and it
    /// reads on until it next starts.
    Elsewhere,
    /// This device keeps as many friendships as it can
    /// ([`crate::state_file::MAX_FRIENDSHIPS`]).
    NoRoom,
}

/// Something wrong with reading a friendship's document.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum FriendshipProblem {
    /// What this device kept doesn't open under the key and identities the
    /// fleet document now gives. Nothing is read or written until it does.
    Mismatch,
    /// A writer holds more entries than a read takes from it, so some were
    /// skipped, or there are more writers this device doesn't know than one
    /// read looks at, and the reads that follow are still going through them,
    /// or waiting for their allowance to go through the next. The friend's
    /// known devices are read meanwhile.
    TooManyEntries,
    /// Some entries couldn't be fetched; the read is tried again.
    Incomplete,
    /// The account has more devices than it can name to another
    /// ([`MAX_FRIEND_DEVICES`]), so its list stays as it was.
    TooManyDevices,
}

/// What the client sees of one friendship.
#[derive(Debug, Clone)]
pub struct FriendshipStatus {
    pub person: PersonId,
    pub phase: FriendshipPhase,
    /// The newest read: each account's devices and name, and whether either
    /// has ended the friendship.
    pub read: Option<Arc<FriendshipRead>>,
    /// The account's devices as this friendship has them are out of date, or
    /// no current device links it: ask for what is owed to be written ([`crate::SyncService::tend_friendships`]).
    pub owed: bool,
    pub problems: Vec<FriendshipProblem>,
    /// When the document was last read, in milliseconds since the Unix
    /// epoch.
    pub last_read_ms: Option<u64>,
}

/// Why a friendship can't be made, joined or ended as asked.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum FriendshipRefused {
    /// The account's fleet document, as this device has read it, has no such
    /// verified Person.
    #[error("no such verified Person")]
    NoSuchPerson,
    /// The friendship is made already, and this device has heard from them
    /// there: there is nothing to do.
    #[error("the Person already has a friendship")]
    AlreadyFriends,
    /// The account's records give the Person keys this device didn't pin
    /// for them itself since it started, or a friendship it didn't make or
    /// join, as after a session cut short and taken up later or on another
    /// device. Only what this device did itself says who it verified, so
    /// none is made or joined: remove the Person, and verify them again as a
    /// new one.
    #[error("the Person has to be removed and verified again")]
    VerifyAgain,
    /// The Person has a friendship, linked only by a device no longer in the
    /// account, and this device doesn't have it. It will once one that does
    /// is next unlocked, and the friendship goes on. If none does, remove the
    /// Person, and verify them again as a new one.
    #[error("the friendship is on another of the account's devices")]
    OnAnotherDevice,
    /// The place isn't a new friendship's: its ticket is for another
    /// document or gives no write access, or it isn't its first document.
    #[error("not the place of a new friendship")]
    BadPlace,
    /// This device keeps as many friendships as it can.
    #[error("too many friendships")]
    TooMany,
    /// A friendship with the Person is being made or joined.
    #[error("a friendship with the Person is being made")]
    InFlight,
}

/// How tending the friendships went.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Tended {
    /// Records written.
    pub written: usize,
    /// Friendships that couldn't be tended now: not open or not read yet,
    /// or this device's last writes there not read back. Ask again once
    /// their status changes.
    pub waiting: usize,
}

/// How a Person's removal went.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PersonEnded {
    /// The end was written to the friendship's document, for the other
    /// account to read. If not, they aren't told: the document wasn't open
    /// here.
    pub told: bool,
}

/// One friendship's document as the fleet document gives it: what to read
/// it as.
#[derive(Clone)]
pub(crate) struct FriendDoc {
    pub(crate) friendship: Friendship,
    pub(crate) place: FriendshipPlace,
}

impl FriendDoc {
    pub(crate) fn doc(&self) -> DocId {
        DocId(self.place.doc_id)
    }
}

/// How many friendship reads may hold fetched values in memory at once.
/// Waiting on peers holds almost none, so a read waits for a place only
/// to read back what it found.
const FRIENDSHIP_READS_HOLDING_VALUES: usize = 2;

/// The places for friendship reads to hold values in, shared by them all,
/// longest-waiting first.
#[derive(Clone)]
pub(crate) struct HoldingPlaces(Arc<tokio::sync::Semaphore>);

impl Default for HoldingPlaces {
    fn default() -> Self {
        Self(Arc::new(tokio::sync::Semaphore::new(
            FRIENDSHIP_READS_HOLDING_VALUES,
        )))
    }
}

/// What a read is given.
pub(crate) struct FriendReadInput {
    pub(crate) friend: FriendDoc,
    pub(crate) our_devices: BTreeSet<DeviceId>,
    pub(crate) our_writers: BTreeSet<AuthorId>,
    pub(crate) kept: BTreeSet<FriendEntry>,
    pub(crate) turn: Turn,
    pub(crate) call_timeout: Duration,
    pub(crate) patience: Duration,
    pub(crate) deadline: Duration,
    /// The friendship's fetches, kept from read to read, and to serving it
    /// once it ends, so its allowances carry over.
    pub(crate) fetching: Arc<tokio::sync::Mutex<Fetching>>,
    /// Whether the fetches under way began on a node that is gone.
    pub(crate) fetches_stale: bool,
    pub(crate) allowances: Allowances,
    pub(crate) holding: HoldingPlaces,
    /// The signatures the friendship's reads have found good, so each is
    /// checked once rather than on every read ([`VerifiedOnce`]).
    pub(crate) verified: Arc<Mutex<VerifiedOnce>>,
}

/// Which of the writers it doesn't know a read looks at: the next few in
/// `order` after `after`, whom earlier reads got to.
#[derive(Debug, Clone, Default)]
pub(crate) struct Turn {
    order: AuthorOrder,
    after: Option<AuthorRank>,
    among: Option<Arc<WriterRoll>>,
}

/// One or more reads that together look at every writer this device doesn't
/// know, a few under each key at a time.
///
/// Its first read calls a roll of the writers there, and it goes through
/// those only, so it takes as many reads whatever is written meanwhile: who
/// comes later waits for the next sweep. It goes through them in an order
/// only this device knows, so nobody can see to it that they come last.
///
/// A roll holds [`MAX_WRITER_ROLL`]. Past that many a sweep calls another
/// for those further on in its order, which who came meanwhile may be on:
/// beyond that size, writing fast enough does draw a sweep out.
#[derive(Debug, Default)]
pub(crate) struct Sweep {
    turn: Turn,
    /// Something changed since it began, so one that was passed over may
    /// have been written since: go through them again.
    again: bool,
    /// A read of it missed an entry.
    missed: bool,
}

/// When to read a friendship's document again, though nothing changes there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReadAgain {
    No,
    /// As soon as reads allow: there are writers still to look at.
    Next,
    /// On back-off: some entries couldn't be fetched.
    Later,
}

impl Sweep {
    pub(crate) fn turn(&self) -> Turn {
        self.turn.clone()
    }

    /// Whether there are writers it has yet to look at.
    pub(crate) fn under_way(&self) -> bool {
        self.turn.after.is_some()
    }

    /// The document changed, or what this device takes from it did.
    pub(crate) fn changed(&mut self) {
        // A sweep yet to begin sees the change anyway.
        self.again |= self.under_way();
    }

    /// Takes in a read: how far it got if there are writers on the roll
    /// after that, the `roll` it called if it had none, whether it `missed`
    /// an entry, and whether it read something `new`.
    pub(crate) fn read(
        &mut self,
        got_to: Option<AuthorRank>,
        roll: WriterRoll,
        missed: bool,
        new: bool,
    ) -> ReadAgain {
        self.missed |= missed;
        let among = self.turn.among.take().unwrap_or_else(|| Arc::new(roll));
        let more_to_call = among.len() >= MAX_WRITER_ROLL;
        if got_to.is_some() {
            self.turn.after = got_to;
            self.turn.among = Some(among);
        } else if let Some(last) = among.last().filter(|_| more_to_call) {
            self.turn.after = Some((*last, AuthorId([u8::MAX; 32])));
        } else {
            return self.end(new);
        }
        self.again |= new;
        ReadAgain::Next
    }

    /// Takes in a read that left the turn out for its allowance: the sweep
    /// stays where it was, on the writers there when it began, so who comes
    /// meanwhile never goes ahead.
    pub(crate) fn unfunded(&mut self, roll: WriterRoll) {
        self.turn.among.get_or_insert_with(|| Arc::new(roll));
    }

    fn end(&mut self, new: bool) -> ReadAgain {
        if new {
            self.changed();
        }
        let next = if self.missed {
            ReadAgain::Later
        } else if self.again {
            ReadAgain::Next
        } else {
            ReadAgain::No
        };
        // Another order, so an entry the deadline cut off isn't last again.
        *self = Self::default();
        next
    }
}

/// How a read went.
pub(crate) struct FriendReadOutcome {
    pub(crate) read: FriendshipRead,
    pub(crate) incomplete: bool,
    /// A writer this device knows holds more entries than a read lists.
    pub(crate) overflowed: bool,
    /// How far it got through the writers this device doesn't know, if there
    /// are any on the roll after that.
    pub(crate) got_to: Option<AuthorRank>,
    /// The roll it called, if its turn had none.
    pub(crate) roll: WriterRoll,
    /// When the allowance of the writers it doesn't know will cover the
    /// turn it left out, if it left one out.
    pub(crate) unfunded: Option<tokio::time::Instant>,
    /// How long listing the entries of writers it doesn't know took.
    pub(crate) listing: Duration,
}

/// Lists, fetches and reads a friendship's document.
pub(crate) async fn read<T: Transport>(
    transport: Arc<T>,
    input: FriendReadInput,
) -> Result<FriendReadOutcome, ReadFailure> {
    let reader = Arc::new(FriendReader {
        friend: input.friend,
        our_devices: input.our_devices,
        kept: input.kept,
        verified: input.verified,
    });
    let mut read = read_off_thread(&reader, Vec::new()).await?;
    // Each kept entry counted when it was kept, and nothing here is newer.
    if !read.kept.iter().eq(reader.kept.iter()) {
        return Err(ReadFailure::Mismatch);
    }
    let doc = reader.friend.doc();
    let mut known = input.our_writers.clone();
    known.extend(authors(&read.theirs));
    let mut fetching = input.fetching.lock().await;
    if input.fetches_stale {
        fetching.end_fetches();
    }
    let listed = fleet::list_by(
        &transport,
        doc,
        &known,
        MAX_ENTRIES_PER_KNOWN_WRITER,
        input.call_timeout,
    )
    .await?;
    // From here, as a fleet read's does.
    // After waiting for the fetching, which a read of before may hold.
    let deadline = tokio::time::Instant::now() + input.deadline;
    let limits = FetchLimits {
        max_bytes: MAX_FRIENDSHIP_VALUE_BYTES,
        call_timeout: input.call_timeout,
        patience: input.patience,
        quiet: input.deadline,
        deadline,
        allowances: Some(input.allowances),
    };
    fetching.exempt.clone_from(&input.our_writers);
    // Taken afresh: a writer unknown before may be the friend's now.
    fetching.unknown.clear();
    let others = Writers::Except(known);
    let mut asked = BTreeSet::new();
    let mut got_to = None;
    let mut roll = WriterRoll::new();
    let mut listing = Duration::ZERO;
    let mut found = Vec::new();
    let mut incomplete = listed.incomplete;
    let mut unfunded = None;
    for _ in 0..FETCH_PASSES {
        let keys: BTreeSet<[u8; 32]> = read.wanted.difference(&asked).copied().collect();
        if keys.is_empty() {
            break;
        }
        let began = tokio::time::Instant::now();
        let unknown = look_at(&transport, doc, &keys, &others, &input.turn, limits).await?;
        listing += began.elapsed();
        incomplete |= unknown.incomplete;
        got_to = nearer(got_to, unknown.got_to);
        roll.extend(unknown.roll);
        transport::trim(&mut roll);
        fetching
            .unknown
            .extend(unknown.entries.iter().map(|e| e.author));
        let entries = under(&listed.entries, &keys).chain(unknown.entries);
        let got = fleet::fetch(&transport, doc, entries, limits, &mut fetching).await?;
        incomplete |= got.missed != Missed::Nothing;
        unfunded = unfunded.or(fetching.turn_covered_at);
        found.extend(got.entries);
        asked.extend(keys);
        // Values are in memory only here, and found again each pass.
        let Ok(_place) = input.holding.0.acquire().await else {
            unreachable!("the places are never closed");
        };
        let all_found = fleet::Fetched {
            entries: found.clone(),
            missed: Missed::Nothing,
        };
        let gathered = fleet::gather(&transport, doc, all_found, limits).await?;
        incomplete |= gathered.missed != Missed::Nothing;
        let values = gathered
            .entries
            .into_iter()
            .map(|(entry, value)| FriendEntry {
                key: entry.key,
                value,
            });
        read = read_off_thread(&reader, values.collect()).await?;
    }
    Ok(FriendReadOutcome {
        read,
        incomplete,
        overflowed: listed.overflowed.any(),
        got_to,
        roll,
        listing,
        unfunded,
    })
}

/// Fetches, unread, whatever is under `wanted` in the document of an ended
/// friendship, so this device can serve it. The document's key is gone with
/// the Person's link.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn hold<T: Transport>(
    transport: Arc<T>,
    doc: DocId,
    wanted: Arc<FriendshipRead>,
    our_writers: BTreeSet<AuthorId>,
    call_timeout: Duration,
    patience: Duration,
    deadline: Duration,
    fetching: Arc<tokio::sync::Mutex<Fetching>>,
    fetches_stale: bool,
    allowances: Allowances,
) -> Result<(), ReadFailure> {
    // Before its deadline starts: a read of before may hold it.
    let mut fetching = fetching.lock().await;
    if fetches_stale {
        fetching.end_fetches();
    }
    let listed = fleet::list_by(
        &transport,
        doc,
        &our_writers,
        MAX_ENTRIES_PER_KNOWN_WRITER,
        call_timeout,
    )
    .await?;
    // From here, as a read's does.
    let limits = FetchLimits {
        max_bytes: MAX_FRIENDSHIP_VALUE_BYTES,
        call_timeout,
        patience,
        quiet: deadline,
        deadline: tokio::time::Instant::now() + deadline,
        allowances: Some(allowances),
    };
    fetching.exempt.clone_from(&our_writers);
    let others = Writers::Except(our_writers);
    let keys = &wanted.wanted;
    let unknown = look_at(&transport, doc, keys, &others, &Turn::default(), limits).await?;
    fetching.unknown = unknown.entries.iter().map(|e| e.author).collect();
    let entries = under(&listed.entries, keys).chain(unknown.entries);
    let got = fleet::fetch(&transport, doc, entries, limits, &mut fetching).await?;
    // Entries left out for their allowance aren't held yet either.
    let left_out = fetching.turn_covered_at.is_some();
    if listed.incomplete || unknown.incomplete || got.missed != Missed::Nothing || left_out {
        return Err(ReadFailure::Transport(TransportError::ContentUnavailable));
    }
    Ok(())
}

/// Those of `entries` under one of `keys`, and small enough to be a record.
fn under(entries: &[Entry], keys: &BTreeSet<[u8; 32]>) -> impl Iterator<Item = Entry> {
    entries
        .iter()
        .filter(|entry| {
            could_be_a_record(entry)
                && <[u8; 32]>::try_from(entry.key.as_slice()).is_ok_and(|key| keys.contains(&key))
        })
        .cloned()
}

fn could_be_a_record(entry: &Entry) -> bool {
    usize::try_from(entry.size).is_ok_and(|size| size <= MAX_FRIENDSHIP_VALUE_BYTES)
}

/// What a read found by writers it doesn't know.
#[derive(Default)]
struct Unknown {
    entries: Vec<Entry>,
    /// As in [`FriendReadOutcome`].
    got_to: Option<AuthorRank>,
    roll: WriterRoll,
    incomplete: bool,
}

/// Lists, under each of `keys`, the entries by the few of `others` whose
/// `turn` it is.
async fn look_at<T: Transport>(
    transport: &Arc<T>,
    doc: DocId,
    keys: &BTreeSet<[u8; 32]>,
    others: &Writers,
    turn: &Turn,
    limits: FetchLimits,
) -> Result<Unknown, ReadFailure> {
    let mut unknown = Unknown::default();
    let rank = |entry: &Entry| turn.order.rank(&entry.author);
    let pick = EntryPick {
        writers: others.clone(),
        order: turn.order.clone(),
        after: turn.after,
        among: turn.among.clone(),
        // One more than it takes says whether there are more.
        most: UNKNOWN_WRITERS_PER_READ + 1,
    };
    for key in keys {
        let listing = transport.list_key_entries(doc, key, &pick);
        let until = limits
            .deadline
            .min(tokio::time::Instant::now() + limits.call_timeout);
        let listed = tokio::time::timeout_at(until, listing)
            .await
            .unwrap_or(Err(TransportError::Failed));
        match listed {
            Ok(Picked { mut entries, roll }) => {
                unknown.roll.extend(roll);
                transport::trim(&mut unknown.roll);
                if entries.len() == pick.most {
                    entries.truncate(UNKNOWN_WRITERS_PER_READ);
                    unknown.got_to = nearer(unknown.got_to, entries.last().map(rank));
                }
                unknown.entries.extend(entries);
            }
            Err(e @ (TransportError::NodeLost | TransportError::DocMissing)) => {
                return Err(ReadFailure::Transport(e));
            }
            Err(_) => unknown.incomplete = true,
        }
    }
    unknown.entries.retain(could_be_a_record);
    unknown.entries.sort_by_key(rank);
    Ok(unknown)
}

/// The nearer of how far two listings got, where one that got to the end has
/// none: a sweep goes on from there, so it passes nobody over.
fn nearer(a: Option<AuthorRank>, b: Option<AuthorRank>) -> Option<AuthorRank> {
    a.into_iter().chain(b).min()
}

struct FriendReader {
    friend: FriendDoc,
    our_devices: BTreeSet<DeviceId>,
    kept: BTreeSet<FriendEntry>,
    verified: Arc<Mutex<VerifiedOnce>>,
}

/// [`read_friendship`] of what was kept and `fetched`, off the async
/// threads.
async fn read_off_thread(
    reader: &Arc<FriendReader>,
    fetched: Vec<FriendEntry>,
) -> Result<FriendshipRead, ReadFailure> {
    let reader = Arc::clone(reader);
    tokio::task::spawn_blocking(move || {
        let FriendDoc { friendship, place } = &reader.friend;
        let mut verified = reader
            .verified
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        verified.scope(|| {
            read_friendship(
                friendship,
                place,
                &reader.our_devices,
                reader.kept.iter().cloned(),
                fetched,
            )
        })
    })
    .await
    .map_err(|_| ReadFailure::Transport(TransportError::Failed))
}

fn authors(side: &FriendSide) -> impl Iterator<Item = AuthorId> + '_ {
    side.devices.iter().map(|d| AuthorId(d.author_id()))
}

/// What `read` says the account owes the friendship: its devices, if the
/// list isn't `roster`'s, and the enrolment of each device on the list that
/// lacks one. Nothing, once the other account has ended it: they aren't told
/// more. With no counter left for a list, the one there stands, and nobody
/// reads the enrolment of a device it leaves out, so none is owed.
///
/// # Errors
/// [`FriendshipProblem::TooManyDevices`] if the roster has more devices than
/// a list holds.
pub(crate) fn owed(
    read: &FriendshipRead,
    roster: &Roster,
) -> Result<Vec<FriendRecord>, FriendshipProblem> {
    let current: BTreeSet<DeviceId> = roster
        .devices()
        .iter()
        .map(DeviceEnrolment::device_id)
        .collect();
    if current.is_empty() || read.theirs.ended {
        return Ok(Vec::new());
    }
    if current.len() > MAX_FRIEND_DEVICES {
        return Err(FriendshipProblem::TooManyDevices);
    }
    let enrolled: BTreeSet<DeviceId> = read
        .ours
        .devices
        .iter()
        .map(DeviceEnrolment::device_id)
        .collect();
    let listed: BTreeSet<DeviceId> = enrolled.iter().chain(&read.ours.awaited).copied().collect();
    let mut owed = Vec::new();
    let mut to_be_listed = listed;
    if to_be_listed != current
        && let Some(counter) = read.ours.next_devices_counter()
    {
        owed.push(FriendRecord::Devices {
            counter,
            devices: current.iter().copied().collect(),
        });
        to_be_listed = current;
    }
    owed.extend(
        roster
            .devices()
            .iter()
            .filter(|d| {
                let id = d.device_id();
                to_be_listed.contains(&id) && !enrolled.contains(&id)
            })
            .map(|d| FriendRecord::Enrolment(Box::new(d.clone()))),
    );
    Ok(owed)
}

/// The profile the account owes the friendship, if `name` isn't the one its
/// friend has, or they have ended it.
pub(crate) fn owed_profile(read: &FriendshipRead, name: Option<&str>) -> Option<FriendRecord> {
    let name = name.filter(|name| !read.theirs.ended && read.ours.name.as_deref() != Some(name))?;
    Some(FriendRecord::Profile {
        counter: read.ours.next_profile_counter()?,
        name: name.to_owned(),
    })
}

/// Seals `record` as the account's and writes it under this node's author.
pub(crate) async fn write<T: Transport>(
    transport: &T,
    friend: &FriendDoc,
    account: &AccountKeys,
    record: &FriendRecord,
    call_timeout: Duration,
) -> Result<(), fleet::WriteFailure> {
    let sealed = keys_account::friendship::seal_friend_record(
        &friend.friendship,
        &friend.place,
        account,
        record,
    )
    .map_err(|_| fleet::WriteFailure::Unsealable)?;
    tokio::time::timeout(
        call_timeout,
        transport.set_entry(friend.doc(), sealed.key.to_vec(), sealed.value),
    )
    .await
    .map_err(|_| fleet::WriteFailure::Transport(TransportError::Failed))?
    .map(|_| ())
    .map_err(fleet::WriteFailure::Transport)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The unknown writers' allowance funds a whole turn at the largest
    /// sizes, under every key a read can want, so no turn waits for ever.
    #[test]
    fn the_unknown_writers_allowance_funds_a_whole_turn() {
        let unit = crate::config::ALLOWANCE_UNIT_BYTES;
        let per_entry = u64::try_from(MAX_FRIENDSHIP_VALUE_BYTES)
            .expect("fits")
            .div_ceil(unit);
        let entries = UNKNOWN_WRITERS_PER_READ * MAX_KEPT_FRIENDSHIP_ENTRIES;
        let turn = u64::try_from(entries).expect("fits") * per_entry;
        let burst = crate::config::FRIENDSHIP_OTHERS_ALLOWANCE.burst;
        assert!(burst >= turn, "a turn costs {turn}, the burst is {burst}");
    }
    use crate::ids::ContentHash;

    fn author(n: u32) -> AuthorId {
        let mut id = [0; 32];
        id[..4].copy_from_slice(&n.to_be_bytes());
        AuthorId(id)
    }

    fn entry(author: AuthorId) -> Entry {
        Entry {
            author,
            key: Vec::new(),
            hash: ContentHash::of(b""),
            size: 0,
            timestamp_micros: 0,
        }
    }

    /// What one read of `written` looks at, how far it gets, and the roll it
    /// calls.
    fn look(
        sweep: &Sweep,
        written: &BTreeSet<AuthorId>,
    ) -> (Vec<AuthorId>, Option<AuthorRank>, WriterRoll) {
        let turn = sweep.turn();
        let pick = EntryPick {
            writers: Writers::Except(BTreeSet::new()),
            order: turn.order.clone(),
            after: turn.after,
            among: turn.among.clone(),
            most: UNKNOWN_WRITERS_PER_READ + 1,
        };
        let mut picking = pick.picking();
        for author in written {
            picking.offer(entry(*author));
        }
        let Picked { entries, roll } = picking.picked();
        let mut seen: Vec<_> = entries.iter().map(|e| e.author).collect();
        let more = seen.len() == pick.most;
        seen.truncate(UNKNOWN_WRITERS_PER_READ);
        let got_to = seen.last().filter(|_| more).map(|a| turn.order.rank(a));
        (seen, got_to, roll)
    }

    /// Sweeps once, with `per_read` more writers after each read. Returns
    /// who was looked at, and in how many reads.
    fn sweep_while_written(at_first: u32, per_read: u32) -> (BTreeSet<AuthorId>, u32) {
        let mut sweep = Sweep::default();
        let mut written: BTreeSet<_> = (0..at_first).map(author).collect();
        let mut seen = BTreeSet::new();
        let mut next = at_first;
        let mut reads = 0;
        loop {
            reads += 1;
            let (looked_at, got_to, roll) = look(&sweep, &written);
            seen.extend(looked_at);
            if let Some(got_to) = got_to {
                assert!(sweep.turn.after.is_none_or(|after| after < got_to));
            }
            sweep.read(got_to, roll, false, false);
            if got_to.is_none() {
                return (seen, reads);
            }
            written.extend((next..next + per_read).map(author));
            next += per_read;
        }
    }

    /// Under every key a read can want, with no entry of theirs served, the
    /// first pass's last fetch taking as long as one can and the second's
    /// given its time.
    #[test]
    fn a_read_has_time_to_ask_for_all_it_looks_at() {
        let t = crate::config::Tunables::default();
        let most = MAX_KEPT_FRIENDSHIP_ENTRIES * UNKNOWN_WRITERS_PER_READ;
        let turns = u32::try_from(most.div_ceil(fleet::FETCHES_AT_ONCE)).expect("fits");
        let needed = t.fleet_fetch_patience * turns + t.transport_call_timeout;
        assert!(needed + t.fleet_fetch_patience <= t.friendship_read_deadline);
    }

    #[test]
    fn a_sweep_looks_at_everyone_a_few_at_a_time() {
        let (seen, reads) = sweep_while_written(100, 0);
        assert_eq!(seen.len(), 100);
        assert_eq!(reads, 100_u32.div_ceil(8));
    }

    /// New writers, many times as many as are looked at, make it no longer
    /// and hide nobody who was there when it began.
    #[test]
    fn a_sweep_takes_no_longer_however_fast_others_go_on_writing() {
        let (seen, reads) = sweep_while_written(100, 1_000);
        assert_eq!(seen, (0..100).map(author).collect());
        assert_eq!(reads, 100_u32.div_ceil(8));
    }

    #[test]
    fn a_full_roll_is_followed_by_one_of_those_further_on() {
        let sweep = Sweep::default();
        let more_than_a_roll = u32::try_from(MAX_WRITER_ROLL).expect("fits") + 5;
        let written: BTreeSet<_> = (0..more_than_a_roll).map(author).collect();
        let (_, _, first) = look(&sweep, &written);
        assert_eq!(first.len(), MAX_WRITER_ROLL);
        // Gone through, it leaves the five further on.
        let mut sweep = sweep;
        assert_eq!(sweep.read(None, first, false, false), ReadAgain::Next);
        assert!(sweep.under_way());
        let (seen, got_to, rest) = look(&sweep, &written);
        assert_eq!((seen.len(), got_to, rest.len()), (5, None, 5));
        assert_eq!(sweep.read(None, rest, false, false), ReadAgain::No);
        assert!(!sweep.under_way());
    }

    #[test]
    fn a_change_during_a_sweep_calls_for_another() {
        let part_way = Some((1, author(1)));
        let mut sweep = Sweep::default();
        // Before it began: it sees that itself.
        sweep.changed();
        assert_eq!(
            sweep.read(None, WriterRoll::new(), false, true),
            ReadAgain::No
        );
        assert_eq!(
            sweep.read(part_way, WriterRoll::new(), false, false),
            ReadAgain::Next
        );
        sweep.changed();
        assert_eq!(
            sweep.read(None, WriterRoll::new(), false, false),
            ReadAgain::Next
        );
        // What is read may be new keys to look under, or new known writers.
        assert_eq!(
            sweep.read(part_way, WriterRoll::new(), false, true),
            ReadAgain::Next
        );
        assert_eq!(
            sweep.read(None, WriterRoll::new(), false, false),
            ReadAgain::Next
        );
        assert_eq!(
            sweep.read(None, WriterRoll::new(), false, false),
            ReadAgain::No
        );
    }

    /// A turn left out for its allowance is looked at again where it was,
    /// among those there when the sweep began, and the sweep then ends as if
    /// it had never waited: nothing was missed.
    #[test]
    fn a_turn_waiting_for_its_allowance_keeps_its_place() {
        let mut sweep = Sweep::default();
        let mut written: BTreeSet<_> = (0..20).map(author).collect();
        let (first, got_to, roll) = look(&sweep, &written);
        assert_eq!(sweep.read(got_to, roll, false, false), ReadAgain::Next);
        // Its next turn waits, twice, while others come.
        let (waiting, _, roll) = look(&sweep, &written);
        sweep.unfunded(roll);
        written.extend((100..200).map(author));
        let (again, _, roll) = look(&sweep, &written);
        sweep.unfunded(roll);
        assert_eq!(again, waiting, "the same turn, none ahead of it");
        let mut seen: BTreeSet<_> = first.into_iter().collect();
        loop {
            let (looked_at, got_to, roll) = look(&sweep, &written);
            seen.extend(looked_at);
            match sweep.read(got_to, roll, false, false) {
                ReadAgain::Next => {}
                end => {
                    assert_eq!(end, ReadAgain::No);
                    break;
                }
            }
        }
        assert_eq!(seen, (0..20).map(author).collect());
    }

    #[test]
    fn an_entry_missed_part_way_calls_for_another_on_back_off() {
        let mut sweep = Sweep::default();
        assert_eq!(
            sweep.read(Some((1, author(1))), WriterRoll::new(), true, false),
            ReadAgain::Next
        );
        assert_eq!(
            sweep.read(None, WriterRoll::new(), false, false),
            ReadAgain::Later
        );
        assert_eq!(
            sweep.read(None, WriterRoll::new(), false, false),
            ReadAgain::No
        );
    }
}
