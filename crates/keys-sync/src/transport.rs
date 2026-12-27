//! The transport the core drives: a node that holds documents, lists their
//! entries, fetches content by hash and writes this node's own entries.
//!
//! The core never sees the transport's own types. The real implementation
//! wraps the document node; the tests use an in-memory fake. Every method
//! that can wait on the network is async; the core runs each on a task of
//! its own and never awaits one on its actor.
//!
//! # What an implementation must guarantee
//!
//! - **Nothing downloads by itself.** A document is opened and joined with a
//!   download policy that fetches no content automatically; content arrives
//!   only through [`Transport::fetch`], so a document's writers can't fill
//!   this device's disk.
//! - **A fetch is bounded by its entry and by its cap.** [`Transport::fetch`]
//!   requests a hash only if the newest entry under the [`EntryRef`] it
//!   names records that hash with a size within `max_bytes`, fails once the
//!   content is known to exceed `max_bytes`, and aborts its transfer at the
//!   cap.
//! - **Entries are per author and key, and only those asked for.**
//!   [`Transport::list_entries`] returns the newest entry for each `(author,
//!   key)` an [`EntryQuery`] names, with the author that signed it, and
//!   nothing else: what a document's writers put under other authors or
//!   keys costs nothing to list. [`Transport::set_entry`] writes under this
//!   node's own author.
//! - **Events are hints.** [`TransportEvent`]s say "something may have
//!   changed"; the core re-reads rather than trusting an event's contents,
//!   so a dropped event costs a delay, never a wrong decision.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::future::Future;
use std::hash::{BuildHasher, RandomState};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

pub use keys_account::WriteAccess;
use tokio::sync::mpsc;
use zeroize::Zeroizing;

use crate::ids::{AuthorId, ContentHash, DocId, NodeId};

/// One entry in a document: the newest value one author wrote under one key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// The author that signed the entry: a transport label, which the
    /// account's roster binds to a device. It proves nothing about who
    /// wrote the value; a device-signed record does that.
    pub author: AuthorId,
    pub key: Vec<u8>,
    /// The content's hash.
    pub hash: ContentHash,
    /// The content's size as the entry records it. A writer chooses this,
    /// so it bounds what a fetch will accept, nothing more.
    pub size: u64,
    /// The author's own timestamp, which isn't evidence of anything.
    pub timestamp_micros: u64,
}

/// Whose entries a full listing of a document takes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Writers {
    /// Only this author's.
    Only(AuthorId),
    /// Every author's but these.
    Except(BTreeSet<AuthorId>),
}

impl Writers {
    /// Whether `author`'s entries are taken.
    #[must_use]
    pub fn take(&self, author: &AuthorId) -> bool {
        match self {
            Self::Only(only) => only == author,
            Self::Except(left_out) => !left_out.contains(author),
        }
    }
}

/// Which entries a listing returns: the newest under each of `keys` for
/// each of `authors`, so at most one per pair.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntryQuery {
    pub authors: Vec<AuthorId>,
    pub keys: &'static [&'static [u8]],
}

/// Where an author comes in an [`AuthorOrder`].
pub type AuthorRank = (u64, AuthorId);

/// An order of authors drawn at random, which nobody else can tell: an
/// author made up to come early in it, or just after some place, is as
/// likely to come anywhere.
#[derive(Debug, Clone, Default)]
pub struct AuthorOrder(RandomState);

impl AuthorOrder {
    #[must_use]
    pub fn rank(&self, author: &AuthorId) -> AuthorRank {
        (self.0.hash_one(author.0), *author)
    }
}

/// The writers there when a roll was called, by the first part of their
/// [`AuthorRank`]. (One that came later passes for one of these only if the
/// two share it, which nobody can bring about.)
pub type WriterRoll = BTreeSet<u64>;

/// The most writers one roll takes: the first in its order. Under 1 MB.
pub const MAX_WRITER_ROLL: usize = 65_536;

/// Which of the entries under one key a listing returns: the first `most`,
/// in `order`, by `writers` who come after `after`.
#[derive(Debug, Clone)]
pub struct EntryPick {
    pub writers: Writers,
    pub order: AuthorOrder,
    pub after: Option<AuthorRank>,
    /// Only writers on this roll. Without one, the listing calls it.
    pub among: Option<Arc<WriterRoll>>,
    pub most: usize,
}

/// What a listing picked.
#[derive(Debug, Default)]
pub struct Picked {
    /// In order.
    pub entries: Vec<Entry>,
    /// Every writer it could have picked, if it was asked with no roll.
    pub roll: WriterRoll,
}

impl EntryPick {
    /// Starts picking, from entries offered one at a time.
    #[must_use]
    pub fn picking(&self) -> Picking<'_> {
        Picking {
            pick: self,
            first: BTreeMap::new(),
            roll: WriterRoll::new(),
        }
    }
}

/// The entries picked so far: never more than one over what was asked for,
/// nor a roll more than one over [`MAX_WRITER_ROLL`].
#[derive(Debug)]
pub struct Picking<'a> {
    pick: &'a EntryPick,
    first: BTreeMap<AuthorRank, Entry>,
    roll: WriterRoll,
}

impl Picking<'_> {
    pub fn offer(&mut self, entry: Entry) {
        let rank = self.pick.order.rank(&entry.author);
        if !self.pick.writers.take(&entry.author) || self.pick.after.is_some_and(|a| rank <= a) {
            return;
        }
        match &self.pick.among {
            Some(among) if !among.contains(&rank.0) => return,
            Some(_) => {}
            None => {
                self.roll.insert(rank.0);
                trim(&mut self.roll);
            }
        }
        self.first.insert(rank, entry);
        if self.first.len() > self.pick.most {
            self.first.pop_last();
        }
    }

    #[must_use]
    pub fn picked(self) -> Picked {
        Picked {
            entries: self.first.into_values().collect(),
            roll: self.roll,
        }
    }
}

/// Keeps the first [`MAX_WRITER_ROLL`] of `roll`.
pub(crate) fn trim(roll: &mut WriterRoll) {
    while roll.len() > MAX_WRITER_ROLL {
        roll.pop_last();
    }
}

/// One author's entry under one key: the entry a fetch says names its
/// content.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntryRef {
    pub author: AuthorId,
    pub key: Vec<u8>,
    /// The node the author writes from, where the caller knows it: asked for
    /// the content before the document's peers, whom others can crowd it out
    /// of. Only a hint: whoever serves the content, it is checked by hash.
    pub writer: Option<NodeId>,
}

/// Why a transport call failed. Typed codes only: no transport message
/// crosses into the core's status or activity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum TransportError {
    /// The network can't be reached.
    #[error("offline")]
    Offline,
    /// The node has shut down or failed; it needs binding again.
    #[error("the node is gone")]
    NodeLost,
    /// The document isn't in the local store.
    #[error("the document isn't in the local store")]
    DocMissing,
    /// The ticket doesn't describe a document.
    #[error("not a document ticket")]
    InvalidTicket,
    /// No peer served the content in time.
    #[error("the content didn't arrive")]
    ContentUnavailable,
    /// The content is larger than the fetch's cap.
    #[error("the content is over the cap")]
    ContentTooLarge,
    /// A whole-document listing found more entries than its cap.
    #[error("the document holds more entries than the cap")]
    TooManyEntries,
    /// A newer entry under this node's author and the same key already
    /// exists, so the write was refused: this device's clock went back, or
    /// someone holding this node's author wrote with a later stamp.
    #[error("a newer entry exists under this author and key")]
    NewerEntryExists,
    /// Anything else.
    #[error("transport failure")]
    Failed,
}

/// What a document event says may have changed. Each only prompts a
/// reconcile of that document's vault.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DocEvent {
    /// An entry arrived from a peer or was written here.
    EntriesChanged,
    /// Content finished downloading.
    ContentReady,
    /// A peer joined the document's swarm.
    NeighborUp(NodeId),
    /// A peer left the document's swarm.
    NeighborDown(NodeId),
    /// A sync round with a peer finished, well or not.
    SyncFinished { peer: NodeId, end: RoundEnd },
}

/// How a sync round with a peer ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RoundEnd {
    Synced,
    /// The peer was reached, and answered that it isn't syncing the
    /// document: it left it, or hasn't opened it yet since it started.
    NotServed,
    /// Any other failure, above all a peer that couldn't be reached.
    Failed,
}

/// An event from the transport.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransportEvent {
    Doc {
        doc: DocId,
        event: DocEvent,
    },
    /// The node stopped working; every open document went with it.
    NodeLost,
}

/// How many events can wait for the core before more are dropped. A drop
/// is recorded, and the core then reconciles every vault, so nothing is
/// missed for long.
pub const EVENT_QUEUE_CAPACITY: usize = 256;

/// Where a transport delivers its events. Never blocks: when the queue is
/// full the event is dropped and the overflow noted, which makes the core
/// re-check everything once it catches up.
#[derive(Clone)]
pub struct EventSink {
    tx: mpsc::Sender<TransportEvent>,
    overflowed: Arc<AtomicBool>,
}

impl EventSink {
    /// A sink and the source that receives from it. The core makes these
    /// itself; a transport's own tests can too.
    #[must_use]
    pub fn new() -> (Self, EventSource) {
        let (tx, rx) = mpsc::channel(EVENT_QUEUE_CAPACITY);
        let overflowed = Arc::new(AtomicBool::new(false));
        (
            Self {
                tx,
                overflowed: Arc::clone(&overflowed),
            },
            EventSource { rx, overflowed },
        )
    }

    /// Delivers `event`, or notes that one was dropped.
    pub fn send(&self, event: TransportEvent) {
        if self.tx.try_send(event).is_err() {
            self.overflowed.store(true, Ordering::Release);
        }
    }
}

impl fmt::Debug for EventSink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("EventSink")
    }
}

/// The receiving end of an [`EventSink`].
pub struct EventSource {
    rx: mpsc::Receiver<TransportEvent>,
    overflowed: Arc<AtomicBool>,
}

impl EventSource {
    /// The next event, or `None` once every sink is gone.
    pub async fn recv(&mut self) -> Option<TransportEvent> {
        self.rx.recv().await
    }

    /// Whether any event was dropped since the last call.
    #[must_use]
    pub fn take_overflow(&self) -> bool {
        self.overflowed.swap(false, Ordering::AcqRel)
    }
}

impl fmt::Debug for EventSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("EventSource")
    }
}

/// A node's secret identity, as the identity store keeps it.
pub struct NodeSecret(Zeroizing<Vec<u8>>);

impl NodeSecret {
    #[must_use]
    pub fn new(bytes: Zeroizing<Vec<u8>>) -> Self {
        Self(bytes)
    }

    #[must_use]
    pub fn expose(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for NodeSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NodeSecret(…)")
    }
}

/// Makes nodes. One node is bound per process at a time.
pub trait TransportBinder: Send + Sync + 'static {
    type Transport: Transport;

    /// A fresh node identity, for a device that has none yet.
    ///
    /// # Errors
    /// [`TransportError::Failed`] if no secret could be made.
    fn new_node_secret(&self) -> Result<NodeSecret, TransportError>;

    /// Binds a node with identity `secret`, delivering its events to
    /// `events`. Returns once the node can accept connections.
    fn bind(
        &self,
        secret: NodeSecret,
        events: EventSink,
    ) -> impl Future<Output = Result<Arc<Self::Transport>, TransportError>> + Send;
}

/// A bound node.
pub trait Transport: Send + Sync + 'static {
    /// This node's endpoint id.
    fn node_id(&self) -> NodeId;

    /// The author this node writes its entries under.
    fn author_id(&self) -> AuthorId;

    /// Creates a document and opens it.
    fn create_doc(&self) -> impl Future<Output = Result<DocId, TransportError>> + Send;

    /// Joins the document a ticket describes, with nothing downloaded by
    /// default, and returns its id once a first sync round has succeeded;
    /// fails if none does in time (a failed round, such as a dial of an
    /// offline ticket peer, doesn't count). It dials `also` as well as the
    /// ticket's peers: a ticket names only the nodes of the device that made
    /// it. Only the ticket's peers decide whether there is a round to wait
    /// for: a ticket naming only this node, for a document it holds, has
    /// none, whatever is in `also`, and its join returns once the document
    /// syncs.
    fn join_doc(
        &self,
        ticket: String,
        also: Vec<NodeId>,
    ) -> impl Future<Output = Result<DocId, TransportError>> + Send;

    /// Opens a document already in the local store and starts syncing it.
    /// [`TransportError::DocMissing`] if it isn't there.
    fn open_doc(&self, doc: DocId) -> impl Future<Output = Result<(), TransportError>> + Send;

    /// Stops syncing a document, keeping it, its capability and its content,
    /// so opening it again needs no new ticket.
    fn leave_doc(&self, doc: DocId) -> impl Future<Output = Result<(), TransportError>> + Send;

    /// Deletes a document from the store: its entries, its capability and
    /// its peers. Its content goes at the node's next sweep.
    fn drop_doc(&self, doc: DocId) -> impl Future<Output = Result<(), TransportError>> + Send;

    /// Every document in the store, open or not.
    fn list_docs(&self) -> impl Future<Output = Result<Vec<DocId>, TransportError>> + Send;

    /// The document a write ticket gives write access to and its secret, if
    /// it is one: the transport's own ticket parser, with no node needed.
    fn write_access(&self, ticket: &[u8]) -> Option<WriteAccess>;

    /// The document alone, as [`Self::write_access`] reads it.
    fn write_ticket_document(&self, ticket: &[u8]) -> Option<DocId> {
        self.write_access(ticket).map(|access| DocId(access.doc_id))
    }

    /// A ticket that lets another device write to an open document.
    fn share_ticket(
        &self,
        doc: DocId,
    ) -> impl Future<Output = Result<String, TransportError>> + Send;

    /// The newest entry for each author and key `query` names, and no
    /// other.
    fn list_entries(
        &self,
        doc: DocId,
        query: EntryQuery,
    ) -> impl Future<Output = Result<Vec<Entry>, TransportError>> + Send;

    /// The newest entry for every key in the document written by `writers`:
    /// [`TransportError::TooManyEntries`] once more than `max_entries` of
    /// theirs are listed (entries by writers left out don't count).
    /// [`Writers::Except`] is only for a document whose every writer holds
    /// its write secret by right (the account's own), never a vault's or a
    /// friendship's: see [`Self::list_key_entries`].
    fn list_all_entries(
        &self,
        doc: DocId,
        writers: &Writers,
        max_entries: usize,
    ) -> impl Future<Output = Result<Vec<Entry>, TransportError>> + Send;

    /// The newest entry under `key` by each author `pick` picks, in its
    /// order ([`EntryPick::picking`]). However much else the document holds,
    /// only entries under `key` are gone through, and few are held at once,
    /// so it is for a document others can fill.
    fn list_key_entries(
        &self,
        doc: DocId,
        key: &[u8],
        pick: &EntryPick,
    ) -> impl Future<Output = Result<Picked, TransportError>> + Send;

    /// The content `hash`, if `entry` still names it and this node's own
    /// store has all of it, within `max_bytes`. Asks no peer. Like
    /// [`Self::fetch`], it gives nothing for an entry replaced since it was
    /// listed, so a read can't pass off what it replaced as current.
    fn held(
        &self,
        doc: DocId,
        entry: EntryRef,
        hash: ContentHash,
        max_bytes: u64,
    ) -> impl Future<Output = Result<Option<Vec<u8>>, TransportError>> + Send;

    /// The content `hash`, read into memory within `max_bytes`, if `entry`
    /// names it: [`TransportError::ContentUnavailable`] if it doesn't, and
    /// [`TransportError::ContentTooLarge`], with nothing requested, if it
    /// records a size over `max_bytes`. A peer that takes the request and
    /// doesn't answer mustn't keep the others from being asked.
    fn fetch(
        &self,
        doc: DocId,
        entry: EntryRef,
        hash: ContentHash,
        max_bytes: u64,
    ) -> impl Future<Output = Result<Vec<u8>, TransportError>> + Send;

    /// Whether this node's own store holds any of content `hash`, whole or
    /// in part: after a failed fetch, whether it cost anything. Asks no
    /// peer.
    fn landed_any(
        &self,
        hash: ContentHash,
    ) -> impl Future<Output = Result<bool, TransportError>> + Send;

    /// Resolves once `peer` says its store holds the whole of content
    /// `hash`, asking the peer itself and waiting while it doesn't yet. An
    /// error says the peer couldn't be reached or stopped answering first;
    /// it may be asked again. Unbounded otherwise: the caller bounds it.
    fn held_by(
        &self,
        peer: NodeId,
        hash: ContentHash,
    ) -> impl Future<Output = Result<(), TransportError>> + Send;

    /// Writes `value` under `key` with this node's author, returning its
    /// content hash.
    fn set_entry(
        &self,
        doc: DocId,
        key: Vec<u8>,
        value: Vec<u8>,
    ) -> impl Future<Output = Result<ContentHash, TransportError>> + Send;

    /// Stops dialling a peer for a document until it reaches this node.
    fn forget_peer(
        &self,
        doc: DocId,
        peer: NodeId,
    ) -> impl Future<Output = Result<(), TransportError>> + Send;

    /// Re-checks the network after it changed, re-dialling without tearing
    /// anything down.
    fn network_change(&self) -> impl Future<Output = ()> + Send;

    /// Makes a new author the one this node writes under from its next
    /// binding, deleting every other author it holds: a device that leaves
    /// its account comes back under ids no account has seen. Asked again
    /// after a failure, it deletes what an earlier call left.
    fn replace_author(&self) -> impl Future<Output = Result<(), TransportError>> + Send;

    /// Shuts the node down.
    fn shutdown(&self) -> impl Future<Output = ()> + Send;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_full_queue_drops_and_says_so() {
        let (sink, mut source) = EventSink::new();
        for _ in 0..=EVENT_QUEUE_CAPACITY {
            sink.send(TransportEvent::NodeLost);
        }
        assert!(source.take_overflow());
        assert!(!source.take_overflow());
        assert_eq!(source.recv().await, Some(TransportEvent::NodeLost));
    }
}
