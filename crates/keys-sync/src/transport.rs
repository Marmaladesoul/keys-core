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

use std::collections::BTreeSet;
use std::fmt;
use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

pub use keys_account::fleet::RekeyProofMessage;
use keys_pairing::keys::SIGNATURE_BYTES;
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

/// One author's entry under one key: the entry a fetch says names its
/// content.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EntryRef {
    pub author: AuthorId,
    pub key: Vec<u8>,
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
    SyncFinished { peer: NodeId, ok: bool },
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
    /// default, and returns its id once the first sync round has run.
    fn join_doc(
        &self,
        ticket: String,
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

    /// The document a write ticket gives write access to, if it is one:
    /// the transport's own ticket parser, with no node needed.
    fn write_ticket_document(&self, ticket: &[u8]) -> Option<DocId>;

    /// Signs a re-key's proof ([`keys_account::fleet::RekeyProof`]) with an
    /// open document's write secret, which never leaves the transport. A
    /// [`RekeyProofMessage`] is the only thing it signs: the type can only
    /// be built as a domain-separated statement of a vault's move, so this
    /// is no signing oracle for anything else the secret signs.
    fn prove_rekey(
        &self,
        doc: DocId,
        message: RekeyProofMessage,
    ) -> impl Future<Output = Result<[u8; SIGNATURE_BYTES], TransportError>> + Send;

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
    /// theirs are listed (entries by writers left out don't count). Only for
    /// a document whose every writer holds its write secret by right (the
    /// account's own), never a vault's.
    fn list_all_entries(
        &self,
        doc: DocId,
        writers: &Writers,
        max_entries: usize,
    ) -> impl Future<Output = Result<Vec<Entry>, TransportError>> + Send;

    /// The content `hash`, read into memory within `max_bytes`, if `entry`
    /// names it: [`TransportError::ContentUnavailable`] if it doesn't, and
    /// [`TransportError::ContentTooLarge`], with nothing requested, if it
    /// records a size over `max_bytes`.
    fn fetch(
        &self,
        doc: DocId,
        entry: EntryRef,
        hash: ContentHash,
        max_bytes: u64,
    ) -> impl Future<Output = Result<Vec<u8>, TransportError>> + Send;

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
