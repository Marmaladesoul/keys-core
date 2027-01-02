//! The node as the sync core's transport: [`IrohBinder`] binds an
//! [`IrohNode`] for [`keys_sync`], and [`IrohTransport`] drives it.
//!
//! How the core's transport contract is met here:
//!
//! - **Nothing downloads by itself.** Every doc is created, opened and
//!   joined with a download policy of nothing, set before the doc syncs, so
//!   content arrives only through [`Transport::fetch`].
//! - **A fetch is bounded by its entry and its cap.** A fetch reads the one
//!   entry it names and requests the hash only if that entry records it
//!   within the cap; the node's checked fetch caps what is read.
//! - **A listing is bounded by its query.** One exact lookup per author and
//!   key the query names; nothing else in the doc is read.
//! - **Events are hints.** Each doc's live events are forwarded as the
//!   core's. A doc's events that end by themselves, its store's or the
//!   engine's, report the node lost.
//!
//! Errors are typed codes only: a node's messages stay in its log.

#[cfg(feature = "test-hooks")]
use std::collections::BTreeSet;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use futures_util::StreamExt;
use iroh::{EndpointAddr, PublicKey, SecretKey};
use iroh_docs::store::{Query, SortBy, SortDirection};
use iroh_docs::{AuthorId as IrohAuthorId, DocTicket, NamespaceId, engine::LiveEvent};
use keys_sync::{
    AuthorId, ContentHash, DocEvent, DocId, Entry, EntryPick, EntryQuery, EntryRef, EventSink,
    NodeId, NodeSecret, Picked, RoundEnd, Transport, TransportBinder, TransportError,
    TransportEvent, WriteAccess, Writers,
};
use n0_future::task::AbortOnDropHandle;
use zeroize::{Zeroize, Zeroizing};

use crate::node::{
    BLOB_GC_INTERVAL, BindFailure, DocEvents, FETCH_BLOB_DEADLINE, FIRST_ROUND_DEADLINE,
    FetchFailure, FetchReach, IrohNode, JoinFailure, Network, NodeDirs, Opened, PutFailure,
    RoundOutcome,
};
use crate::policy::DownloadPolicy;

/// The download policy of every doc the core drives: nothing, so a doc's
/// writers can't fill this device's disk. The core fetches what it checked.
fn download_nothing() -> DownloadPolicy {
    DownloadPolicy::NothingExcept {
        key_prefixes: Vec::new(),
    }
}

/// An entry by `author`, as the core lists it.
fn listed(author: AuthorId, entry: &iroh_docs::sync::Entry) -> Entry {
    Entry {
        author,
        key: entry.key().to_vec(),
        hash: ContentHash(*entry.content_hash().as_bytes()),
        size: entry.content_len(),
        timestamp_micros: entry.timestamp(),
    }
}

/// Binds nodes on one pair of stores, for the core.
pub struct IrohBinder {
    blob_dir: PathBuf,
    doc_dir: PathBuf,
    relay_urls: Vec<String>,
    network: Network,
    /// Where loopback nodes in other processes leave their addresses.
    #[cfg(feature = "test-hooks")]
    peers_dir: Option<PathBuf>,
    /// Authors whose content this node never fetches.
    #[cfg(feature = "test-hooks")]
    unfetchable: BTreeSet<[u8; 32]>,
}

impl IrohBinder {
    /// Nodes on the public network, keeping their blobs in `blob_dir` and
    /// their docs in `doc_dir`, preferring `relay_urls` (iroh's defaults
    /// when empty).
    #[must_use]
    pub fn new(blob_dir: PathBuf, doc_dir: PathBuf, relay_urls: Vec<String>) -> Self {
        Self {
            blob_dir,
            doc_dir,
            relay_urls,
            network: Network::Public,
            #[cfg(feature = "test-hooks")]
            peers_dir: None,
            #[cfg(feature = "test-hooks")]
            unfetchable: BTreeSet::new(),
        }
    }

    /// Test scaffolding for the headless driver: nodes on this machine's
    /// loopback interface only, which find each other, in this process or
    /// another, through the addresses each leaves in `peers_dir`.
    #[cfg(feature = "test-hooks")]
    #[must_use]
    pub fn loopback(blob_dir: PathBuf, doc_dir: PathBuf, peers_dir: PathBuf) -> Self {
        Self {
            blob_dir,
            doc_dir,
            relay_urls: Vec::new(),
            network: Network::Loopback,
            peers_dir: Some(peers_dir),
            unfetchable: BTreeSet::new(),
        }
    }

    /// Test scaffolding for the headless driver: the node fails every fetch
    /// of content these authors wrote, as when only the device that wrote
    /// it served it and it is gone.
    #[cfg(feature = "test-hooks")]
    #[must_use]
    pub fn never_fetching(mut self, authors: BTreeSet<[u8; 32]>) -> Self {
        self.unfetchable = authors;
        self
    }
}

impl TransportBinder for IrohBinder {
    type Transport = IrohTransport;

    fn new_node_secret(&self) -> Result<NodeSecret, TransportError> {
        let mut bytes = SecretKey::generate().to_bytes();
        let secret = NodeSecret::new(Zeroizing::new(bytes.to_vec()));
        bytes.zeroize();
        Ok(secret)
    }

    async fn bind(
        &self,
        secret: NodeSecret,
        events: EventSink,
    ) -> Result<Arc<IrohTransport>, TransportError> {
        let mut bytes: [u8; 32] = secret
            .expose()
            .try_into()
            .map_err(|_| TransportError::Failed)?;
        let key = SecretKey::from_bytes(&bytes);
        bytes.zeroize();
        drop(secret);
        let dirs = NodeDirs {
            blob_dir: self.blob_dir.clone(),
            doc_dir: self.doc_dir.clone(),
            relay_urls: self.relay_urls.clone(),
        };
        let node = IrohNode::bind_secret(key, dirs, BLOB_GC_INTERVAL, self.network)
            .await
            .map_err(|failure| match failure {
                BindFailure::RelayUnreachable(e) => {
                    tracing::warn!(error = %e, "binding the sync node");
                    TransportError::Offline
                }
                BindFailure::Failed(e) => {
                    tracing::warn!(error = %e, "binding the sync node");
                    TransportError::Failed
                }
            })?;
        let author = match node.default_author().await {
            Ok(author) => author,
            Err(e) => {
                tracing::warn!(error = %e, "reading the sync node's author");
                let _ = node.shutdown().await;
                return Err(TransportError::Failed);
            }
        };
        #[cfg(feature = "test-hooks")]
        let peers = match &self.peers_dir {
            Some(dir) => match loopback_peers::share(&node, dir.clone()) {
                Ok(peers) => Some(peers),
                Err(e) => {
                    tracing::warn!(error = %e, "sharing the loopback address");
                    let _ = node.shutdown().await;
                    return Err(TransportError::Failed);
                }
            },
            None => None,
        };
        let node = node.claim();
        Ok(Arc::new(IrohTransport {
            node_id: NodeId(node.endpoint_id_bytes()),
            author: AuthorId(*author.as_bytes()),
            node,
            events,
            pumps: Mutex::new(HashMap::new()),
            documents_ended: Arc::default(),
            #[cfg(feature = "test-hooks")]
            peers: Mutex::new(peers),
            #[cfg(feature = "test-hooks")]
            unfetchable: self.unfetchable.clone(),
        }))
    }
}

/// A bound node, driven by the core.
pub struct IrohTransport {
    node: Arc<IrohNode>,
    node_id: NodeId,
    author: AuthorId,
    events: EventSink,
    /// The task forwarding each open doc's events; dropping one stops it.
    pumps: Mutex<HashMap<NamespaceId, AbortOnDropHandle<()>>>,
    /// The node's document engine has stopped. Nothing starts it again, and
    /// without it the node is no use, though its endpoint may still be open.
    documents_ended: Arc<AtomicBool>,
    #[cfg(feature = "test-hooks")]
    peers: Mutex<Option<loopback_peers::Shared>>,
    #[cfg(feature = "test-hooks")]
    unfetchable: BTreeSet<[u8; 32]>,
}

impl IrohTransport {
    /// The node itself, for what runs on its endpoint beside the documents:
    /// pairing. Nothing reached through it may open, leave or delete a
    /// document the core holds; those go through the core.
    #[must_use]
    pub fn node(&self) -> &Arc<IrohNode> {
        &self.node
    }

    /// Whether the node is gone: its endpoint has closed, or its document
    /// engine has stopped.
    fn is_gone(&self) -> bool {
        self.node.endpoint_closed() || self.documents_ended.load(Ordering::Acquire)
    }

    /// What a failed call means: the node is gone, or the call failed.
    fn failed(&self, what: &str, error: &dyn std::fmt::Display) -> TransportError {
        if self.is_gone() {
            TransportError::NodeLost
        } else {
            tracing::debug!(error = %error, "{what}");
            TransportError::Failed
        }
    }

    /// [`TransportError::NodeLost`] once the node is gone.
    fn up(&self) -> Result<(), TransportError> {
        if self.is_gone() {
            Err(TransportError::NodeLost)
        } else {
            Ok(())
        }
    }

    /// [`Transport::join_doc`] with a given wait for a first round to
    /// succeed, so a test can give up sooner.
    async fn join_within(
        &self,
        ticket: String,
        also: Vec<NodeId>,
        deadline: std::time::Duration,
    ) -> Result<DocId, TransportError> {
        self.up()?;
        let ticket = Zeroizing::new(ticket);
        let parsed: DocTicket = ticket.parse().map_err(|_| TransportError::InvalidTicket)?;
        let namespace = parsed.capability.id();
        drop(parsed);
        // One that isn't a key can't be dialled, and so isn't.
        let also = also
            .iter()
            .filter_map(|peer| PublicKey::from_bytes(&peer.0).ok())
            .map(EndpointAddr::new)
            .collect();
        let (_, events) = self
            .node
            .join_doc_events(ticket.to_string(), also, download_nothing(), deadline)
            .await
            .map_err(|failure| match failure {
                JoinFailure::Unanswered(e) if !self.is_gone() => {
                    tracing::debug!(error = %e, "a join nobody answered");
                    TransportError::ContentUnavailable
                }
                JoinFailure::Unanswered(e) | JoinFailure::Failed(e) => {
                    self.failed("joining a doc", &e)
                }
            })?;
        self.pump(namespace, Some(events)).await?;
        Ok(DocId(*namespace.as_bytes()))
    }

    /// The joined doc, or [`TransportError::DocMissing`].
    async fn joined(&self, doc: DocId) -> Result<iroh_docs::api::Doc, TransportError> {
        self.up()?;
        self.node
            .joined_doc(namespace(doc))
            .await
            .ok_or(TransportError::DocMissing)
    }

    /// Forwards `namespace`'s live events to the core until the doc is left
    /// or dropped, or the node goes: from `events` if the open kept them
    /// from before the doc's sync started, else from now.
    async fn pump(
        &self,
        namespace: NamespaceId,
        events: Option<DocEvents>,
    ) -> Result<(), TransportError> {
        let mut stream = if let Some(events) = events {
            events
        } else {
            let doc = self
                .node
                .joined_doc(namespace)
                .await
                .ok_or(TransportError::DocMissing)?;
            let events = doc
                .subscribe()
                .await
                .map_err(|e| self.failed("subscribing to a doc's events", &e))?;
            Box::pin(events)
        };
        let store_events = self
            .node
            .store_events(namespace)
            .await
            .map_err(|e| self.failed("subscribing to a doc's store", &e))?;
        let sink = self.events.clone();
        let documents_ended = Arc::clone(&self.documents_ended);
        let id = DocId(*namespace.as_bytes());
        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    item = stream.next() => match item {
                        Some(Ok(event)) => sink.send(TransportEvent::Doc {
                            doc: id,
                            event: doc_event(event),
                        }),
                        // A single event that fails to decode is skipped:
                        // events are hints, and the stream carries on past it.
                        Some(Err(_)) => {}
                        None => break,
                    },
                    // The live events carry these too; only their end counts.
                    event = store_events.recv() => if event.is_err() {
                        break;
                    },
                }
            }
            // A leave or drop stops this task before closing the doc, so
            // events that end here ended with the node, or with its document
            // engine or store alone. Each doc's pump says so; the core
            // listens to a node only until it is told.
            documents_ended.store(true, Ordering::Release);
            sink.send(TransportEvent::NodeLost);
        });
        lock(&self.pumps).insert(namespace, AbortOnDropHandle::new(task));
        Ok(())
    }

    fn stop_pump(&self, doc: DocId) {
        lock(&self.pumps).remove(&namespace(doc));
    }
}

impl Transport for IrohTransport {
    fn node_id(&self) -> NodeId {
        self.node_id
    }

    fn author_id(&self) -> AuthorId {
        self.author
    }

    async fn create_doc(&self) -> Result<DocId, TransportError> {
        self.up()?;
        let namespace = self
            .node
            .create_doc_with(Some(download_nothing()))
            .await
            .map_err(|e| self.failed("creating a doc", &e))?;
        // Nothing syncs before a peer joins, so no event can come first.
        self.pump(namespace, None).await?;
        Ok(DocId(*namespace.as_bytes()))
    }

    async fn join_doc(&self, ticket: String, also: Vec<NodeId>) -> Result<DocId, TransportError> {
        self.join_within(ticket, also, FIRST_ROUND_DEADLINE).await
    }

    async fn open_doc(&self, doc: DocId) -> Result<(), TransportError> {
        self.up()?;
        let namespace = namespace(doc);
        let opened = self
            .node
            .open_existing_events(namespace, Some(download_nothing()))
            .await
            .map_err(|e| self.failed("opening a doc", &e))?;
        match opened {
            Opened::NotHeld => Err(TransportError::DocMissing),
            Opened::AlreadyOpen => self.pump(namespace, None).await,
            Opened::Resumed(events) => self.pump(namespace, Some(events)).await,
        }
    }

    async fn leave_doc(&self, doc: DocId) -> Result<(), TransportError> {
        self.up()?;
        self.stop_pump(doc);
        self.node
            .leave_doc(namespace(doc).to_string())
            .await
            .map_err(|e| self.failed("leaving a doc", &e))
    }

    async fn drop_doc(&self, doc: DocId) -> Result<(), TransportError> {
        self.up()?;
        self.stop_pump(doc);
        self.node
            .drop_doc(namespace(doc).to_string())
            .await
            .map_err(|e| self.failed("dropping a doc", &e))
    }

    async fn list_docs(&self) -> Result<Vec<DocId>, TransportError> {
        self.up()?;
        Ok(self
            .node
            .doc_ids()
            .await
            .map_err(|e| self.failed("listing docs", &e))?
            .into_iter()
            .map(|id| DocId(*id.as_bytes()))
            .collect())
    }

    fn write_access(&self, ticket: &[u8]) -> Option<WriteAccess> {
        crate::ticket_write_access(ticket)
    }

    async fn share_ticket(&self, doc: DocId) -> Result<String, TransportError> {
        self.joined(doc).await?;
        self.node
            .share_doc(namespace(doc).to_string(), true)
            .await
            .map_err(|e| self.failed("sharing a doc", &e))
    }

    async fn list_entries(
        &self,
        doc: DocId,
        query: EntryQuery,
    ) -> Result<Vec<Entry>, TransportError> {
        let handle = self.joined(doc).await?;
        let mut entries = Vec::new();
        for author in &query.authors {
            for key in query.keys {
                let found = handle
                    .get_exact(IrohAuthorId::from(&author.0), key, false)
                    .await
                    .map_err(|e| self.failed("reading an entry", &e))?;
                if let Some(entry) = found {
                    entries.push(listed(*author, &entry));
                }
            }
        }
        Ok(entries)
    }

    async fn list_all_entries(
        &self,
        doc: DocId,
        writers: &Writers,
        max_entries: usize,
    ) -> Result<Vec<Entry>, TransportError> {
        let handle = self.joined(doc).await?;
        let query = match writers {
            Writers::Only(author) => Query::author(IrohAuthorId::from(&author.0)).build(),
            Writers::Except(_) => Query::all().build(),
        };
        let stream = handle
            .get_many(query)
            .await
            .map_err(|e| self.failed("listing a doc", &e))?;
        tokio::pin!(stream);
        let mut entries = Vec::new();
        while let Some(entry) = stream.next().await {
            let entry = entry.map_err(|e| self.failed("listing a doc", &e))?;
            let author = AuthorId(*entry.author().as_bytes());
            if !writers.take(&author) {
                continue;
            }
            if entries.len() == max_entries {
                return Err(TransportError::TooManyEntries);
            }
            entries.push(listed(author, &entry));
        }
        // When a full listing ran and what it found: a fleet read's, or a
        // removal's check that its read still stands, placed against the
        // inserts the doc's engine logs.
        tracing::debug!(
            doc = %namespace(doc).fmt_short(),
            entries = entries.len(),
            "listed the doc's entries"
        );
        Ok(entries)
    }

    async fn list_key_entries(
        &self,
        doc: DocId,
        key: &[u8],
        pick: &EntryPick,
    ) -> Result<Picked, TransportError> {
        let handle = self.joined(doc).await?;
        // Sorted by key, it is answered from the store's index of keys.
        let query = Query::key_exact(key)
            .sort_by(SortBy::KeyAuthor, SortDirection::Asc)
            .build();
        let stream = handle
            .get_many(query)
            .await
            .map_err(|e| self.failed("listing a key", &e))?;
        tokio::pin!(stream);
        let mut picking = pick.picking();
        while let Some(entry) = stream.next().await {
            let entry = entry.map_err(|e| self.failed("listing a key", &e))?;
            picking.offer(listed(AuthorId(*entry.author().as_bytes()), &entry));
        }
        Ok(picking.picked())
    }

    async fn held(
        &self,
        doc: DocId,
        entry: EntryRef,
        hash: ContentHash,
        max_bytes: u64,
    ) -> Result<Option<Vec<u8>>, TransportError> {
        self.up()?;
        #[cfg(feature = "test-hooks")]
        if self.unfetchable.contains(&entry.author.0) {
            return Ok(None);
        }
        let author = IrohAuthorId::from(&entry.author.0);
        let named = self
            .joined(doc)
            .await?
            .get_exact(author, &entry.key, false)
            .await
            .map_err(|e| self.failed("reading an entry", &e))?;
        if named.is_none_or(|e| *e.content_hash().as_bytes() != hash.0) {
            return Ok(None);
        }
        self.node
            .held_blob(iroh_blobs::Hash::from_bytes(hash.0), max_bytes)
            .await
            .map_err(|e| self.failed("reading held content", &e))
    }

    async fn fetch(
        &self,
        doc: DocId,
        entry: EntryRef,
        hash: ContentHash,
        max_bytes: u64,
    ) -> Result<Vec<u8>, TransportError> {
        #[cfg(feature = "test-hooks")]
        if self.unfetchable.contains(&entry.author.0) {
            return Err(TransportError::ContentUnavailable);
        }
        let handle = self.joined(doc).await?;
        let author = IrohAuthorId::from(&entry.author.0);
        let named = handle
            .get_exact(author, &entry.key, false)
            .await
            .map_err(|e| self.failed("reading an entry", &e))?
            .filter(|e| *e.content_hash().as_bytes() == hash.0)
            .ok_or(TransportError::ContentUnavailable)?;
        if named.content_len() > max_bytes {
            return Err(TransportError::ContentTooLarge);
        }
        let reach = FetchReach::Named {
            author,
            key: entry.key,
            max_size_bytes: max_bytes,
            // An id no key has is nobody to ask.
            writer: entry
                .writer
                .and_then(|node| iroh::PublicKey::from_bytes(&node.0).ok()),
        };
        self.node
            .fetch_blob_within(
                namespace(doc).to_string(),
                iroh_blobs::Hash::from_bytes(hash.0).to_string(),
                FETCH_BLOB_DEADLINE,
                reach,
            )
            .await
            .map_err(|failure| match failure {
                FetchFailure::OverCap(_) => TransportError::ContentTooLarge,
                FetchFailure::NotArrived(_) => TransportError::ContentUnavailable,
                FetchFailure::Failed(e) => self.failed("fetching content", &e),
            })
    }

    async fn set_entry(
        &self,
        doc: DocId,
        key: Vec<u8>,
        value: Vec<u8>,
    ) -> Result<ContentHash, TransportError> {
        self.joined(doc).await?;
        let hash = self
            .node
            .put_entry(&namespace(doc).to_string(), key, value)
            .await
            .map_err(|failure| match failure {
                PutFailure::NewerEntryExists(_) => TransportError::NewerEntryExists,
                PutFailure::Failed(e) => self.failed("writing an entry", &e),
            })?;
        let hash: iroh_blobs::Hash = hash
            .parse()
            .map_err(|e| self.failed("reading a written entry's hash", &e))?;
        Ok(ContentHash(*hash.as_bytes()))
    }

    async fn landed_any(&self, hash: ContentHash) -> Result<bool, TransportError> {
        self.up()?;
        self.node
            .landed_any_blob(iroh_blobs::Hash::from_bytes(hash.0))
            .await
            .map_err(|e| self.failed("reading held content", &e))
    }

    async fn held_by(&self, peer: NodeId, hash: ContentHash) -> Result<(), TransportError> {
        let peer = PublicKey::from_bytes(&peer.0).map_err(|_| TransportError::Failed)?;
        self.node
            .held_by(peer, iroh_blobs::Hash::from_bytes(hash.0))
            .await
            .map_err(|e| self.failed("asking a peer what it holds", &e))
    }

    async fn network_change(&self) {
        self.node.network_change().await;
    }

    async fn replace_author(&self) -> Result<(), TransportError> {
        self.up()?;
        self.node
            .replace_author()
            .await
            .map_err(|e| self.failed("replacing the author", &e))
    }

    async fn shutdown(&self) {
        lock(&self.pumps).clear();
        // Before the stores are free for the next node, whose file it would
        // otherwise take.
        #[cfg(feature = "test-hooks")]
        drop(lock(&self.peers).take());
        // Shutdown is best effort and never fails.
        let _ = self.node.shutdown().await;
    }
}

fn namespace(doc: DocId) -> NamespaceId {
    NamespaceId::from(&doc.0)
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// What a live event says may have changed.
fn doc_event(event: LiveEvent) -> DocEvent {
    match event {
        LiveEvent::InsertLocal { .. } | LiveEvent::InsertRemote { .. } => DocEvent::EntriesChanged,
        LiveEvent::ContentReady { .. } | LiveEvent::PendingContentReady => DocEvent::ContentReady,
        LiveEvent::NeighborUp(peer) => DocEvent::NeighborUp(NodeId(*peer.as_bytes())),
        LiveEvent::NeighborDown(peer) => DocEvent::NeighborDown(NodeId(*peer.as_bytes())),
        LiveEvent::SyncFinished(sync) => DocEvent::SyncFinished {
            peer: NodeId(*sync.peer.as_bytes()),
            end: match RoundOutcome::of(&sync.result) {
                RoundOutcome::Succeeded => RoundEnd::Synced,
                RoundOutcome::NotHosted => RoundEnd::NotServed,
                RoundOutcome::Failed => RoundEnd::Failed,
            },
        },
    }
}

/// Loopback nodes in different processes finding each other: each leaves
/// its addresses in a shared directory, under its endpoint id, and reads
/// the others' into the lookup loopback nodes share.
#[cfg(feature = "test-hooks")]
mod loopback_peers {
    use std::collections::HashSet;
    use std::net::SocketAddr;
    use std::path::{Path, PathBuf};
    use std::time::Duration;

    use iroh::protocol::ProtocolHandler as _;
    use iroh::{EndpointAddr, PublicKey, TransportAddr};
    use n0_future::task::AbortOnDropHandle;

    use crate::node::{IrohNode, loopback_lookup};

    /// How often a node reads the others' addresses.
    pub(super) const POLL_INTERVAL: Duration = Duration::from_millis(250);
    /// See [`share`].
    const END_DOCUMENTS: &str = ".end-documents";

    /// A node's part in the shared directory: its addresses there, and the
    /// task reading the others'. Dropped, it takes its addresses away, as a
    /// stopped node's port is no longer its own: another node dialling it
    /// would wait out a connection that can't come, and turn away the node
    /// itself, back on a new port, as one it is already syncing with.
    pub(super) struct Shared {
        file: PathBuf,
        _poll: AbortOnDropHandle<()>,
    }

    impl Drop for Shared {
        // A node's runs share its file name, so this has to happen before
        // the next one binds: the transport's shutdown drops it.
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.file);
        }
    }

    /// Leaves `node`'s addresses in `dir` and reads the others' from it
    /// until the returned [`Shared`] is dropped: once before it returns, so
    /// the core's first dials find every node already there. A file there
    /// named for the node with [`END_DOCUMENTS`] after it stops the node's
    /// document engine, once.
    pub(super) fn share(node: &IrohNode, dir: PathBuf) -> std::io::Result<Shared> {
        std::fs::create_dir_all(&dir)?;
        let id = PublicKey::from_bytes(&node.endpoint_id_bytes())
            .map_err(std::io::Error::other)?
            .to_string();
        let addrs: Vec<String> = node
            .bound_sockets()
            .iter()
            .map(SocketAddr::to_string)
            .collect();
        // Written whole, then renamed into place, so no reader sees half.
        let staged = dir.join(format!(".{id}.staged"));
        std::fs::write(&staged, addrs.join("\n"))?;
        let file = dir.join(&id);
        std::fs::rename(&staged, &file)?;
        let mut known = HashSet::new();
        read_peers(&dir, &mut known);
        let end_documents = dir.join(format!("{id}{END_DOCUMENTS}"));
        let documents = node.documents();
        let poll = AbortOnDropHandle::new(tokio::spawn(async move {
            loop {
                tokio::time::sleep(POLL_INTERVAL).await;
                if std::fs::remove_file(&end_documents).is_ok() {
                    documents.shutdown().await;
                }
                read_peers(&dir, &mut known);
            }
        }));
        Ok(Shared { file, _poll: poll })
    }

    /// Puts every node's addresses left in `dir` in the loopback lookup, in
    /// place of any it had for that node, and takes out those of each node in
    /// `known`, the ones the last read found, whose file has gone: a node
    /// that stopped, or came back on a new port, isn't dialled at the one it
    /// left. A file that isn't one node's addresses is skipped.
    fn read_peers(dir: &Path, known: &mut HashSet<PublicKey>) {
        let Ok(files) = std::fs::read_dir(dir) else {
            return;
        };
        let mut found = HashSet::new();
        for file in files.flatten() {
            let Some(id) = file
                .file_name()
                .to_str()
                .and_then(|name| name.parse::<PublicKey>().ok())
            else {
                continue;
            };
            let Ok(text) = std::fs::read_to_string(file.path()) else {
                continue;
            };
            let addrs = text
                .lines()
                .filter_map(|line| line.parse::<SocketAddr>().ok())
                .map(TransportAddr::Ip);
            loopback_lookup().set_endpoint_info(EndpointAddr::from_parts(id, addrs));
            found.insert(id);
        }
        for gone in known.difference(&found) {
            loopback_lookup().remove_endpoint_info(*gone);
        }
        *known = found;
    }
}

/// Stops `transport`'s document engine and leaves its endpoint open.
#[cfg(test)]
pub(crate) async fn end_documents(transport: &IrohTransport) {
    iroh::protocol::ProtocolHandler::shutdown(&transport.node.documents()).await;
}

/// Loopback nodes on stores under `dir`, for this crate's tests.
#[cfg(test)]
pub(crate) fn loopback_binder_for_test(dir: &std::path::Path) -> IrohBinder {
    IrohBinder {
        blob_dir: dir.join("blobs"),
        doc_dir: dir.join("docs"),
        relay_urls: Vec::new(),
        network: Network::Loopback,
        #[cfg(feature = "test-hooks")]
        peers_dir: None,
        #[cfg(feature = "test-hooks")]
        unfetchable: BTreeSet::new(),
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use keys_sync::{AuthorOrder, EventSource};
    use tempfile::TempDir;

    use super::*;

    /// How long a test waits for something to arrive over loopback.
    const ARRIVAL: Duration = Duration::from_secs(20);
    /// How long a wait that should still be waiting is watched.
    const NOTHING_ARRIVES: Duration = Duration::from_secs(2);

    const HEAD: &[u8] = b"keys/v1/vault/head";
    const COPY: &[u8] = b"keys/v1/vault/copy";
    const BOTH: &[&[u8]] = &[HEAD, COPY];

    struct Node {
        dir: TempDir,
        binder: IrohBinder,
        transport: Arc<IrohTransport>,
        events: EventSource,
    }

    async fn node() -> Node {
        let dir = tempfile::tempdir().expect("tempdir");
        let binder = loopback_binder_for_test(dir.path());
        let secret = binder.new_node_secret().expect("secret");
        let (sink, events) = EventSink::new();
        let transport = binder.bind(secret, sink).await.expect("bind");
        Node {
            dir,
            binder,
            transport,
            events,
        }
    }

    /// A loopback node knows every address already left in its peers
    /// directory once it is bound, before the core's first dial: a dial
    /// that finds no address fails at once, and the peer then waits for
    /// whichever of them dials next.
    #[cfg(feature = "test-hooks")]
    #[tokio::test]
    async fn a_loopback_node_knows_the_peers_already_there_once_bound() {
        let dir = tempfile::tempdir().expect("tempdir");
        let peers = dir.path().join("peers");
        std::fs::create_dir_all(&peers).expect("peers directory");
        let there = SecretKey::generate().public();
        std::fs::write(peers.join(there.to_string()), "127.0.0.1:9").expect("an address");
        let binder = IrohBinder::loopback(dir.path().join("blobs"), dir.path().join("docs"), peers);
        let secret = binder.new_node_secret().expect("secret");
        let (sink, _events) = EventSink::new();
        let _bound = binder.bind(secret, sink).await.expect("bind");
        assert!(
            crate::node::loopback_lookup()
                .get_endpoint_info(there)
                .is_some()
        );
    }

    /// A loopback node that reads a peer's new addresses forgets the old,
    /// and forgets them all once the peer's file has gone: a peer back on a
    /// new port, or stopped, isn't dialled at the port it left.
    #[cfg(feature = "test-hooks")]
    #[tokio::test]
    async fn a_loopback_node_keeps_only_a_peers_current_address() {
        let dir = tempfile::tempdir().expect("tempdir");
        let peers = dir.path().join("peers");
        std::fs::create_dir_all(&peers).expect("peers directory");
        let there = SecretKey::generate().public();
        std::fs::write(peers.join(there.to_string()), "127.0.0.1:9").expect("an address");
        let binder = IrohBinder::loopback(
            dir.path().join("blobs"),
            dir.path().join("docs"),
            peers.clone(),
        );
        let secret = binder.new_node_secret().expect("secret");
        let (sink, _events) = EventSink::new();
        let _bound = binder.bind(secret, sink).await.expect("bind");
        std::fs::write(peers.join(there.to_string()), "127.0.0.1:10").expect("a new address");
        let new: std::net::SocketAddr = "127.0.0.1:10".parse().expect("addr");
        let addrs = || {
            crate::node::loopback_lookup()
                .get_endpoint_info(there)
                .map(|info| info.ip_addrs().copied().collect::<Vec<_>>())
        };
        until_polled(|| addrs() != Some(vec!["127.0.0.1:9".parse().expect("addr")])).await;
        assert_eq!(addrs(), Some(vec![new]));
        std::fs::remove_file(peers.join(there.to_string())).expect("the peer stops");
        until_polled(|| addrs() != Some(vec![new])).await;
        assert_eq!(addrs(), None);
    }

    /// Waits until `changed` says the loopback node's poll has read the
    /// peers directory again, or [`ARRIVAL`] is up.
    #[cfg(feature = "test-hooks")]
    async fn until_polled(changed: impl Fn() -> bool) {
        let deadline = tokio::time::Instant::now() + ARRIVAL;
        while !changed() && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(loopback_peers::POLL_INTERVAL / 5).await;
        }
    }

    /// A loopback node that stops takes its addresses out of the peers
    /// directory: its port is no longer its own.
    #[cfg(feature = "test-hooks")]
    #[tokio::test]
    async fn a_stopped_loopback_node_leaves_no_address_behind() {
        let dir = tempfile::tempdir().expect("tempdir");
        let peers = dir.path().join("peers");
        let binder = IrohBinder::loopback(
            dir.path().join("blobs"),
            dir.path().join("docs"),
            peers.clone(),
        );
        let secret = binder.new_node_secret().expect("secret");
        let (sink, _events) = EventSink::new();
        let bound = binder.bind(secret, sink).await.expect("bind");
        let left = || std::fs::read_dir(&peers).expect("peers directory").count();
        assert_eq!(left(), 1);
        drop(bound);
        assert_eq!(left(), 0);
    }

    /// `a` creates a doc and `b` joins it.
    async fn shared() -> (Node, Node, DocId) {
        let a = node().await;
        let b = node().await;
        let doc = a.transport.create_doc().await.expect("create");
        let ticket = a.transport.share_ticket(doc).await.expect("ticket");
        let joined = b
            .transport
            .join_doc(ticket, Vec::new())
            .await
            .expect("join");
        assert_eq!(joined, doc);
        (a, b, doc)
    }

    /// A node whose document engine stops says it is gone, though its
    /// endpoint stays open, and every call after that says so too.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_node_whose_documents_end_is_lost() {
        let (mut a, b, doc) = shared().await;
        end_documents(&a.transport).await;
        tokio::time::timeout(ARRIVAL, async {
            while a.events.recv().await.expect("an event") != TransportEvent::NodeLost {}
        })
        .await
        .expect("the node says it is lost");
        assert!(!a.transport.node.endpoint_closed());
        assert_eq!(a.transport.list_docs().await, Err(TransportError::NodeLost));
        assert_eq!(
            a.transport.share_ticket(doc).await,
            Err(TransportError::NodeLost)
        );
        b.transport.list_docs().await.expect("the other goes on");
    }

    /// So does one whose doc store alone stops, under an engine that goes on.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_node_whose_doc_store_ends_is_lost() {
        let mut a = node().await;
        a.transport.create_doc().await.expect("create");
        a.transport.node.end_doc_store().await;
        tokio::time::timeout(ARRIVAL, async {
            while a.events.recv().await.expect("an event") != TransportEvent::NodeLost {}
        })
        .await
        .expect("the node says it is lost");
        assert_eq!(a.transport.list_docs().await, Err(TransportError::NodeLost));
    }

    /// Leaving a doc, or dropping one, doesn't read as the node's loss.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_doc_left_or_dropped_is_not_the_nodes_loss() {
        let mut a = node().await;
        let (left, dropped) = (
            a.transport.create_doc().await.expect("create"),
            a.transport.create_doc().await.expect("create"),
        );
        a.transport.leave_doc(left).await.expect("leave");
        a.transport.drop_doc(dropped).await.expect("drop");
        let said = tokio::time::timeout(NOTHING_ARRIVES, async {
            while a.events.recv().await.expect("an event") != TransportEvent::NodeLost {}
        })
        .await;
        assert!(said.is_err(), "it said the node was lost");
        a.transport.create_doc().await.expect("a working node");
    }

    fn query(authors: &[AuthorId], keys: &'static [&'static [u8]]) -> EntryQuery {
        EntryQuery {
            authors: authors.to_vec(),
            keys,
        }
    }

    /// Waits for `reader` to list `author`'s entry under `key` naming `hash`.
    async fn until_listed(
        reader: &IrohTransport,
        doc: DocId,
        author: AuthorId,
        key: &'static [u8],
        hash: ContentHash,
    ) -> Entry {
        let keys: &'static [&'static [u8]] = if key == HEAD { &[HEAD] } else { &[COPY] };
        tokio::time::timeout(ARRIVAL, async {
            loop {
                let listed = reader
                    .list_entries(doc, query(&[author], keys))
                    .await
                    .expect("list");
                if let Some(entry) = listed.into_iter().find(|e| e.hash == hash) {
                    return entry;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("the entry to arrive")
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_keys_entries_are_picked_a_few_at_a_time() {
        const AUTHORS: u8 = 4;
        let a = node().await;
        let doc = a.transport.create_doc().await.expect("create");
        for author in 1..=AUTHORS {
            for key in BOTH {
                a.transport
                    .set_entry(doc, key.to_vec(), vec![author])
                    .await
                    .expect("write");
            }
            a.transport.replace_author().await.expect("another author");
        }
        let order = AuthorOrder::default();
        let page = async |left_out: &[AuthorId], after: Option<AuthorId>, most| {
            let pick = EntryPick {
                writers: Writers::Except(left_out.iter().copied().collect()),
                order: order.clone(),
                after: after.map(|author| order.rank(&author)),
                among: None,
                most,
            };
            let listed = a.transport.list_key_entries(doc, HEAD, &pick).await;
            let entries = listed.expect("list").entries;
            assert!(entries.iter().all(|entry| entry.key == HEAD));
            entries.iter().map(|e| e.author).collect::<Vec<_>>()
        };
        let all = page(&[], None, usize::MAX).await;
        assert_eq!(all.len(), usize::from(AUTHORS));
        assert!(all.is_sorted_by_key(|author| order.rank(author)));
        assert_eq!(page(&[], None, 2).await, all[..2]);
        assert_eq!(page(&[], Some(all[1]), 2).await, all[2..]);
        assert_eq!(page(&all[1..2], Some(all[0]), 1).await, [all[2]]);
        assert_eq!(page(&[], Some(all[3]), 2).await, []);
    }

    /// `ticket` with its peers swapped for `only`: as the ticket a device
    /// sealed itself when it last held the doc, which names only it.
    fn naming_only(ticket: &str, only: NodeId) -> String {
        let mut ticket: DocTicket = ticket.parse().expect("ticket");
        ticket.nodes = vec![EndpointAddr::new(
            PublicKey::from_bytes(&only.0).expect("endpoint id"),
        )];
        ticket.to_string()
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_join_dials_the_peers_it_is_given_as_well_as_its_tickets() {
        let (a, b, c) = (node().await, node().await, node().await);
        let doc = a.transport.create_doc().await.expect("create");
        let hash = a
            .transport
            .set_entry(doc, HEAD.to_vec(), b"a's head".to_vec())
            .await
            .expect("write");
        let ticket = a.transport.share_ticket(doc).await.expect("ticket");

        // A ticket naming only the joiner gives it nobody to join from.
        let alone = b
            .transport
            .join_doc(naming_only(&ticket, b.transport.node_id()), Vec::new());
        assert!(
            tokio::time::timeout(NOTHING_ARRIVES, alone).await.is_err(),
            "a join with nobody to dial finished"
        );

        // Given a besides, the joiner joins from it.
        let given = c.transport.join_doc(
            naming_only(&ticket, c.transport.node_id()),
            vec![a.transport.node_id()],
        );
        let joined = tokio::time::timeout(ARRIVAL, given)
            .await
            .expect("a join given a peer that holds the doc finished")
            .expect("join");
        assert_eq!(joined, doc);
        until_listed(&c.transport, doc, a.transport.author_id(), HEAD, hash).await;
    }

    /// A join nobody answers says so, apart from any other failure: asked
    /// again once a peer is back, it can succeed.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_join_no_peer_answers_says_the_content_is_unavailable() {
        let (a, b) = (node().await, node().await);
        let doc = a.transport.create_doc().await.expect("create");
        let ticket = a.transport.share_ticket(doc).await.expect("ticket");
        a.transport.shutdown().await;
        assert_eq!(
            b.transport
                .join_within(ticket, Vec::new(), NOTHING_ARRIVES)
                .await,
            Err(TransportError::ContentUnavailable)
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_held_doc_joined_by_its_own_ticket_waits_for_none_of_the_peers_given() {
        let a = node().await;
        let off = node().await;
        let off_id = off.transport.node_id();
        off.transport.shutdown().await;
        let doc = a.transport.create_doc().await.expect("create");
        let own = a.transport.share_ticket(doc).await.expect("ticket");
        let joined = tokio::time::timeout(
            ARRIVAL,
            a.transport
                .join_doc(naming_only(&own, a.transport.node_id()), vec![off_id]),
        )
        .await
        .expect("a held doc's join waited on a peer that is off")
        .expect("join");
        assert_eq!(joined, doc);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_joined_doc_lists_what_was_asked_for_and_fetches_by_its_entry() {
        let (a, b, doc) = shared().await;
        let copy = b"a vault's bytes".to_vec();
        let hash = a
            .transport
            .set_entry(doc, COPY.to_vec(), copy.clone())
            .await
            .expect("write");
        assert_eq!(hash, ContentHash::of(&copy));
        // Something under another key and by another author: never listed.
        a.transport
            .set_entry(doc, b"noise".to_vec(), b"noise".to_vec())
            .await
            .expect("write noise");
        b.transport
            .set_entry(doc, COPY.to_vec(), b"b's own".to_vec())
            .await
            .expect("write b");

        let entry = until_listed(&b.transport, doc, a.transport.author_id(), COPY, hash).await;
        assert_eq!(entry.author, a.transport.author_id());
        assert_eq!(entry.size, copy.len() as u64);
        let listed = b
            .transport
            .list_entries(doc, query(&[a.transport.author_id()], BOTH))
            .await
            .expect("list");
        assert_eq!(listed, vec![entry]);

        // Fetched only through the entry that names it, within its cap.
        let by_a = EntryRef {
            author: a.transport.author_id(),
            key: COPY.to_vec(),
            writer: None,
        };
        let by_b = EntryRef {
            author: b.transport.author_id(),
            key: COPY.to_vec(),
            writer: None,
        };
        assert_eq!(
            b.transport.fetch(doc, by_b.clone(), hash, 1024).await,
            Err(TransportError::ContentUnavailable)
        );
        assert_eq!(
            b.transport
                .fetch(doc, by_a.clone(), hash, copy.len() as u64 - 1)
                .await,
            Err(TransportError::ContentTooLarge)
        );
        // Held once it has been, within the same cap, and not before.
        let size = copy.len() as u64;
        let held = async |most| b.transport.held(doc, by_a.clone(), hash, most).await;
        assert_eq!(held(size).await, Ok(None));
        assert_eq!(
            b.transport.fetch(doc, by_a.clone(), hash, size).await,
            Ok(copy.clone())
        );
        assert_eq!(held(size).await, Ok(Some(copy)));
        assert_eq!(held(size - 1).await, Ok(None));
        // Nor through an entry that doesn't name it, though it is held.
        assert_eq!(b.transport.held(doc, by_b, hash, size).await, Ok(None));
        let newer = a
            .transport
            .set_entry(doc, COPY.to_vec(), b"newer".to_vec())
            .await
            .expect("write newer");
        until_listed(&b.transport, doc, a.transport.author_id(), COPY, newer).await;
        assert_eq!(held(size).await, Ok(None));
    }

    /// A peer says its store holds a blob only once it does: asked before
    /// it has fetched the blob, the answer waits; once it has, it comes.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_peer_says_it_holds_a_blob_once_it_does() {
        a_peer_says_it_holds(b"a record's bytes".to_vec()).await;
    }

    async fn a_peer_says_it_holds(copy: Vec<u8>) {
        let (a, b, doc) = shared().await;
        let hash = a
            .transport
            .set_entry(doc, COPY.to_vec(), copy.clone())
            .await
            .expect("write");
        until_listed(&b.transport, doc, a.transport.author_id(), COPY, hash).await;
        let mut asking = std::pin::pin!(a.transport.held_by(b.transport.node_id(), hash));
        assert!(
            tokio::time::timeout(NOTHING_ARRIVES, &mut asking)
                .await
                .is_err(),
            "b doesn't hold it yet"
        );
        let by_a = EntryRef {
            author: a.transport.author_id(),
            key: COPY.to_vec(),
            writer: None,
        };
        assert_eq!(
            b.transport.fetch(doc, by_a, hash, copy.len() as u64).await,
            Ok(copy)
        );
        assert_eq!(
            tokio::time::timeout(ARRIVAL, asking)
                .await
                .expect("b to say it holds it"),
            Ok(())
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn every_doc_downloads_nothing_by_itself() {
        let (a, b, doc) = shared().await;
        for node in [&a, &b] {
            let handle = node.transport.joined(doc).await.expect("joined");
            assert_eq!(
                handle.get_download_policy().await.expect("policy"),
                download_nothing().into_iroh()
            );
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_peer_write_reaches_the_core_as_an_event() {
        let (a, mut b, doc) = shared().await;
        a.transport
            .set_entry(doc, HEAD.to_vec(), b"head".to_vec())
            .await
            .expect("write");
        tokio::time::timeout(ARRIVAL, async {
            loop {
                if let Some(TransportEvent::Doc {
                    doc: got,
                    event: DocEvent::EntriesChanged,
                }) = b.events.recv().await
                    && got == doc
                {
                    break;
                }
            }
        })
        .await
        .expect("an entries-changed event");
    }

    /// The first events of a joined doc come while the join waits for its
    /// first round: they reach the core all the same.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_joiner_hears_of_the_peer_it_joined_through() {
        let (a, mut b, doc) = shared().await;
        let peer = a.transport.node_id();
        tokio::time::timeout(ARRIVAL, async {
            loop {
                if let Some(TransportEvent::Doc {
                    doc: got,
                    event: DocEvent::NeighborUp(up),
                }) = b.events.recv().await
                    && got == doc
                    && up == peer
                {
                    break;
                }
            }
        })
        .await
        .expect("the peer to come up");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_doc_reopens_after_a_rebind_and_is_gone_once_dropped() {
        let (a, b, doc) = shared().await;
        let hash = a
            .transport
            .set_entry(doc, COPY.to_vec(), b"kept".to_vec())
            .await
            .expect("write");
        b.transport.shutdown().await;
        assert_eq!(b.transport.list_docs().await, Err(TransportError::NodeLost));

        // The same stores, bound again: the doc and its entries are there.
        let secret = b.binder.new_node_secret().expect("secret");
        let (sink, _events) = EventSink::new();
        let again = b.binder.bind(secret, sink).await.expect("rebind");
        assert_eq!(
            again
                .list_entries(doc, query(&[a.transport.author_id()], BOTH))
                .await,
            Err(TransportError::DocMissing),
            "not open until opened"
        );
        again.open_doc(doc).await.expect("open");
        until_listed(&again, doc, a.transport.author_id(), COPY, hash).await;
        assert_eq!(again.list_docs().await, Ok(vec![doc]));

        again.drop_doc(doc).await.expect("drop");
        assert_eq!(again.list_docs().await, Ok(Vec::new()));
        assert_eq!(again.open_doc(doc).await, Err(TransportError::DocMissing));
        drop(b.dir);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_ticket_that_isnt_one_is_refused() {
        let a = node().await;
        assert_eq!(
            a.transport
                .join_doc("not a ticket".to_owned(), Vec::new())
                .await,
            Err(TransportError::InvalidTicket)
        );
    }
}
