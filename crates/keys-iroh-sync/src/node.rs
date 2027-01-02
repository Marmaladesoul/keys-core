//! Production iroh node: persistent identity, persistent blob store,
//! multiple concurrent docs, configurable DERP relays, graceful shutdown.
//!
//! Compared to the spike (`IrohSandbox/sync-core/src/lib.rs`):
//!
//! - identity is supplied by the caller, not generated per bind;
//! - blob store is disk-backed (`FsStore`) rather than `MemStore`;
//! - docs are disk-backed (`Docs::persistent`) rather than `Docs::memory`;
//! - one node holds many docs (HashMap keyed by `NamespaceId`);
//! - DERP fallback list is caller-supplied with an N0 default;
//! - shutdown awaits in-flight router and endpoint shutdown rather
//!   than the spike's `drop(guard.take())` shortcut.

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use anyhow::Context;
use futures_util::{FutureExt, StreamExt};
use iroh::{
    Endpoint, EndpointAddr, PublicKey, RelayMap, RelayMode, RelayUrl, SecretKey, Watcher,
    endpoint::presets, protocol::Router,
};
use iroh_blobs::{
    ALPN as BLOBS_ALPN, BlobsProtocol,
    api::downloader::Downloader,
    provider::events::{
        ConnectMode, EventMask, EventSender, ObserveMode, RequestMode, ThrottleMode,
    },
    store::{
        GcConfig,
        fs::{FsStore, options::Options as BlobStoreOptions},
    },
};
use iroh_docs::{
    ALPN as DOCS_ALPN, AuthorId, DocTicket, NamespaceId, PeerIdBytes,
    actor::SyncHandle,
    api::Doc,
    engine::{DefaultAuthorStorage, Engine, LiveEvent, Origin, ProtectCallbackHandler},
    net::{AbortReason, ConnectError},
    protocol::Docs,
};
use iroh_gossip::{ALPN as GOSSIP_ALPN, net::Gossip};
use n0_future::{Stream, task::AbortOnDropHandle};
use tokio::sync::{Mutex, mpsc, oneshot};
use tokio::task::JoinSet;

use crate::error::{Result, SyncError};
use crate::events::{DocEvent, redact_sync_error};
use crate::identity::Identity;
use crate::pairing::{PAIRING_ALPN, PairingHub};
use crate::policy::DownloadPolicy;

/// What the mounted blobs protocol will serve to a connecting peer:
/// reads (`get`, `get_many`, `observe`) only. Inbound `push` is
/// refused outright.
///
/// A push writes into our store on the peer's initiative, and any peer
/// that can dial us could send one — no doc membership required — to
/// fill the disk or plant content. The node has no use for it: blobs
/// arrive by our own fetch of content named in a doc we joined, under
/// that doc's [`DownloadPolicy`] (what a doc *writer* may name is a
/// separate trust boundary, governed there). Reads stay open to any
/// dialler, as before: they are content-addressed, so a peer must
/// already know a hash, and vault payloads are ciphertext.
///
/// Upstream's default mask also disables push, but we pin our own so
/// the posture is ours rather than inherited. A pinned mask is not the
/// whole guard: `iroh-blobs` 0.99.0, 0.100.0, 0.101.0, 0.102.0 and 0.103.0
/// (all yanked; each line's .1 fixes it) checked every request kind against
/// the `get` mode, so push was accepted whatever the mask said. The
/// `blobs_protocol_serves_fetch_but_refuses_push` integration test is what
/// catches that class on a dependency bump.
///
/// Written as a full struct literal (no `..` spread) on purpose: a
/// request kind added upstream then fails to compile here until
/// someone decides whether we serve it.
///
/// Every mode is `None` or `Disabled`, never an `Intercept*` variant.
/// The tracing sink this mask rides on (see [`IrohNode::bind`]) answers
/// every intercept with "allow", so switching a mode to intercept would
/// silently approve everything; that change needs a real decision
/// handler in place of the sink.
const BLOBS_PROVIDER_MASK: EventMask = EventMask {
    connected: ConnectMode::None,
    get: RequestMode::None,
    get_many: RequestMode::None,
    push: RequestMode::Disabled,
    observe: ObserveMode::None,
    throttle: ThrottleMode::None,
};

/// How often the blob store deletes content that no doc refers to any
/// more. Each save stores the vault file as a new blob and leaves the
/// one it replaced referred to by nothing, so without a sweep the store
/// grows by a whole vault file per save, for as long as the node is
/// used. What a sweep keeps: every hash in every doc this node holds
/// (iroh-docs hands the sweep that list), this node's own latest saves
/// (see [`own_head_tag`]), and content a download or a fetch holds.
/// The first sweep comes one interval after bind, and a mobile node
/// is shut down on every trip to the background, so the interval has
/// to be short enough to fall inside a typical foreground session. A
/// sweep lists the store's blobs and the docs' hashes, which for a
/// handful of vaults is cheap.
pub(crate) const BLOB_GC_INTERVAL: Duration = Duration::from_secs(60);

/// The blob store's database file inside `blob_dir`: the name
/// `FsStore::load` uses, so stores made before the sweep was switched
/// on open unchanged.
const BLOB_STORE_DB_FILE: &str = "blobs.db";

/// Prefix of the blob tags that hold this node's own latest saves; see
/// [`own_head_tag`].
const OWN_HEAD_TAG_PREFIX: &[u8] = b"keys-iroh-sync/own-head/";

/// How long iroh takes to give up on a dial nobody answers (measured, and
/// not ours to set).
const UNANSWERED_DIAL: Duration = Duration::from_secs(30);

/// How long a join leaves its first re-dial to get a round through.
const REDIALLED_ROUND: Duration = Duration::from_secs(10);

/// How long [`IrohNode::join_doc`] waits for a first sync round to
/// succeed: long enough that a peer away when the join dials it, and back
/// before that dial fails, is reached by the doc's first re-dial (see
/// [`watch_redial`]); short enough that a ticket whose peers can't be
/// reached surfaces as an error.
pub(crate) const FIRST_ROUND_DEADLINE: Duration = UNANSWERED_DIAL
    .saturating_add(REDIAL_BACKOFF[0])
    .saturating_add(REDIALLED_ROUND);

/// The default deadline [`IrohNode::fetch_blob`] waits for content to
/// arrive before giving up; [`IrohNode::fetch_blob_with_deadline`] lets
/// a caller pick another bound per call. Callers block on that future,
/// so an unreachable publisher or a stalled transfer has to surface as
/// an error rather than hang the caller forever. Chosen to outlast a
/// slow first connection (relay registration + hole-punch) while still
/// failing inside a human's patience for a stuck transfer.
pub(crate) const FETCH_BLOB_DEADLINE: std::time::Duration = std::time::Duration::from_secs(60);

/// How long [`IrohNode::fetch_blob`] will sit on the doc event stream
/// before re-reading blob status regardless.
///
/// The blob store is the authority on "is this content here yet?";
/// `ContentReady` is only a low-latency hint at it. Two gaps make this
/// tick load-bearing rather than belt-and-braces:
///
/// - The doc stream carries no download-progress events, so between the
///   entry arriving and the content completing, nothing wakes us. For
///   any blob that takes longer than this tick, this — not the event —
///   is what drives each re-check.
/// - `ContentReady` reaches only the namespace that queued the download
///   *first*: iroh-docs spawns one task per hash and that task captures
///   one namespace, so content pulled in under another joined doc that
///   references the same hash — or written locally — completes with no
///   `ContentReady` on this doc at all.
///
/// Sized to cut the wake-up rate hard versus a tight poll while keeping
/// a missed completion's worst-case latency well inside human patience.
const FETCH_BLOB_STATUS_BACKSTOP: std::time::Duration = std::time::Duration::from_secs(2);

/// How long [`IrohNode::fetch_blob_with_deadline`] leaves a still-incomplete
/// blob to the doc engine's own download before requesting it from the
/// doc's peers itself, and the spacing between such requests. Long enough
/// for a just-synced entry's queued download to land first, so the two
/// rarely overlap; short against the 60 s fetch deadline, so a download the
/// engine lost is recovered well inside it.
const MISSING_BLOB_REQUEST_INTERVAL: std::time::Duration = std::time::Duration::from_secs(5);

/// How long a peer asked for a blob has it to itself before the next is
/// asked too. A peer can take a request and never answer, or answer a byte at
/// a time, and nothing bounds how long it may: without this, one that is asked
/// first keeps the content from ever being asked of anyone else. Long enough
/// that most fetches ask one peer only, and short enough that a second peer
/// can answer before a caller fetching many entries takes a fetch for a slow
/// one (seconds, not the 60 s fetch deadline).
const PEER_HEAD_START: std::time::Duration = std::time::Duration::from_secs(2);

/// How long a joined doc waits, after a failed round with a peer it owes
/// a sync round, before each re-dial in turn; once these are spent it
/// waits [`REDIAL_STEADY_INTERVAL`]. See [`watch_redial`].
///
/// The first step is short because the commonest gap is brief (a
/// relaunch, a network change, a lid opened); the steps then widen so a
/// peer that is gone for hours costs a dial every few minutes, not a
/// constant stream of them.
const REDIAL_BACKOFF: [Duration; 3] = [
    Duration::from_secs(5),
    Duration::from_secs(15),
    Duration::from_secs(60),
];

/// The re-dial interval once [`REDIAL_BACKOFF`] is spent, for as long as
/// the doc still owes a peer a round.
const REDIAL_STEADY_INTERVAL: Duration = Duration::from_mins(5);

/// How long a peer may go on answering rounds we dial by saying it isn't
/// syncing the doc, from the first answer of an unbroken run of them (no
/// round with it succeeding or failing to reach it meanwhile), before
/// [`watch_redial`] stops re-dialling it (see [`RedialSet::record_round`]).
///
/// Such a peer left or dropped the doc, which it doesn't announce, so
/// without a limit it is re-dialled every [`REDIAL_STEADY_INTERVAL`] for as
/// long as the node runs, and its refusals bury real failures in the log.
/// A time, not a count: a burst of local writes each runs a round, so a
/// count could give up within seconds on a peer that is only between
/// binding its node and resuming its docs. On the re-dial schedule this
/// gives up at the first refusal after it, about six minutes in.
const NOT_HOSTED_GIVE_UP_AFTER: Duration = Duration::from_mins(5);

/// How long after a round in the doc ends [`watch_redial`] waits before it
/// dials the doc's peers for a write.
///
/// This side can finish a round before the peer has noted its own end of
/// it, and a peer that hasn't refuses a new dial as already syncing.
/// iroh-docs reports no such refusal and doesn't dial again, so the write
/// would wait for the pair's next round. Nothing tells this side when the
/// peer has noted it, so the wait is a guess: about twice the longest gap
/// measured, 258 ms, between two nodes whose round had run over a relay
/// while the new dial took a direct path. A peer that takes longer still
/// refuses the dial.
const ROUND_SETTLE_DELAY: Duration = Duration::from_millis(500);

/// How long such a dial waits at most, however many rounds end meanwhile: a
/// doc's peers can't put one off for good by finishing rounds.
const ROUND_SETTLE_LATEST: Duration = Duration::from_secs(2);

/// The delay before re-dial number `attempt` (counting from 0) of one
/// owed stretch.
fn redial_delay(attempt: usize) -> Duration {
    REDIAL_BACKOFF
        .get(attempt)
        .copied()
        .unwrap_or(REDIAL_STEADY_INTERVAL)
}

/// Configuration for constructing an `IrohNode`. Caller-owned so the
/// app (not the library) decides where on disk to keep state and which
/// DERP servers to prefer.
///
/// `Debug` is intentionally not derived: `identity.secret_key_bytes`
/// would otherwise round-trip through any `{:?}` log line. The custom
/// `Debug` impl below redacts the identity field while keeping the
/// rest visible.
#[derive(Clone, uniffi::Record)]
pub struct NodeConfig {
    /// 32-byte ed25519 secret key. Persistent across runs — same bytes
    /// → same NodeId. See [`Identity`].
    pub identity: Identity,
    /// Directory the blob store will use. Must exist and be writable.
    /// The store creates files under this directory; it does not
    /// manage the directory's lifecycle.
    pub blob_dir: String,
    /// Directory the doc store will use. Must exist and be writable.
    /// Separate from `blob_dir` so callers can put docs on faster
    /// storage (small entry logs) and blobs on bulk storage if they
    /// want — though pointing them at the same dir is fine.
    pub doc_dir: String,
    /// Custom DERP fallback list. iroh tries these in order during
    /// home-relay selection. Empty list = use N0's default DERPs (the
    /// `presets::N0` preset). Caller passes something like
    /// `["https://derp.keys.app", "https://use1-1.relay.iroh.network"]`
    /// when self-hosting a primary DERP with N0 fallback.
    pub relay_urls: Vec<String>,
}

impl std::fmt::Debug for NodeConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NodeConfig")
            .field("identity", &self.identity)
            .field("blob_dir", &self.blob_dir)
            .field("doc_dir", &self.doc_dir)
            .field("relay_urls", &self.relay_urls)
            .finish()
    }
}

/// The transport library's top-level handle. One per (device, app)
/// process; holds the endpoint, the three mounted protocols, the
/// persistent blob store, and every joined doc.
///
/// Async methods take `&self` — internal mutation goes through a
/// `Mutex` so callers can clone the `Arc` and dispatch from multiple
/// tasks without juggling `&mut`. The mutex is held briefly across the
/// HashMap mutation only, not across the long-running iroh calls.
/// The tag prefix shared by every own-head tag of `namespace`, so
/// [`IrohNode::drop_doc`] can delete them together.
fn own_head_tag_prefix(namespace: NamespaceId) -> Vec<u8> {
    let mut prefix = OWN_HEAD_TAG_PREFIX.to_vec();
    prefix.extend_from_slice(namespace.as_bytes());
    prefix.push(b'/');
    prefix
}

/// The blob tag that holds this node's latest save under `key` in
/// `namespace`. A save is tagged here before it is stored, replacing the
/// previous save's tag, so the content is held from the moment it is
/// written. The doc's own hold isn't enough on its own: iroh-blobs
/// takes the docs' list of hashes before it forgets which blobs were
/// written since the last sweep, so a save that lands between the two
/// would be in neither and be swept while the doc still names it. A
/// peer's content lost that way comes back from the peer; this node's
/// own save has nowhere to come back from.
fn own_head_tag(namespace: NamespaceId, key: &[u8]) -> Vec<u8> {
    let mut tag = own_head_tag_prefix(namespace);
    tag.extend_from_slice(key);
    tag
}

/// Undo what a failed join or resume of `doc` opened, so no handle
/// outlives the attempt: a leftover handle keeps the doc open in the
/// store until the node stops, and [`IrohNode::drop_doc`] can't delete
/// an open doc. `was_joined` says a joined entry already relies on the
/// doc syncing, in which case only the attempt's own handle is closed.
/// Best effort: the attempt's error is what the caller hears.
async fn release_failed_attempt(doc: &Doc, was_joined: bool) {
    if !was_joined && let Err(e) = doc.leave().await {
        tracing::warn!(doc = %doc.id().fmt_short(), error = ?e, "leaving a doc after a failed join");
    }
    if let Err(e) = doc.close().await {
        tracing::warn!(doc = %doc.id().fmt_short(), error = ?e, "closing a doc after a failed join");
    }
}

#[derive(uniffi::Object)]
pub struct IrohNode {
    endpoint: Endpoint,
    router: Router,
    blobs_store: FsStore,
    docs: Docs,
    /// The doc store `docs` writes to, to commit it ([`Self::commit_docs`]).
    doc_store: SyncHandle,
    /// `Mutex<HashMap<...>>` not `RwLock<...>` because the contention
    /// shape is "occasional writes from join/leave, never-hot reads"
    /// and Mutex generates substantially less code through uniffi.
    joined: Mutex<HashMap<NamespaceId, JoinedDoc>>,
    /// Pairing: the invite book, the open listener, and the handler behind
    /// the pairing ALPN (see [`crate::pairing`]).
    pairing: PairingHub,
    /// `OnceCell::get_or_init` elects the first caller to run the
    /// teardown future; every concurrent or subsequent caller awaits
    /// the same init future and returns only after the work has
    /// actually completed. Idempotent and race-free, which matters
    /// for iOS: the background hook may invoke shutdown from multiple
    /// code paths and every caller's `await` must observe the
    /// shutdown as truly finished before the OS suspends the process.
    /// Shared with the task that runs the teardown.
    shutdown_cell: Arc<tokio::sync::OnceCell<()>>,
}

/// A doc this node has joined, with the task that re-dials its peers
/// while it owes one a sync round (see [`watch_redial`]). The task lives
/// exactly as long as the entry: replacing or dropping the entry aborts
/// it, and [`IrohNode::shutdown`] aborts it before tearing the node down.
struct JoinedDoc {
    doc: Doc,
    redial: AbortOnDropHandle<()>,
    /// What the caller tells the re-dial task (see [`RedialCommand`]).
    commands: mpsc::UnboundedSender<RedialCommand>,
}

/// What a doc's re-dial task ([`watch_redial`]) is told by its node.
#[derive(Debug, PartialEq, Eq)]
enum RedialCommand {
    /// Stop re-dialling this peer ([`IrohNode::forget_peer`]).
    Forget(PublicKey),
    /// The network may have changed ([`IrohNode::network_change`]).
    NetworkChanged,
    /// A local write was in the store by this time
    /// ([`IrohNode::put_entry`]): dial the doc's peers for it.
    Wrote(SystemTime),
}

impl JoinedDoc {
    /// Start watching `doc` for owed rounds. Call it before the doc's
    /// first `start_sync`, so the watch sees every round's outcome —
    /// above all a resume's or a join's first rounds failing.
    async fn watch(doc: Doc) -> Result<Self> {
        let events = doc
            .subscribe()
            .await
            .context("subscribe for re-dial watch")
            .map_err(SyncError::from)?;
        let (commands, received) = mpsc::unbounded_channel();
        let redialled = doc.clone();
        let start_sync = move |owed| {
            let doc = redialled.clone();
            async move { doc.start_sync(owed).await }
        };
        let redial = AbortOnDropHandle::new(tokio::spawn(watch_redial(
            doc.id(),
            start_sync,
            events,
            received,
        )));
        Ok(Self {
            doc,
            redial,
            commands,
        })
    }

    /// Stop the doc's re-dial watch and wait for it to end, so no re-dial
    /// starts sync again behind whatever the caller does next. Returns the
    /// doc, whose handle is still open.
    async fn stop(self) -> Doc {
        let Self { doc, redial, .. } = self;
        redial.abort();
        // An aborted task ends with a cancellation error: expected.
        let _ = redial.await;
        doc
    }
}

/// Keep re-dialling a doc's peers while the doc owes any of them a sync
/// round, on the [`REDIAL_BACKOFF`] schedule. `start_sync` runs the doc's
/// own `start_sync` with the peers it is given.
///
/// iroh-docs dials a doc's peers only when told to (`start_sync`: a
/// join, a resume, and, by this task, a write). A round
/// that fails because the peer is unreachable is not retried, and the
/// gossip mesh has no neighbour to carry anything once the peer is back,
/// so a write made while the peer was away would wait for the next local
/// write or a restart. This task closes that gap without either peer
/// doing anything.
///
/// A peer is *owed* a round from the moment a round we dialled to it
/// fails until a round with it succeeds, in either direction. A failed
/// round the peer dialled leaves nothing owed: the peer keeps the debt,
/// and a remote cannot put itself on our dial list by failing a round.
/// A `NeighborUp` clears nothing on its own either: it only prompts
/// iroh-docs to run a round, whose outcome is what counts.
///
/// While any peer is owed, the doc re-runs `start_sync` with the owed
/// peers. Owed peers are named explicitly because iroh-docs persists a
/// peer only after a successful round, so a ticket peer unreachable at
/// join would otherwise not be dialled again in this run. `start_sync`
/// also re-joins the doc's persisted peers and runs a direct round with
/// each — cheap for a peer with nothing new, and the only dial iroh-docs
/// offers. A peer that never comes back (a retired device) costs one dial
/// every [`REDIAL_STEADY_INTERVAL`] while the node runs, until the caller
/// forgets it ([`IrohNode::forget_peer`]): a forgotten peer is never owed
/// a round, until a round with it succeeds. See [`RedialSet`].
///
/// A peer that is reached but answers that it isn't syncing the doc (it
/// left or dropped it, which it doesn't announce) is forgotten the same
/// way, with one log line, once it has answered so without a break for
/// [`NOT_HOSTED_GIVE_UP_AFTER`]. It
/// is reached again once it syncs the doc again, because a round with it
/// that succeeds un-forgets it, and such a round comes without this watch:
/// iroh-docs runs one with each new gossip neighbour in the doc, the
/// peer's resume of the doc runs one with each of its persisted peers, and
/// each local write and network change here runs one with each of this
/// doc's. iroh-docs persists only a doc's five most recent useful peers,
/// so in a larger doc the last two may miss it, leaving the gossip round.
///
/// Each delay runs from the latest failed round, not from the previous
/// re-dial: a dial to an absent peer can take tens of seconds to fail,
/// and iroh-docs drops a new dial to a peer while one is in flight, so a
/// clock started at the re-dial would spend the short steps on no-ops.
/// The re-dial also sets a timer of its own, so a re-dial that produces
/// no outcome at all is still followed by another. The schedule starts
/// over only once nothing is owed.
///
/// Driven by failed rounds, not by `NeighborDown`: an idle mesh closes
/// while both peers are up, and re-dialling on that would rebuild a mesh
/// that only closes again, for no delivery — a write already re-dials
/// on its own (see [`IrohNode::set_entry`]).
///
/// A local write ([`RedialCommand::Wrote`]) has the watch dial the doc's
/// persisted peers, so that it reaches them with no gossip neighbour to
/// carry it (the mesh not up yet, or one-sided). It dials at once unless a
/// round in the doc ended less than [`ROUND_SETTLE_DELAY`] ago. A peer that
/// hasn't noted the end of that round yet would refuse the dial, which
/// iroh-docs neither reports nor repeats, so the dial waits until no round
/// has ended for that long, [`ROUND_SETTLE_LATEST`] at most. Writes
/// made meanwhile share it.
///
/// A round that started before a local write may not carry it, and
/// iroh-docs drops the write's dial to a peer while a round with that peer
/// is running: it queues a second round only for a gossip sync report,
/// never for a direct dial. So the first round with a peer to succeed once
/// the latest write was stored has the watch dial that peer again, after
/// the same wait and together with every other peer waiting for one. Like
/// every `start_sync`, that dial also reaches the doc's persisted peers,
/// and a peer mid-round drops it. The new round with the peer starts after
/// the write, so it carries it. A round that ended before the write can't
/// have been running at its dial, so it starts no re-run.
///
/// The start time a round is reported with doesn't say it carried the
/// write. iroh-docs keeps one running round per peer, though two can
/// overlap: one we dialled goes on after one the peer dialled has finished
/// and cleared the record. The write's own dial then counts as the running
/// round, and if the older one finishes first it is reported with the newer
/// one's start. So a round that seems to have started after the write is run
/// again too, which costs one round that finds nothing new. If the peer,
/// still busy with the older round, refuses the write's dial first, neither
/// is reported and the write waits for the pair's next round.
///
/// The re-run happens once per peer per write, so a wall clock stepped
/// backwards costs at most one extra round, never a loop. The latest
/// write is the latest stamp seen, so after such a step a write stamped
/// earlier than it gets no re-run until the clock passes it again: it
/// waits for the next round, as before this repair. A failed round is
/// left to the owed schedule above. The watch reads its commands before
/// its events, so a write is always known before the outcome of a round
/// that could have missed it, and its events before it dials for a write,
/// so a round whose end has reached it is known before that dial. One that
/// ends as the dial is made isn't, nor is one that ends just before
/// [`ROUND_SETTLE_LATEST`] is up waited for, and a peer slow to note either
/// end can still refuse.
///
/// A network change ([`RedialCommand::NetworkChanged`]) dials at once,
/// owed peers or not, and starts the schedule over from that dial: the
/// paths the later steps were waiting out are gone, and a dial that beat
/// the endpoint's own recovery is retried after the first short step.
///
/// Ends when the doc's event stream does (the node shut down), or when
/// aborted; the in-flight re-dial is aborted with it.
async fn watch_redial<F>(
    doc_id: NamespaceId,
    start_sync: impl Fn(Vec<EndpointAddr>) -> F,
    mut events: impl Stream<Item = anyhow::Result<LiveEvent>> + Unpin,
    mut commands: mpsc::UnboundedReceiver<RedialCommand>,
) where
    F: Future<Output = anyhow::Result<()>> + Send + 'static,
{
    // Not awaited: the live actor awaits room in this task's event queue,
    // so waiting on its reply while not draining that queue could deadlock
    // both.
    let dial = |peers: &HashSet<PublicKey>| {
        let dial = start_sync(peers.iter().copied().map(EndpointAddr::new).collect());
        async move {
            if let Err(e) = dial.await {
                tracing::warn!(error = ?e, "re-dial of a doc's peers failed to start");
            }
        }
    };
    let mut peers = RedialSet::default();
    // Dials for writes, held only so that aborting this task aborts them
    // too. They are not the schedule's re-dial, so they neither replace it
    // nor are replaced by it.
    let mut write_dials = JoinSet::new();
    let mut for_writes = WriteDials::default();
    let dial_for_writes = |rerun: Option<HashSet<PublicKey>>, dials: &mut JoinSet<()>| {
        if let Some(rerun) = rerun {
            tracing::info!(doc = %doc_id.fmt_short(), rerun = rerun.len(), "dialling the doc's peers for a local write");
            dials.spawn(dial(&rerun));
        }
    };
    let mut attempt = 0;
    let mut next_redial: Option<tokio::time::Instant> = None;
    // Held only for its drop: aborting this task aborts the re-dial too.
    // Replacing it aborts the previous one, which by then has had at
    // least one backoff step to finish a single RPC.
    let mut _in_flight: Option<AbortOnDropHandle<()>> = None;
    loop {
        let due = |at: Option<tokio::time::Instant>| async move {
            match at {
                Some(at) => tokio::time::sleep_until(at).await,
                None => std::future::pending().await,
            }
        };
        while write_dials.try_join_next().is_some() {}
        tokio::select! {
            // Commands before events, and a write's dial after them: see
            // `watch_redial`. The schedule's timer comes before events too,
            // so a busy event stream can't hold back an owed peer's re-dial,
            // as does the cap on a write's wait.
            biased;
            Some(command) = commands.recv() => match command {
                RedialCommand::Forget(peer) => {
                    peers.forget(peer);
                    for_writes.forget(peer);
                }
                RedialCommand::NetworkChanged => {
                    tracing::info!(doc = %doc_id.fmt_short(), owed = peers.owed.len(), "re-dialling peers after a network change");
                    _in_flight = Some(AbortOnDropHandle::new(tokio::spawn(dial(&peers.owed))));
                    attempt = 0;
                    next_redial = Some(tokio::time::Instant::now() + redial_delay(attempt));
                }
                RedialCommand::Wrote(at) => {
                    peers.record_write(at);
                    for_writes.ask(tokio::time::Instant::now());
                }
            },
            () = due(next_redial) => {
                tracing::info!(
                    doc = %doc_id.fmt_short(),
                    owed = peers.owed.len(),
                    attempt,
                    "re-dialling peers owed a sync round"
                );
                _in_flight = Some(AbortOnDropHandle::new(tokio::spawn(dial(&peers.owed))));
                attempt += 1;
                next_redial = Some(tokio::time::Instant::now() + redial_delay(attempt));
            },
            () = due(for_writes.latest()) => dial_for_writes(for_writes.take(), &mut write_dials),
            event = events.next() => match event {
                Some(Ok(LiveEvent::SyncFinished(sync))) => {
                    let outcome = RoundOutcome::of(&sync.result);
                    let now = tokio::time::Instant::now();
                    match peers.record_round(sync.peer, &sync.origin, outcome, now) {
                        RoundEffect::Owed => {
                            next_redial = Some(tokio::time::Instant::now() + redial_delay(attempt));
                        }
                        RoundEffect::GaveUp => tracing::info!(
                            doc = %doc_id.fmt_short(),
                            peer = %sync.peer.fmt_short(),
                            "no longer re-dialling a peer that keeps answering it isn't syncing the doc"
                        ),
                        RoundEffect::NothingOwed => {}
                    }
                    let succeeded = outcome == RoundOutcome::Succeeded;
                    let rerun = succeeded && peers.may_have_missed_write(sync.peer, sync.finished);
                    for_writes.round_ended(now, rerun.then_some(sync.peer));
                }
                // Other events say nothing about whether a round got
                // through; a decode failure is one lost event on a stream
                // that carries on.
                Some(Ok(_) | Err(_)) => {}
                None => return,
            },
            () = due(for_writes.due()) => dial_for_writes(for_writes.take(), &mut write_dials),
        }
        if peers.owed.is_empty() {
            attempt = 0;
            next_redial = None;
        }
    }
}

/// When [`watch_redial`] is next to dial for a local write, if it is.
#[derive(Debug, Default)]
struct WriteDials {
    next: Option<WriteDial>,
    /// When the latest round in the doc ended, whoever it was with and
    /// however it went.
    last_round_end: Option<tokio::time::Instant>,
}

/// A dial to make for a local write. It reaches the doc's persisted peers
/// whoever else it names.
#[derive(Debug)]
struct WriteDial {
    /// Peers whose latest round may have missed the write.
    rerun: HashSet<PublicKey>,
    due: tokio::time::Instant,
    /// When it is made however many rounds have ended meanwhile.
    latest: tokio::time::Instant,
}

impl WriteDials {
    /// Ask for a dial: now, or once the peers have had time to note the end
    /// of the latest round. One already waiting will do.
    fn ask(&mut self, now: tokio::time::Instant) -> &mut WriteDial {
        let settled = self.last_round_end.map(|end| end + ROUND_SETTLE_DELAY);
        self.next.get_or_insert_with(|| WriteDial {
            rerun: HashSet::new(),
            due: settled.map_or(now, |settled| settled.max(now)),
            latest: now + ROUND_SETTLE_LATEST,
        })
    }

    /// Note that a round ended at `now`, and ask for one with `rerun` if it
    /// may have missed a write. Any round's end starts a waiting dial's wait
    /// over, since the dial reaches all of the doc's persisted peers.
    fn round_ended(&mut self, now: tokio::time::Instant, rerun: Option<PublicKey>) {
        self.last_round_end = Some(now);
        if let Some(peer) = rerun {
            self.ask(now).rerun.insert(peer);
        }
        if let Some(dial) = &mut self.next {
            dial.due = dial.latest.min(now + ROUND_SETTLE_DELAY);
        }
    }

    /// Don't name `peer` in the waiting dial.
    fn forget(&mut self, peer: PublicKey) {
        if let Some(dial) = &mut self.next {
            dial.rerun.remove(&peer);
        }
    }

    fn due(&self) -> Option<tokio::time::Instant> {
        self.next.as_ref().map(|dial| dial.due)
    }

    /// The latest the waiting dial may be made.
    fn latest(&self) -> Option<tokio::time::Instant> {
        self.next.as_ref().map(|dial| dial.latest)
    }

    /// Take the waiting dial, giving the peers it is to name.
    fn take(&mut self) -> Option<HashSet<PublicKey>> {
        self.next.take().map(|dial| dial.rerun)
    }
}

/// How a finished round went, as [`RedialSet`] counts it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RoundOutcome {
    Succeeded,
    /// The peer was reached and answered that it isn't syncing the doc:
    /// iroh-docs' `NotFound` abort, from a peer that left or dropped it,
    /// or hasn't resumed it yet.
    NotHosted,
    /// Any other failure, above all a peer that couldn't be reached.
    Failed,
}

impl RoundOutcome {
    /// Classify a round's result as iroh-docs reports it. A failure comes
    /// only as its message, so a refusal is recognised by comparing that
    /// with the message iroh-docs' own error gives, not a copy of it here.
    pub(crate) fn of<T>(result: &std::result::Result<T, String>) -> Self {
        match result {
            Ok(_) => Self::Succeeded,
            Err(reason)
                if *reason == ConnectError::RemoteAbort(AbortReason::NotFound).to_string() =>
            {
                Self::NotHosted
            }
            Err(_) => Self::Failed,
        }
    }
}

/// What a finished round did to its peer's place in a [`RedialSet`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RoundEffect {
    /// The peer is owed a round: schedule a re-dial.
    Owed,
    /// Nothing owed: the round succeeded, the peer dialled us, or the
    /// peer is forgotten.
    NothingOwed,
    /// The peer has now answered for [`NOT_HOSTED_GIVE_UP_AFTER`] that it
    /// isn't syncing the doc, and is forgotten.
    GaveUp,
}

/// Which of a doc's peers [`watch_redial`] owes a sync round, and which
/// it has stopped re-dialling.
#[derive(Debug, Default)]
struct RedialSet {
    /// Peers a round we dialled failed to reach, since the latest round
    /// with each that succeeded.
    owed: HashSet<PublicKey>,
    /// Peers the caller has forgotten ([`IrohNode::forget_peer`]), or that
    /// kept answering that they aren't syncing the doc, and no round has
    /// reached since.
    forgotten: HashSet<PublicKey>,
    /// For each peer, when it first answered a round we dialled that it
    /// isn't syncing the doc, since a round with it last succeeded.
    refusing_since: HashMap<PublicKey, tokio::time::Instant>,
    /// When the latest local write was in the store.
    latest_write: Option<SystemTime>,
    /// For each peer, the latest write a round with it was re-run for.
    rerun_for: HashMap<PublicKey, SystemTime>,
}

impl RedialSet {
    /// Account for one finished round with `peer`, and say what it did to
    /// the peer's debt.
    ///
    /// A round that succeeds in either direction settles the peer's debt
    /// and also un-forgets it: a peer that syncs again is live and in the
    /// doc, so a later failure with it is worth re-dialling.
    ///
    /// A failed round we dialled owes the peer a round, unless it is
    /// forgotten. If the peer answered, at `now`, that it isn't syncing the
    /// doc, and it first answered so [`NOT_HOSTED_GIVE_UP_AFTER`] or more
    /// before, with no round with it succeeding since, it is forgotten
    /// instead, as by [`IrohNode::forget_peer`]. A failure to reach it
    /// stops that clock, so only a continuous stretch of refusals counts:
    /// a peer back from days away that refuses once while it resumes isn't
    /// given up on.
    fn record_round(
        &mut self,
        peer: PublicKey,
        origin: &Origin,
        outcome: RoundOutcome,
        now: tokio::time::Instant,
    ) -> RoundEffect {
        if outcome == RoundOutcome::Succeeded {
            self.owed.remove(&peer);
            self.forgotten.remove(&peer);
            self.refusing_since.remove(&peer);
            return RoundEffect::NothingOwed;
        }
        if matches!(origin, Origin::Accept) || self.forgotten.contains(&peer) {
            return RoundEffect::NothingOwed;
        }
        if outcome == RoundOutcome::Failed {
            self.refusing_since.remove(&peer);
        }
        if outcome == RoundOutcome::NotHosted {
            let since = *self.refusing_since.entry(peer).or_insert(now);
            if now.duration_since(since) >= NOT_HOSTED_GIVE_UP_AFTER {
                self.forget(peer);
                return RoundEffect::GaveUp;
            }
        }
        self.owed.insert(peer);
        RoundEffect::Owed
    }

    /// Stop owing `peer` a round, and leave it un-owed by later failed
    /// rounds until one with it succeeds.
    fn forget(&mut self, peer: PublicKey) {
        self.owed.remove(&peer);
        self.rerun_for.remove(&peer);
        self.refusing_since.remove(&peer);
        self.forgotten.insert(peer);
    }

    /// Note a local write that was in the store by `at`.
    fn record_write(&mut self, at: SystemTime) {
        self.latest_write = Some(self.latest_write.map_or(at, |latest| latest.max(at)));
    }

    /// Account for a successful round with `peer` that ended at
    /// `finished`. Returns whether it may have missed the latest local
    /// write and should be run again with the peer: it ended after that
    /// write was stored, and no round with the peer was re-run for it yet.
    /// When the round is said to have started doesn't come into it, since
    /// that can be another round's start (see [`watch_redial`]). A round
    /// that ended before the write can't have been running at its dial,
    /// so it doesn't use up the re-run that a round running at the time may
    /// need.
    fn may_have_missed_write(&mut self, peer: PublicKey, finished: SystemTime) -> bool {
        let Some(write) = self.latest_write else {
            return false;
        };
        if finished < write || self.rerun_for.get(&peer) == Some(&write) {
            return false;
        }
        self.rerun_for.insert(peer, write);
        true
    }
}

/// The builder every node's endpoint starts from: N0's relays, publishing,
/// and lookup both by plain DNS and by pkarr over HTTPS.
///
/// Both lookups matter. Plain DNS goes through the system resolver, and a
/// resolver that caches a negative answer for a peer's record — some home
/// routers keep NXDOMAIN for up to an hour, ignoring the zone's zero
/// negative TTL — leaves every NodeId-only dial to that peer failing with
/// no addressing information, while the peer that's still up has nothing
/// owed and never dials back. n0's pkarr relay over HTTPS (the same server
/// our record is published to) reaches the current record without any
/// intermediate cache. iroh runs both lookups and merges what they find;
/// N0 has brought both since iroh 1.x stable, and
/// `endpoint_resolves_peers_over_https_as_well_as_dns` keeps it so.
fn endpoint_builder(secret: SecretKey) -> iroh::endpoint::Builder {
    Endpoint::builder(presets::N0)
        .secret_key(secret)
        .transport_config(transport_config())
}

/// The QUIC transport settings every node's endpoint binds with: iroh's
/// defaults, but with UDP segmentation offload (GSO) off.
///
/// With GSO on, a send of more than one packet goes to the kernel as one
/// batch for the NIC to split. Some paths silently lose those batches while
/// single packets pass, as observed on virtualised NICs: a frame of two
/// packets or more never arrives, while keep-alives keep the direct path
/// looking healthy, so QUIC neither detects a black hole nor falls back to
/// the relay. Upstream: iroh #4647 (a direct path dies under upload with GSO
/// on; turning it off fixes it), #4681 (a virtual NIC silently drops GSO
/// batches) and #4555, fixed by #4645, which stops GSO only once a send
/// fails with an error, so not when batches vanish silently.
///
/// The cost is a little more CPU per packet on bulk sends; ours are tens of
/// kilobytes. Apple platforms already send without GSO, so this changes
/// only the others.
fn transport_config() -> iroh::endpoint::QuicTransportConfig {
    iroh::endpoint::QuicTransportConfig::builder()
        .enable_segmentation_offload(false)
        .build()
}

/// Short display forms of a doc's persisted peer ids, for logging.
fn short_peer_ids(peers: &[PeerIdBytes]) -> Vec<String> {
    peers
        .iter()
        .map(|bytes| match PublicKey::from_bytes(bytes) {
            Ok(key) => key.fmt_short().to_string(),
            Err(e) => format!("undecodable peer id ({e})"),
        })
        .collect()
}

/// One entry in a joined doc. Cheap: served from the local entry-log
/// replica, no network. Callers use this to apply receiver-side size
/// policy before deciding which blobs to actually fetch.
///
/// A doc holds one entry per key *and author*, and any holder of the
/// doc's write capability may write any key under its own author. So a
/// key says nothing about who wrote the entry, and one key can list more
/// than once: identify a writer by `author`, and this node's own entries
/// by [`IrohNode::author_id`].
#[derive(Debug, Clone, uniffi::Record)]
pub struct EntryInfo {
    pub key: Vec<u8>,
    /// Hex `AuthorId` of the key that signed the entry.
    pub author: String,
    /// When the author stamped the entry, in microseconds since the Unix
    /// epoch. It is the author's own clock, so it isn't evidence of when
    /// the write happened.
    pub timestamp_micros: u64,
    pub hash_hex: String,
    pub size_bytes: u64,
}

#[uniffi::export(async_runtime = "tokio")]
impl IrohNode {
    /// Bind a fresh endpoint with the given identity, persistent
    /// stores, and DERP list. Waits for home-relay registration before
    /// returning, so a successful return means the node is ready to
    /// receive connections.
    #[uniffi::constructor]
    pub async fn bind(config: NodeConfig) -> Result<Arc<Self>> {
        Self::bind_on(config, BLOB_GC_INTERVAL, Network::Public).await
    }

    /// Join a doc described by `ticket` with the given download policy.
    /// Waits for a first sync round to succeed, so the entry log is
    /// actually populated before returning, and fails if none has within
    /// 45 seconds: a failed round, such as a dial of a ticket peer that is
    /// offline, doesn't count, and that peer is dialled once more in the
    /// time. A failed join of a doc it imported leaves no
    /// trace: the doc is dropped, capability and all, so trying the ticket
    /// again starts afresh; a doc already in the store stays. A ticket
    /// naming only this node, for a doc it holds, has no peer to wait for:
    /// the join returns once the doc syncs, as [`Self::open_existing_doc`]
    /// does. Returns the doc's namespace
    /// id as a hex string — callers use this to refer back to the doc
    /// on subsequent `list_entries` / `fetch_blob` / `subscribe` calls.
    ///
    /// The namespace is imported without syncing, and the policy and
    /// the event subscriptions are in place before the first round is
    /// started: no content is fetched under iroh-docs' default "download
    /// everything" policy, and no round finishes unobserved.
    pub async fn join_doc(&self, ticket: String, policy: DownloadPolicy) -> Result<String> {
        self.join_doc_within(ticket, policy, FIRST_ROUND_DEADLINE)
            .await
    }

    /// Hex `AuthorId` this node signs its entries with ([`Self::set_entry`]).
    /// It is kept in the doc store, so it survives a restart, but it isn't
    /// derived from the [`Identity`]: a node bound on a new `doc_dir` has a
    /// new author, and its earlier entries sync back as another's.
    pub async fn author_id(&self) -> Result<String> {
        Ok(self.default_author().await?.to_string())
    }

    /// Makes a new author this node's default, from which a node bound on
    /// this `doc_dir` signs with it, and deletes every other author it
    /// holds, so none it replaced can sign again. Asked again after a
    /// failure, it still deletes the ones an earlier call left.
    pub async fn replace_author(&self) -> Result<()> {
        let api = self.docs.api();
        let new = api
            .author_create()
            .await
            .context("creating an author")
            .map_err(SyncError::from)?;
        // The default-author file is written at once: the author it names
        // must already be in the store, or the node can't start.
        self.commit_docs().await?;
        api.author_set_default(new)
            .await
            .context("setting the default author")
            .map_err(SyncError::from)?;
        let replaced = self.held_authors().await?.into_iter().filter(|a| *a != new);
        for author in replaced {
            api.author_delete(author)
                .await
                .context("deleting a replaced author")
                .map_err(SyncError::from)?;
        }
        self.commit_docs().await
    }

    /// List every entry visible in the named doc, deleted ones excepted.
    /// Reads from the local entry-log replica only — never touches the
    /// network.
    pub async fn list_entries(&self, doc_id: String) -> Result<Vec<EntryInfo>> {
        use iroh_docs::store::Query;
        let doc = self.get_doc(&doc_id).await?;
        let stream = doc
            .get_many(Query::all().build())
            .await
            .context("get_many")
            .map_err(SyncError::from)?;
        tokio::pin!(stream);
        let mut out = Vec::new();
        while let Some(entry) = stream.next().await {
            let entry = entry
                .context("entry stream item")
                .map_err(SyncError::from)?;
            out.push(EntryInfo {
                key: entry.key().to_vec(),
                author: entry.author().to_string(),
                timestamp_micros: entry.timestamp(),
                hash_hex: entry.content_hash().to_string(),
                size_bytes: entry.content_len(),
            });
        }
        Ok(out)
    }

    /// Ensure a blob's content is downloaded locally, then return its
    /// bytes, waiting at most `FETCH_BLOB_DEADLINE` (60s) for the
    /// content to land. This is the fixed-deadline convenience form of
    /// [`Self::fetch_blob_with_deadline`]; see that method for the full
    /// semantics of `max_size_bytes`, the wait model, and the failure
    /// modes. A caller that needs a different bound — a longer wait for
    /// a large attachment on a slow link, or a shorter one to fail fast
    /// — calls [`Self::fetch_blob_with_deadline`] directly.
    pub async fn fetch_blob(
        &self,
        doc_id: String,
        hash_hex: String,
        max_size_bytes: u64,
    ) -> Result<Vec<u8>> {
        self.fetch_blob_with_deadline(doc_id, hash_hex, max_size_bytes, FETCH_BLOB_DEADLINE)
            .await
    }

    /// Fetch content the caller has checked for itself, whatever the doc's
    /// [`DownloadPolicy`], and return its bytes, waiting at most
    /// `FETCH_BLOB_DEADLINE` (60s).
    ///
    /// This is how a doc joined with nothing downloaded by default is read:
    /// the caller lists the entries, decides from what it trusts (who wrote
    /// an entry, a signed record naming this hash and its size) that the
    /// content is wanted, and asks for exactly that hash. The request goes
    /// to the doc's peers at once, since the doc engine may never fetch it.
    ///
    /// The reach is still bounded by the doc: only a hash named by one of
    /// its entries whose recorded size is within `max_size_bytes` is
    /// requested, so a caller can't be made to fetch arbitrary content, and
    /// an entry recording a size over the cap is never requested. The cap
    /// always applies to what is read into memory: the fetch fails as soon
    /// as the blob's validated size is known to exceed it, and its own
    /// transfer is aborted when the call returns. It doesn't bound disk: an
    /// entry can record a small size for a large blob, and as
    /// [`Self::fetch_blob_with_deadline`] describes, the validated size can
    /// be known only once much of it has landed, so up to the deadline's
    /// worth of transfer can reach disk first. Ask only for a hash whose
    /// writer the caller trusts to have recorded its size honestly.
    pub async fn fetch_checked_blob(
        &self,
        doc_id: String,
        hash_hex: String,
        max_size_bytes: u64,
    ) -> Result<Vec<u8>> {
        Ok(self
            .fetch_blob_within(
                doc_id,
                hash_hex,
                FETCH_BLOB_DEADLINE,
                FetchReach::Checked { max_size_bytes },
            )
            .await?)
    }
}

/// Which of a doc's entries let a fetch ask the doc's peers for a hash, and
/// what bounds the fetch.
#[derive(Debug, Clone)]
pub(crate) enum FetchReach {
    /// An entry the doc's [`DownloadPolicy`] admits: content the doc engine
    /// would have fetched itself. `max_size_bytes` of `0` means no cap (the
    /// [`IrohNode::fetch_blob`] contract).
    Policy { max_size_bytes: u64 },
    /// An entry whose recorded size is within `max_size_bytes`, whatever the
    /// policy: content the caller checked itself. The cap always applies.
    Checked { max_size_bytes: u64 },
    /// The newest entry under `key` by `author`, if its recorded size is
    /// within `max_size_bytes`, whatever the policy: content the caller
    /// checked itself, looked up without reading the rest of the doc.
    /// `writer`, the node the caller knows the author writes from, is asked
    /// before the doc's peers: the doc keeps only the few it last synced
    /// with, so others can crowd it out.
    Named {
        author: AuthorId,
        key: Vec<u8>,
        max_size_bytes: u64,
        writer: Option<PublicKey>,
    },
}

/// Why a fetch failed, for callers that act on the reason. Each carries
/// the message the exported fetches return.
#[derive(Debug)]
pub(crate) enum FetchFailure {
    /// The content is known to be over the fetch's cap.
    OverCap(SyncError),
    /// The content didn't land before the deadline.
    NotArrived(SyncError),
    Failed(SyncError),
}

impl From<SyncError> for FetchFailure {
    fn from(e: SyncError) -> Self {
        Self::Failed(e)
    }
}

impl From<FetchFailure> for SyncError {
    fn from(f: FetchFailure) -> Self {
        match f {
            FetchFailure::OverCap(e) | FetchFailure::NotArrived(e) | FetchFailure::Failed(e) => e,
        }
    }
}

/// Why a join failed, for callers that act on the reason.
#[derive(Debug)]
pub(crate) enum JoinFailure {
    /// No sync round succeeded before the deadline: no peer was reached, or
    /// none reached holds the doc.
    Unanswered(SyncError),
    Failed(SyncError),
}

impl From<SyncError> for JoinFailure {
    fn from(e: SyncError) -> Self {
        Self::Failed(e)
    }
}

impl From<JoinFailure> for SyncError {
    fn from(f: JoinFailure) -> Self {
        match f {
            JoinFailure::Unanswered(e) | JoinFailure::Failed(e) => e,
        }
    }
}

/// Why a write failed, for callers that act on the reason.
#[derive(Debug)]
pub(crate) enum PutFailure {
    /// A newer entry under this node's author and the key is in the store,
    /// so the doc refused the write.
    NewerEntryExists(SyncError),
    Failed(SyncError),
}

impl From<SyncError> for PutFailure {
    fn from(e: SyncError) -> Self {
        Self::Failed(e)
    }
}

impl From<PutFailure> for SyncError {
    fn from(f: PutFailure) -> Self {
        match f {
            PutFailure::NewerEntryExists(e) | PutFailure::Failed(e) => e,
        }
    }
}

/// Why a bind failed, for callers that act on the reason.
#[derive(Debug)]
pub(crate) enum BindFailure {
    /// The home relay didn't answer in time: the network is out of reach.
    RelayUnreachable(SyncError),
    Failed(SyncError),
}

impl From<SyncError> for BindFailure {
    fn from(e: SyncError) -> Self {
        Self::Failed(e)
    }
}

impl From<BindFailure> for SyncError {
    fn from(f: BindFailure) -> Self {
        match f {
            BindFailure::RelayUnreachable(e) | BindFailure::Failed(e) => e,
        }
    }
}

/// A node nobody has taken charge of yet. Dropped before it is claimed, it
/// shuts the node down, which dropping the node alone doesn't do.
pub(crate) struct UnclaimedNode {
    node: Option<Arc<IrohNode>>,
    runtime: tokio::runtime::Handle,
}

impl UnclaimedNode {
    fn new(node: Arc<IrohNode>) -> Self {
        Self {
            node: Some(node),
            runtime: tokio::runtime::Handle::current(),
        }
    }

    pub(crate) fn claim(mut self) -> Arc<IrohNode> {
        self.node.take().expect("only claiming takes the node")
    }
}

impl std::ops::Deref for UnclaimedNode {
    type Target = IrohNode;

    fn deref(&self) -> &IrohNode {
        self.node.as_ref().expect("only claiming takes the node")
    }
}

impl Drop for UnclaimedNode {
    fn drop(&mut self) {
        if let Some(node) = self.node.take() {
            self.runtime.spawn(async move { node.shutdown().await });
        }
    }
}

/// Where a node keeps its stores, and the relays it prefers.
pub(crate) struct NodeDirs {
    pub(crate) blob_dir: PathBuf,
    pub(crate) doc_dir: PathBuf,
    pub(crate) relay_urls: Vec<String>,
}

impl FetchReach {
    /// The most this fetch will read, if anything bounds it.
    fn cap(&self) -> Option<u64> {
        match *self {
            Self::Policy { max_size_bytes: 0 } => None,
            Self::Policy { max_size_bytes }
            | Self::Checked { max_size_bytes }
            | Self::Named { max_size_bytes, .. } => Some(max_size_bytes),
        }
    }
}

// Deliberately not `#[uniffi::export]`: the `Duration` deadline is a
// native-Rust escape hatch for embedders that need a non-default wait
// bound. Keeping it off the uniffi surface holds the generated
// Swift/xcframework bindings — a separate FFI surface regenerated
// out-of-band with no CI — byte-stable, so `fetch_blob` above stays the
// exported 60s-default entry point. Promoting the deadline across the
// seam is a deliberate follow-up: add `#[uniffi::export]` here and
// regenerate the bindings with a Swift-harness test that proves it.
impl IrohNode {
    /// Ensure a blob's content is downloaded locally, then return its
    /// bytes. Blob discovery rides through the joined doc's swarm —
    /// the caller must have joined a doc that references this hash.
    /// `doc_id` selects which doc's peers to ask.
    ///
    /// `max_size_bytes` bounds what this call will read into **memory**:
    /// the fetch is rejected as soon as the store has validated a size
    /// over the cap, and again on completion, so a publisher that
    /// announces a tiny blob and ships a huge one cannot OOM the
    /// receiver. It does **not** bound what reaches **disk**: the doc
    /// engine's transfer runs on regardless, so an over-cap blob still
    /// lands and is merely refused here. Only [`DownloadPolicy`] governs
    /// what is pulled down in the first place — including the transfer
    /// this call may request itself (see below), which is aborted when the
    /// call returns. Pass `0` for "no cap" only when the caller has already
    /// inspected the `EntryInfo.size_bytes` from `list_entries` and made
    /// a policy decision.
    ///
    /// Waits at most `deadline` for the content to land, then fails with
    /// a "did not complete within …" error. The deadline is a per-call
    /// property so an embedder can widen it for a large attachment on a
    /// slow link, or narrow it to fail fast, without a node-global
    /// setting; [`Self::fetch_blob`] is the 60s-default convenience form.
    /// The joined doc's live engine normally queues the download under the
    /// doc's [`DownloadPolicy`], and this call waits for the result. A
    /// download the engine lost — one that failed, or content its author
    /// didn't yet have when the entry synced — is never retried by it, so
    /// once the blob is still incomplete after
    /// `MISSING_BLOB_REQUEST_INTERVAL`, this call requests it from the
    /// doc's peers itself, again at that interval while it stays
    /// incomplete. Only content the policy admits is requested (see
    /// `request_missing_blob`); excluded content never arrives, and its
    /// wait times out.
    ///
    /// `FETCH_BLOB_STATUS_BACKSTOP` bounds the wait between status
    /// re-reads independently of `deadline`: the blob store, not the doc
    /// event stream, is the authority on completion (see that constant),
    /// so a completion that reaches this doc with no event still surfaces
    /// within a backstop tick rather than idling to the deadline.
    pub async fn fetch_blob_with_deadline(
        &self,
        doc_id: String,
        hash_hex: String,
        max_size_bytes: u64,
        deadline: std::time::Duration,
    ) -> Result<Vec<u8>> {
        Ok(self
            .fetch_blob_within(
                doc_id,
                hash_hex,
                deadline,
                FetchReach::Policy { max_size_bytes },
            )
            .await?)
    }

    /// Waits until `peer`'s blob store holds the whole of `hash`, asking
    /// the peer itself: an `observe` request over the blobs protocol. The
    /// first answer says which parts of the blob the peer's store has
    /// verified, and each later one what changed since; folded together
    /// they say what it holds now. Resolves once that is the whole blob. An error says the peer couldn't be dialled or stopped
    /// answering first; nothing bounds the wait otherwise, so the caller
    /// does.
    ///
    /// Nothing about the peer is trusted beyond its answer: it says what it
    /// holds, as a holding does.
    pub(crate) async fn held_by(&self, peer: PublicKey, hash: iroh_blobs::Hash) -> Result<()> {
        let connection = self
            .endpoint
            .connect(peer, BLOBS_ALPN)
            .await
            .context("dialling a peer's blob store")
            .map_err(SyncError::from)?;
        let mut answers = std::pin::pin!(
            self.blobs_store
                .remote()
                .observe(connection, iroh_blobs::protocol::ObserveRequest::new(hash))
        );
        let mut held = iroh_blobs::api::proto::Bitfield::empty();
        while let Some(answer) = answers.next().await {
            let change = answer
                .context("reading a peer's blob store")
                .map_err(SyncError::from)?;
            held.update(&change);
            if held.is_complete() {
                return Ok(());
            }
        }
        Err(SyncError::Generic(
            "the peer's blob store stopped answering".to_owned(),
        ))
    }

    /// The content `hash` if this node's store has all of it, within
    /// `max_size_bytes`. Asks no peer.
    pub(crate) async fn held_blob(
        &self,
        hash: iroh_blobs::Hash,
        max_size_bytes: u64,
    ) -> Result<Option<Vec<u8>>> {
        use iroh_blobs::api::blobs::BlobStatus;

        let status = self.blobs_store.status(hash).await;
        match status.context("blob status").map_err(SyncError::from)? {
            BlobStatus::Complete { size } if size <= max_size_bytes => {}
            _ => return Ok(None),
        }
        let bytes = self.blobs_store.get_bytes(hash).await;
        let bytes = bytes.context("read held blob").map_err(SyncError::from)?;
        Ok(Some(bytes.to_vec()))
    }

    /// Whether this node's store holds any of content `hash`, whole or in
    /// part. Asks no peer.
    pub(crate) async fn landed_any_blob(&self, hash: iroh_blobs::Hash) -> Result<bool> {
        use iroh_blobs::api::blobs::BlobStatus;

        let status = self.blobs_store.status(hash).await;
        let status = status.context("blob status").map_err(SyncError::from)?;
        Ok(!matches!(status, BlobStatus::NotFound))
    }

    /// The fetch behind [`Self::fetch_blob_with_deadline`] and
    /// [`Self::fetch_checked_blob`]; `reach` says which entries may name the
    /// hash for a request to go to the doc's peers, and what caps it.
    pub(crate) async fn fetch_blob_within(
        &self,
        doc_id: String,
        hash_hex: String,
        deadline: std::time::Duration,
        reach: FetchReach,
    ) -> std::result::Result<Vec<u8>, FetchFailure> {
        use iroh_blobs::api::blobs::BlobStatus;

        // Doc id is required so we can fail fast on "you forgot to
        // join" rather than silently waiting out the deadline for
        // content that nobody is offering.
        let doc = self.get_doc(&doc_id).await?;

        let hash: iroh_blobs::Hash = hash_hex
            .parse()
            .context("parse blob hash")
            .map_err(SyncError::from)?;

        // Subscribe BEFORE the first status read, so the two together
        // cover every ordering: the subscription catches a completion
        // that happens from here on, and the status read catches one
        // that already happened. Checking first and subscribing second
        // would drop a blob completing in the gap into a full-deadline
        // wait for an event that had already fired.
        //
        // Events are only ever "go and look again" wake-ups — `status`
        // stays the authority. See `FETCH_BLOB_STATUS_BACKSTOP` for the
        // completions that reach this doc with no event at all; trusting
        // the event as the sole signal would strand those until the
        // deadline.
        let mut events = doc
            .subscribe()
            .await
            .context("subscribe doc events")
            .map_err(SyncError::from)?;

        // Hold the content for the length of the call: once a newer
        // entry replaces the one naming it, a sweep could otherwise
        // delete it between the status check and the read.
        let _hold = self
            .blobs_store
            .tags()
            .temp_tag(hash)
            .await
            .context("hold blob")
            .map_err(SyncError::from)?;
        let deadline_at = tokio::time::Instant::now() + deadline;
        // The blob as errors name it: they are logged, and a full hash is
        // enough to ask a peer for the content.
        let blob = hash.fmt_short();
        // A transfer this call requested itself; dropping it (whichever way
        // the call returns) aborts it. Under the policy the first request
        // waits an interval, so a download the engine has only just queued
        // isn't duplicated; content the caller checked is requested at once,
        // since the engine may never fetch it.
        let mut requested: Option<AbortOnDropHandle<()>> = None;
        let mut next_request_at = match &reach {
            FetchReach::Policy { .. } => {
                tokio::time::Instant::now() + MISSING_BLOB_REQUEST_INTERVAL
            }
            FetchReach::Checked { .. } | FetchReach::Named { .. } => tokio::time::Instant::now(),
        };
        let cap = reach.cap();
        loop {
            let status = self
                .blobs_store
                .status(hash)
                .await
                .context("blob status")
                .map_err(SyncError::from)?;
            let incomplete = !matches!(status, BlobStatus::Complete { .. });
            let request_live = requested.as_ref().is_some_and(|r| !r.is_finished());
            if incomplete && !request_live && tokio::time::Instant::now() >= next_request_at {
                next_request_at = tokio::time::Instant::now() + MISSING_BLOB_REQUEST_INTERVAL;
                requested = self.request_missing_blob(&doc, hash, reach.clone()).await;
            }
            // Reject as soon as the true size is known, without reading
            // the blob into memory. A partial entry carries a size only
            // once its last chunk has landed and bao-tree has validated
            // it — so this is "the size is now known and it's too big",
            // not a running byte count, and on a sequential download it
            // fires late rather than progressively. It is still worth
            // having: the size it reports is bao-tree-committed, so a
            // publisher cannot understate it without failing
            // verification.
            match (&status, cap) {
                (
                    BlobStatus::Partial {
                        size: Some(validated_size),
                    },
                    Some(max_size_bytes),
                ) if *validated_size > max_size_bytes => {
                    return Err(FetchFailure::OverCap(SyncError::Generic(format!(
                        "blob {blob} has validated size {validated_size} bytes, exceeds max_size_bytes {max_size_bytes}"
                    ))));
                }
                (BlobStatus::Complete { size }, cap) => {
                    if let Some(max_size_bytes) = cap
                        && *size > max_size_bytes
                    {
                        return Err(FetchFailure::OverCap(SyncError::Generic(format!(
                            "blob {blob} completed at {size} bytes, exceeds max_size_bytes {max_size_bytes}"
                        ))));
                    }
                    break;
                }
                _ => {}
            }
            if tokio::time::Instant::now() >= deadline_at {
                return Err(FetchFailure::NotArrived(SyncError::Generic(format!(
                    "blob {blob} did not complete within {deadline:?} (status={status:?})"
                ))));
            }

            // Wait for the doc to tell us something changed, rather
            // than spinning on `status`. Any event is a re-check
            // trigger; the backstop bounds the wait when no event is
            // coming, and the deadline caps the whole loop.
            let wake_by =
                (tokio::time::Instant::now() + FETCH_BLOB_STATUS_BACKSTOP).min(deadline_at);
            match tokio::time::timeout_at(wake_by, events.next()).await {
                // An event landed, the backstop/deadline elapsed, or a
                // single event failed to decode — all just mean "go and
                // re-read status". A decode failure is not ours to
                // escalate: iroh-docs keeps the subscription running
                // past it, and `status` is what actually answers the
                // question, so failing the fetch here would abandon a
                // blob that may already be complete on disk.
                Ok(Some(_)) | Err(_) => {}
                // The doc's event stream is gone (the doc was dropped,
                // or the node shut down), so nothing will queue this
                // download now. Fail rather than idle to the deadline.
                Ok(None) => {
                    return Err(FetchFailure::Failed(SyncError::Generic(format!(
                        "doc {} event stream ended while waiting for blob {blob}",
                        doc.id().fmt_short()
                    ))));
                }
            }

            // Coalesce whatever else is already queued. Each event
            // would otherwise cost a redundant `status` round-trip, and
            // the doc hands each subscriber a bounded queue whose
            // sender the live actor *awaits* — so draining one event
            // per round-trip lets a busy sync back that actor up
            // against us. Nothing is lost: `status` is re-read below
            // regardless of how many events we collapse here.
            //
            // Terminates because the subscription is backed by an
            // in-process channel: it yields buffered items, then
            // `Pending` (drain stops) or a clean `None` (stream ended).
            // A transport that surfaced a *persistent* per-item error
            // as `Ready(Some(Err))` would spin here — not reachable
            // while the docs engine is in-process, but the assumption
            // to revisit if a remote docs client is ever introduced.
            while events.next().now_or_never().flatten().is_some() {}
        }

        // Stop subscribing before the read below. The doc hands each
        // subscriber a bounded queue and the live actor *awaits* on a
        // full one, so a subscriber that stops draining stalls the
        // actor for every namespace it serves — and `get_bytes` on a
        // large blob is exactly when we'd stop draining longest.
        // Dropping the receiver retires us from the actor's list.
        drop(events);

        let bytes = self
            .blobs_store
            .get_bytes(hash)
            .await
            .context("read complete blob")
            .map_err(SyncError::from)?;
        Ok(bytes.to_vec())
    }

    /// Request `hash` from `doc`'s peers: the recovery for a blob the doc
    /// engine lost. iroh-docs queues a doc's content downloads itself, but
    /// one that fails — or content its author didn't yet have when the
    /// entry synced — only lands in the engine's in-memory "missing" set:
    /// nothing retries it, and a restart forgets it.
    ///
    /// Under [`FetchReach::Policy`] only a hash named by an entry the doc's
    /// [`DownloadPolicy`] admits is requested, i.e. content the engine would
    /// have pulled down itself, so this adds no reach beyond the policy's.
    /// Under [`FetchReach::Checked`] it is also how content the caller
    /// checked is fetched at all: a hash named by an entry within the cap.
    ///
    /// Best effort: returns the transfer (aborted when dropped), or `None`
    /// when there is nothing to request or the lookup failed — the caller
    /// keeps waiting either way, as it did before this recovery existed.
    async fn request_missing_blob(
        &self,
        doc: &Doc,
        hash: iroh_blobs::Hash,
        reach: FetchReach,
    ) -> Option<AbortOnDropHandle<()>> {
        match self.admitted_providers(doc, hash, reach).await {
            Ok(providers) if !providers.is_empty() => {
                tracing::debug!(
                    doc = %doc.id().fmt_short(),
                    hash = %hash.fmt_short(),
                    peers = providers.len(),
                    "requesting a missing blob from the doc's peers"
                );
                let downloader = self.blobs_store.downloader(&self.endpoint);
                Some(AbortOnDropHandle::new(tokio::spawn(download_from_any(
                    downloader, hash, providers,
                ))))
            }
            Ok(_) => None,
            Err(e) => {
                tracing::warn!(error = ?e, "could not look up peers for a missing blob");
                None
            }
        }
    }

    /// The doc's sync peers to ask for `hash` — empty unless an entry in
    /// the doc names `hash` and `reach` admits that entry.
    async fn admitted_providers(
        &self,
        doc: &Doc,
        hash: iroh_blobs::Hash,
        reach: FetchReach,
    ) -> Result<Vec<PublicKey>> {
        use iroh_docs::store::Query;

        // What an entry naming `hash` must satisfy for it to be requested.
        enum Admits {
            Policy(iroh_docs::store::DownloadPolicy),
            WithinCap(u64),
        }
        let admits = match reach {
            FetchReach::Policy { .. } => Admits::Policy(
                doc.get_download_policy()
                    .await
                    .context("download policy")
                    .map_err(SyncError::from)?,
            ),
            FetchReach::Checked { max_size_bytes } => Admits::WithinCap(max_size_bytes),
            // One entry to look at, not the whole doc.
            FetchReach::Named {
                author,
                key,
                max_size_bytes,
                writer,
            } => {
                let named = doc
                    .get_exact(author, &key, false)
                    .await
                    .context("get_exact")
                    .map_err(SyncError::from)?
                    .is_some_and(|e| e.content_hash() == hash && e.content_len() <= max_size_bytes);
                if !named {
                    return Ok(Vec::new());
                }
                let mut providers = self.sync_peers(doc).await?;
                if let Some(writer) = writer.filter(|writer| *writer != self.endpoint.id()) {
                    providers.retain(|peer| *peer != writer);
                    providers.insert(0, writer);
                }
                return Ok(providers);
            }
        };
        let entries = doc
            .get_many(Query::all().build())
            .await
            .context("get_many")
            .map_err(SyncError::from)?;
        tokio::pin!(entries);
        let mut admitted = false;
        while let Some(entry) = entries.next().await {
            let entry = entry
                .context("entry stream item")
                .map_err(SyncError::from)?;
            let reachable = match &admits {
                Admits::Policy(policy) => policy.matches(&entry),
                Admits::WithinCap(max_size_bytes) => entry.content_len() <= *max_size_bytes,
            };
            if entry.content_hash() == hash && reachable {
                admitted = true;
                break;
            }
        }
        if !admitted {
            return Ok(Vec::new());
        }
        self.sync_peers(doc).await
    }

    /// The doc's persisted sync peers.
    async fn sync_peers(&self, doc: &Doc) -> Result<Vec<PublicKey>> {
        Ok(doc
            .get_sync_peers()
            .await
            .context("sync peers")
            .map_err(SyncError::from)?
            .unwrap_or_default()
            .iter()
            .filter_map(|bytes| PublicKey::from_bytes(bytes).ok())
            .collect())
    }
}

/// Downloads `hash` from whichever of `providers` serves it, asked in order:
/// the next as soon as one fails, and also once those asked before it have had
/// [`PEER_HEAD_START`] without finishing. Those keep going, so a slow peer
/// that is nearly done isn't cut off, at the cost of fetching some of a large
/// blob twice. While any is still going, those that failed are asked again,
/// one each [`PEER_HEAD_START`]: one of them may be back. Returns once the
/// blob is here or every provider has failed; dropping it ends every transfer.
async fn download_from_any(
    downloader: Downloader,
    hash: iroh_blobs::Hash,
    providers: Vec<PublicKey>,
) {
    let mut to_ask = VecDeque::from(providers);
    let mut failed = VecDeque::new();
    let mut transfers = JoinSet::new();
    loop {
        if let Some(provider) = to_ask.pop_front() {
            let transfer = downloader.download(hash, vec![provider]);
            transfers.spawn(async move { transfer.await.map_err(|e| (provider, e)) });
        }
        match tokio::time::timeout(PEER_HEAD_START, transfers.join_next()).await {
            Ok(Some(Ok(Ok(()))) | None) => return,
            Ok(Some(Ok(Err((provider, e))))) => {
                // The reason names the hash in full.
                let error = redact_sync_error(&format!("{e:#}"));
                tracing::debug!(%error, "requested blob download failed");
                failed.push_back(provider);
            }
            // Its task ended without an answer: nobody aborts one.
            Ok(Some(Err(_))) => {}
            Err(_) => {
                if to_ask.is_empty() {
                    to_ask.extend(failed.pop_front());
                }
            }
        }
        if transfers.is_empty() && to_ask.is_empty() {
            return;
        }
    }
}

#[uniffi::export(async_runtime = "tokio")]
impl IrohNode {
    /// Subscribe an FFI listener to events from one doc. Returns
    /// immediately after spawning the bridge task; the listener fires
    /// from a tokio worker until the doc is left or the node is shut
    /// down. Drop the returned subscription handle to cancel early.
    pub async fn subscribe_doc_events_listener(
        &self,
        doc_id: String,
        listener: Arc<dyn crate::events::DocEventListener>,
    ) -> Result<Arc<DocSubscription>> {
        let doc = self.get_doc(&doc_id).await?;
        let stream = doc
            .subscribe()
            .await
            .context("subscribe doc events")
            .map_err(SyncError::from)?;

        let handle = tokio::spawn(async move {
            tokio::pin!(stream);
            let mut closed_reason: Option<String> = None;
            while let Some(item) = stream.next().await {
                match item {
                    Ok(ev) => listener.on_event(DocEvent::from_live(ev)),
                    Err(e) => {
                        closed_reason = Some(format!("{e}"));
                        break;
                    }
                }
            }
            listener.on_closed(closed_reason);
        });

        Ok(Arc::new(DocSubscription {
            handle: Mutex::new(Some(handle)),
        }))
    }

    /// Create a brand-new doc on this node and join it. Returns the
    /// new doc's id (hex `NamespaceId`). Used by the device that
    /// originates a fleet doc / vault doc / friendship doc; receiver
    /// devices use `join_doc` with the ticket the originator shared.
    pub async fn create_doc(&self) -> Result<String> {
        Ok(self.create_doc_with(None).await?.to_string())
    }

    /// Re-attach to a doc that this node already has on disk. Useful
    /// after a process restart: the persistent doc store survives, but
    /// the in-memory `joined` map starts empty, so any `list_entries`
    /// / `set_entry` / `subscribe` call would fail with "doc not
    /// joined" until the doc is re-imported.
    ///
    /// Returns `true` if the doc was found locally and added to the
    /// `joined` map (idempotent — re-opening an already-joined doc is
    /// a successful no-op). Returns `false` if no doc with that
    /// namespace exists in the persistent store, so the caller can
    /// decide whether to surface "I don't know this doc" to the user
    /// or fall through to `create_doc` / `join_doc(ticket)`.
    ///
    /// This is the resume primitive Keys clients use on app launch to
    /// re-activate sync sessions that were live in the previous run.
    ///
    /// Two iroh-docs API facts make this the complete resume path
    /// (verified against iroh-docs 0.99 source; unchanged in 0.101):
    ///
    /// 1. `DocsApi::open(namespace)` returns a `Doc` handle but does
    ///    NOT start live sync — it's purely "give me a handle to a
    ///    doc I already hold". Forgetting to follow it with
    ///    `start_sync` is why an earlier version of this method
    ///    resumed the replica but never reconnected to peers.
    /// 2. `Doc::start_sync(peers)` enables live sync AND merges in the
    ///    per-document "known useful peers" that iroh-docs persists in
    ///    its own redb store (the `sync-peers-1` table). Those peers
    ///    are recorded after every successful sync round and survive
    ///    restarts, so passing an empty `peers` vec is sufficient:
    ///    iroh pulls the stored peer set itself and rediscovers each
    ///    peer's current address via NodeId-based DNS/DERP lookup.
    ///
    /// So there's no need for the caller to persist or replay the
    /// join ticket — iroh already remembers who to talk to. We pass
    /// an empty peer list and let the library do the rest.
    ///
    /// Does not wait for a sync round (peers may be unreachable at
    /// launch; we don't want to hang startup). The caller subscribes
    /// to events afterward and observes the first `SyncFinished` as a
    /// connection signal. A peer the resume's rounds fail to reach is
    /// re-dialled on a backoff schedule until a round with it succeeds
    /// (see `watch_redial`).
    pub async fn open_existing_doc(&self, doc_id: String) -> Result<bool> {
        let namespace: NamespaceId = doc_id
            .parse()
            .context("parse doc id (NamespaceId)")
            .map_err(SyncError::from)?;
        self.open_existing_with(namespace, None).await
    }

    /// Stop re-dialling `node_id` for `doc_id` after rounds with it fail —
    /// for a peer the caller knows is gone for good, such as a retired
    /// device. Without this, a peer a round we dialled failed to reach is
    /// re-dialled every few minutes for as long as the node runs.
    ///
    /// Only the re-dial stops, and a dial already under way is not
    /// cancelled: a peer that returns before it gives up is still reached.
    /// iroh-docs still runs a round with every
    /// peer in the doc's persisted peer list when a write (or a re-dial
    /// owed to another peer) starts one; such a round with a forgotten
    /// peer fails as before but leaves nothing owed. A round with the
    /// peer that succeeds, in either direction, un-forgets it.
    ///
    /// A peer that keeps answering that it isn't syncing the doc is
    /// forgotten this way without the call (see `watch_redial`).
    ///
    /// Holds for this run of the node only: a caller that wants a peer to
    /// stay forgotten repeats the call after each `open_existing_doc` of
    /// the doc. The sync core doesn't call it; it relies on the forgetting
    /// above that needs no call. Idempotent. Errors if the doc isn't joined or `node_id`
    /// isn't a node id.
    pub async fn forget_peer(&self, doc_id: String, node_id: String) -> Result<()> {
        let peer: PublicKey = node_id
            .parse()
            .context("parse node id")
            .map_err(SyncError::from)?;
        self.with_joined(&doc_id, |joined| {
            joined.commands.send(RedialCommand::Forget(peer))
        })
        .await?
        .context("re-dial watch for the doc has ended")
        .map_err(SyncError::from)
    }

    /// Stop syncing a doc but keep it: leave live sync and the doc's
    /// gossip swarm, and stop re-dialling its peers, so the node no
    /// longer exchanges entries for it. The entries, the capability and
    /// the content stay; `open_existing_doc` resumes the doc. Blob reads
    /// by hash are still answered (see `BLOBS_PROVIDER_MASK`).
    ///
    /// Idempotent: a doc that isn't joined isn't syncing. Errors if
    /// `doc_id` isn't a doc id or iroh-docs refuses the leave; the doc is
    /// no longer joined either way.
    pub async fn leave_doc(&self, doc_id: String) -> Result<()> {
        let namespace: NamespaceId = doc_id
            .parse()
            .context("parse doc id (NamespaceId)")
            .map_err(SyncError::from)?;
        let Some(doc) = self.take_joined(namespace).await else {
            return Ok(());
        };
        doc.leave()
            .await
            .context("leave doc")
            .map_err(SyncError::from)?;
        doc.close()
            .await
            .context("close doc")
            .map_err(SyncError::from)
    }

    /// Delete a doc from this node: stop syncing it and remove its
    /// entries, its namespace secret (the capability to write to it) and
    /// its persisted peers from the store. The blobs only it referred to
    /// go at the next blob sweep. For a doc the caller no longer wants on
    /// this device; peers keep their copies. Afterwards
    /// `open_existing_doc` of the id returns `false`.
    ///
    /// Idempotent: a doc this node doesn't hold is already gone. Errors
    /// if `doc_id` isn't a doc id or the store can't delete it; the doc
    /// is no longer joined either way. The caller doesn't resume or join
    /// the doc while the drop runs.
    pub async fn drop_doc(&self, doc_id: String) -> Result<()> {
        let namespace: NamespaceId = doc_id
            .parse()
            .context("parse doc id (NamespaceId)")
            .map_err(SyncError::from)?;
        // The joined entry's doc handle stays open for the drop to close;
        // a doc that isn't joined is opened first.
        if self.take_joined(namespace).await.is_none() {
            if !self.holds_doc(namespace).await? {
                return Ok(());
            }
            self.docs
                .api()
                .open(namespace)
                .await
                .context("open doc to drop")
                .map_err(SyncError::from)?;
        }
        self.docs
            .api()
            .drop_doc(namespace)
            .await
            .context("drop doc")
            .map_err(SyncError::from)?;
        self.blobs_store
            .tags()
            .delete_prefix(own_head_tag_prefix(namespace))
            .await
            .context("delete the doc's own-head tags")
            .map_err(SyncError::from)?;
        Ok(())
    }

    /// Mint a ticket for a doc this node holds. `writable` selects
    /// `ShareMode::Write` vs `ShareMode::Read`. The ticket embeds the
    /// node's relay-and-direct address so a fresh peer can dial back
    /// without needing iroh-dns — appropriate for loopback tests and
    /// for the device-onboarding flow where the receiving device
    /// hasn't published any DNS records yet.
    pub async fn share_doc(&self, doc_id: String, writable: bool) -> Result<String> {
        let doc = self.get_doc(&doc_id).await?;
        let mode = if writable {
            iroh_docs::api::protocol::ShareMode::Write
        } else {
            iroh_docs::api::protocol::ShareMode::Read
        };
        let ticket = doc
            .share(
                mode,
                iroh_docs::api::protocol::AddrInfoOptions::RelayAndAddresses,
            )
            .await
            .context("share doc")
            .map_err(SyncError::from)?;
        Ok(ticket.to_string())
    }

    /// Write a single entry under this node's default author. The
    /// payload becomes a blob in the local store; peers will fetch it
    /// via the normal doc-content-sync path. Returns the content hash.
    ///
    /// After the write, the doc's known peers are re-dialled: a direct
    /// sync round with each, spawned in the background, so the write is
    /// delivered even when the live mesh has dropped its connections. That
    /// also makes a never-shared doc live (as sharing does). Delivery is
    /// best effort — an `Ok` means the entry is stored, not that a peer
    /// has it; a failed re-dial is logged, not returned. A peer the
    /// write's round fails to reach is re-dialled on a backoff schedule
    /// until a round with it succeeds (see `watch_redial`), so the
    /// write still reaches it once it is back.
    pub async fn set_entry(&self, doc_id: String, key: Vec<u8>, value: Vec<u8>) -> Result<String> {
        Ok(self.put_entry(&doc_id, key, value).await?)
    }

    /// Tell the node the network may have changed: an interface came up or
    /// went away, the machine woke, a VPN cycled. Returns without waiting
    /// for any dial, and does nothing once the node is shutting down.
    ///
    /// The endpoint re-checks its addresses and paths (iroh's own
    /// handling, which may have noticed already). Every joined doc then
    /// dials its persisted peers and any it owes a round, as a write does,
    /// so a mesh whose connections closed while the network was down comes
    /// back and whatever either side wrote meanwhile is exchanged; and its
    /// re-dial schedule starts over, so a peer still unreachable is tried
    /// again within seconds rather than after a long step.
    ///
    /// Each call dials every persisted peer of every joined doc, forgotten
    /// ones included, so a caller fed by a chatty path monitor should
    /// debounce. The node, its joined docs, owed re-dials and forgotten
    /// peers all carry on, which a caller loses by shutting the node down
    /// and binding it again instead.
    pub async fn network_change(&self) {
        self.endpoint.network_change().await;
        for joined in self.joined.lock().await.values() {
            // Shutdown ends each doc's watch first; a doc whose watch has
            // ended has nothing left to dial.
            let _ = joined.commands.send(RedialCommand::NetworkChanged);
        }
    }

    /// Gracefully shut the node down: stop accepting new connections,
    /// drain in-flight protocol handlers, close the endpoint, flush
    /// the blob store. Idempotent — subsequent calls return Ok
    /// immediately.
    ///
    /// iOS callers MUST await this before backgrounding (decision-doc
    /// §2d): quinn's suspended-socket EPIPE on iOS means leaving the
    /// endpoint live across a background transition breaks the next
    /// foreground bind.
    pub async fn shutdown(&self) -> Result<()> {
        // Idempotent + race-free: the OnceCell elects one caller to
        // run the teardown future, all concurrent callers await the
        // same future, and post-completion callers see the cached
        // result and return immediately. Either way every caller's
        // `await` resolves only after the work has finished.
        //
        // In a task, so that a caller that stops waiting doesn't stop the
        // teardown: the router ends for good on the first try, and one cut
        // off partway would leave the stores held with nothing to retry.
        //
        // Stop re-dialling before the transport goes away, so no re-dial
        // races the teardown.
        for joined in self.joined.lock().await.values() {
            joined.redial.abort();
        }
        let cell = Arc::clone(&self.shutdown_cell);
        let router = self.router.clone();
        let endpoint = self.endpoint.clone();
        let doc_store = self.doc_store.clone();
        let teardown = tokio::spawn(async move {
            cell.get_or_init(|| async move {
                // Best-effort: log but don't abort if any step fails.
                // The caller can't usefully retry a partial shutdown,
                // and returning lets them proceed to drop the handle.
                if let Err(e) = router.shutdown().await {
                    tracing::warn!(error = ?e, "router shutdown error");
                }
                // Stopped with the docs, unless their engine had failed: it
                // would hold the store's file until this node is dropped.
                drop(doc_store.shutdown().await);
                endpoint.close().await;
            })
            .await;
        });
        if let Err(e) = teardown.await {
            tracing::warn!(error = ?e, "node teardown error");
        }
        Ok(())
    }
}

impl IrohNode {
    /// [`IrohNode::create_doc`], with `policy` set before the doc syncs
    /// (iroh-docs' default, everything, when `None`).
    pub(crate) async fn create_doc_with(
        &self,
        policy: Option<DownloadPolicy>,
    ) -> Result<NamespaceId> {
        let doc = self
            .docs
            .api()
            .create()
            .await
            .context("create doc")
            .map_err(SyncError::from)?;
        if let Some(policy) = policy
            && let Err(e) = doc.set_download_policy(policy.into_iroh()).await
        {
            release_failed_attempt(&doc, false).await;
            return Err(SyncError::from(e.context("set download policy")));
        }
        let id = doc.id();
        let joined = JoinedDoc::watch(doc).await?;
        self.joined.lock().await.insert(id, joined);
        self.commit_docs().await?;
        Ok(id)
    }

    /// [`IrohNode::open_existing_doc`], with `policy` set before the doc
    /// syncs (the doc's own, as persisted, when `None`).
    pub(crate) async fn open_existing_with(
        &self,
        namespace: NamespaceId,
        policy: Option<DownloadPolicy>,
    ) -> Result<bool> {
        Ok(!matches!(
            self.open_existing_events(namespace, policy).await?,
            Opened::NotHeld
        ))
    }

    /// [`Self::open_existing_with`], keeping the resumed doc's events from
    /// before its sync started.
    pub(crate) async fn open_existing_events(
        &self,
        namespace: NamespaceId,
        policy: Option<DownloadPolicy>,
    ) -> Result<Opened> {
        if self.joined.lock().await.contains_key(&namespace) {
            return Ok(Opened::AlreadyOpen);
        }
        // iroh-docs answers an open of a doc it no longer holds, such as
        // one dropped, with an error rather than nothing.
        if !self.holds_doc(namespace).await? {
            return Ok(Opened::NotHeld);
        }
        let Some(doc) = self
            .docs
            .api()
            .open(namespace)
            .await
            .context("open existing doc")
            .map_err(SyncError::from)?
        else {
            return Ok(Opened::NotHeld);
        };
        if let Some(policy) = policy
            && let Err(e) = doc.set_download_policy(policy.into_iroh()).await
        {
            release_failed_attempt(&doc, false).await;
            return Err(SyncError::from(e.context("set download policy")));
        }
        match Self::resume(&doc, namespace).await {
            Ok((joined, events)) => {
                self.joined.lock().await.insert(namespace, joined);
                Ok(Opened::Resumed(events))
            }
            Err(e) => {
                release_failed_attempt(&doc, false).await;
                Err(e)
            }
        }
    }

    /// Every author this node holds, the default among them.
    async fn held_authors(&self) -> Result<Vec<AuthorId>> {
        let stream = self
            .docs
            .api()
            .author_list()
            .await
            .context("listing authors")
            .map_err(SyncError::from)?;
        tokio::pin!(stream);
        let mut held = Vec::new();
        while let Some(author) = stream.next().await {
            held.push(
                author
                    .context("author stream item")
                    .map_err(SyncError::from)?,
            );
        }
        Ok(held)
    }

    /// How many authors this node holds: one, once [`Self::replace_author`]
    /// has deleted those it replaced.
    #[cfg(feature = "test-hooks")]
    pub async fn held_author_count(&self) -> Result<usize> {
        Ok(self.held_authors().await?.len())
    }

    /// The endpoint's bound socket addresses.
    #[cfg(feature = "test-hooks")]
    pub(crate) fn bound_sockets(&self) -> Vec<std::net::SocketAddr> {
        self.endpoint.bound_sockets()
    }

    /// The document engine, for a test to stop.
    #[cfg(any(test, feature = "test-hooks"))]
    pub(crate) fn documents(&self) -> Docs {
        self.docs.clone()
    }

    /// Whether the endpoint has closed: the node is gone.
    pub(crate) fn endpoint_closed(&self) -> bool {
        self.endpoint.is_closed()
    }

    /// The endpoint id's bytes.
    pub(crate) fn endpoint_id_bytes(&self) -> [u8; 32] {
        *self.endpoint.id().as_bytes()
    }

    /// The doc handle of a joined doc.
    pub(crate) async fn joined_doc(&self, namespace: NamespaceId) -> Option<Doc> {
        self.joined
            .lock()
            .await
            .get(&namespace)
            .map(|joined| joined.doc.clone())
    }

    /// Every doc in the store, joined or not.
    pub(crate) async fn doc_ids(&self) -> Result<Vec<NamespaceId>> {
        let mut docs = self
            .docs
            .api()
            .list()
            .await
            .context("list docs")
            .map_err(SyncError::from)?;
        let mut ids = Vec::new();
        while let Some(doc) = docs.next().await {
            let (id, _) = doc.context("list docs").map_err(SyncError::from)?;
            ids.push(id);
        }
        Ok(ids)
    }
}

impl IrohNode {
    /// [`IrohNode::set_entry`], saying whether a newer entry refused it.
    pub(crate) async fn put_entry(
        &self,
        doc_id: &str,
        key: Vec<u8>,
        value: Vec<u8>,
    ) -> std::result::Result<String, PutFailure> {
        let (doc, redial) = self
            .with_joined(doc_id, |joined| {
                (joined.doc.clone(), joined.commands.clone())
            })
            .await?;
        let author = self.default_author().await?;
        let size = value.len() as u64;
        let key_for_check = key.clone();
        // Tag the content before storing it. A sweep clears its record of
        // what was stored since the last one, lists the tags, then the
        // temporary tags, and deletes what is in none: a store landing
        // before the clear, tagged only after the tag listing and released
        // before the temporary one, was in none. Moving the tag can leave
        // the key's previous content in no list (a sweep that took the
        // docs' hashes before its entry and cleared after its store); that
        // matters if this write then fails, or if another write to the key
        // runs at the same time and publishes last. Not covered: content
        // over 16 KiB, stored as a file, that the store already holds and
        // a sweep is deleting; the delete can still remove the file this
        // store puts back.
        let hash = iroh_blobs::Hash::new(&value);
        self.blobs_store
            .tags()
            .set(own_head_tag(doc.id(), &key), hash)
            .await
            .context("tag entry content")
            .map_err(SyncError::from)?;
        // The import's own hold, kept to the end of the write as well as
        // the tag above. (Awaiting the import bare would leave a tag of
        // its own behind for every write.)
        let _stored = self
            .blobs_store
            .add_bytes(value)
            .temp_tag()
            .await
            .context("store entry content")
            .map_err(SyncError::from)?;
        // The entry tells the doc's peers the content is here: it must be.
        self.commit_blobs().await?;
        // iroh-docs stamps the write with the wall clock: a write refused
        // while an entry stamped at or after the moment it was asked for is
        // in the store was refused for that newer entry.
        let asked_at_micros = unix_micros_now();
        if let Err(e) = doc.set_hash(author, key, hash, size).await {
            let error = SyncError::from(e.context("set_hash"));
            let newer = doc
                .get_exact(author, &key_for_check, true)
                .await
                .ok()
                .flatten()
                .is_some_and(|existing| {
                    asked_at_micros.is_some_and(|asked| existing.timestamp() >= asked)
                });
            return Err(if newer {
                PutFailure::NewerEntryExists(error)
            } else {
                PutFailure::Failed(error)
            });
        }
        // Deliver the write whatever state the live mesh is in. A local
        // insert travels to the doc's gossip neighbours — and there may be
        // none: an idle connection closes, both sides see `NeighborDown`,
        // and nothing re-dials, so the write would sit here until something
        // else restarted sync. So the doc's re-dial watch runs `start_sync`
        // for it, which on a live doc re-joins the doc's persisted peers and
        // runs a direct sync round with each (see `open_existing_doc`): that
        // delivers this write and restores the mesh. The watch knows when
        // it can (see `watch_redial`). A watch that has ended belongs
        // to a node shutting down, or to a doc left or re-joined since it
        // was looked up here, whose new watch dials its peers afresh. A dial
        // still waiting when the watch ends goes with it: the doc's next
        // resume carries the write.
        let _ = redial.send(RedialCommand::Wrote(SystemTime::now()));
        self.commit_docs().await?;
        Ok(hash.to_string())
    }

    /// Commits the blob store's pending writes to disk. It holds them for up
    /// to a second to batch them, and a crash in that time loses them:
    /// content a peer may already have been told is here.
    async fn commit_blobs(&self) -> Result<()> {
        self.blobs_store
            .sync_db()
            .await
            .context("commit the blob store")
            .map_err(SyncError::from)
    }

    /// Commits the doc store's pending writes to disk, as the blob store's
    /// ([`Self::commit_blobs`]): a new doc, a joined one, a new entry. Done
    /// before the caller is told, who may record the doc's id or tell
    /// another device.
    async fn commit_docs(&self) -> Result<()> {
        self.doc_store
            .flush_store()
            .await
            .context("commit the doc store")
            .map_err(SyncError::from)
    }

    /// The doc store's own events for a doc that is open. They end when the
    /// store's thread does, which the doc's live events outlast.
    pub(crate) async fn store_events(
        &self,
        namespace: NamespaceId,
    ) -> Result<async_channel::Receiver<iroh_docs::Event>> {
        /// Read as they come; the store waits for a reader that falls
        /// behind.
        const WAITING: usize = 64;
        let (sender, events) = async_channel::bounded(WAITING);
        self.doc_store
            .subscribe(namespace, sender)
            .await
            .context("subscribe to the doc store")
            .map_err(SyncError::from)?;
        Ok(events)
    }

    /// Stops the doc store's thread alone.
    #[cfg(test)]
    pub(crate) async fn end_doc_store(&self) {
        drop(self.doc_store.shutdown().await);
    }
}

/// The doc store's database file and default author's file in `doc_dir`, as
/// iroh-docs' own builder (`Docs::persistent`) names them, so a store it
/// made opens unchanged.
const DOC_STORE_DB_FILE: &str = "docs.redb";
const DEFAULT_AUTHOR_FILE: &str = "default-author";

/// Spawns the docs protocol on `doc_dir` as `Docs::persistent(doc_dir)`
/// does, and gives back the handle of its store too: the builder keeps that
/// to itself, and it is the only way to commit the store. A copy of the
/// builder's `spawn`: compare it with iroh-docs' again at each upgrade.
async fn spawn_docs(
    doc_dir: &std::path::Path,
    protect: ProtectCallbackHandler,
    endpoint: &Endpoint,
    blobs: &FsStore,
    gossip: &Gossip,
) -> anyhow::Result<(Docs, SyncHandle)> {
    let replica_store = iroh_docs::store::Store::persistent(doc_dir.join(DOC_STORE_DB_FILE))?;
    let author_store = DefaultAuthorStorage::Persistent(doc_dir.join(DEFAULT_AUTHOR_FILE));
    let blobs: iroh_blobs::api::Store = (**blobs).clone();
    let downloader = blobs.downloader(endpoint);
    let engine = Engine::spawn(
        endpoint.clone(),
        gossip.clone(),
        replica_store,
        blobs,
        downloader,
        author_store,
        Some(protect),
    )
    .await?;
    let doc_store = engine.sync.clone();
    Ok((Docs::new(engine), doc_store))
}

/// Now, in microseconds since the Unix epoch, as iroh-docs stamps entries;
/// `None` for a clock set before the epoch.
fn unix_micros_now() -> Option<u64> {
    let since = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?;
    u64::try_from(since.as_micros()).ok()
}

impl IrohNode {
    /// [`IrohNode::join_doc`] with a given wait for a first round to
    /// succeed, so a test can give up sooner.
    pub(crate) async fn join_doc_within(
        &self,
        ticket: String,
        policy: DownloadPolicy,
        deadline: Duration,
    ) -> Result<String> {
        let (id, _events) = self
            .join_doc_events(ticket, Vec::new(), policy, deadline)
            .await?;
        Ok(id)
    }

    /// [`Self::join_doc_within`], keeping the doc's events from before its
    /// sync started.
    ///
    /// It dials `also` as well as the ticket's peers. Only the ticket's
    /// decide whether there is a first round to wait for: a doc this node
    /// holds, joined by a ticket naming only itself, starts syncing at once
    /// however many others are given, as those may all be off.
    pub(crate) async fn join_doc_events(
        &self,
        ticket: String,
        also: Vec<EndpointAddr>,
        policy: DownloadPolicy,
        deadline: Duration,
    ) -> std::result::Result<(String, DocEvents), JoinFailure> {
        let DocTicket { capability, nodes } = ticket
            .parse()
            .context("parse doc ticket")
            .map_err(SyncError::from)?;
        // A ticket this node minted names only itself. A dial of itself
        // only fails, and the failure would have the re-dial watch dial it
        // again for as long as the node runs.
        let me = self.endpoint.id();
        let nodes: Vec<EndpointAddr> = nodes.into_iter().filter(|node| node.id != me).collect();

        let namespace = capability.id();
        let was_joined = self.joined.lock().await.contains_key(&namespace);
        let held = was_joined || self.holds_doc(namespace).await?;
        // With no other peer to dial (a ticket this node minted, for a doc
        // it holds), there is no first round to wait for: the join only
        // starts syncing the doc, as a resume does. Being in the store
        // proves nothing: a join cut short leaves its import there.
        let first_round_wait = (!held || !nodes.is_empty()).then_some(deadline);
        let mut nodes = nodes;
        for node in also {
            if node.id != me && !nodes.iter().any(|known| known.id == node.id) {
                nodes.push(node);
            }
        }
        let doc = self
            .docs
            .api()
            .import_namespace(capability)
            .await
            .context("import doc")
            .map_err(SyncError::from)?;
        match self
            .finish_join(&doc, policy, nodes, first_round_wait)
            .await
        {
            Ok((joined, events)) => {
                let id = doc.id();
                // A re-join replaces the entry; the doc handle the old
                // entry held is closed, or it would stay open for good.
                let replaced = self.joined.lock().await.insert(id, joined);
                if let Some(old) = replaced
                    && let Err(e) = old.doc.close().await
                {
                    tracing::warn!(doc = %id.fmt_short(), error = ?e, "closing the replaced doc handle");
                }
                self.commit_docs().await?;
                Ok((id.to_string(), events))
            }
            Err(e) if held => {
                // Read again: the doc may have been resumed while this join
                // waited, and a resume relies on it syncing.
                let joined_now = self.joined.lock().await.contains_key(&namespace);
                release_failed_attempt(&doc, joined_now).await;
                Err(e)
            }
            Err(e) => {
                // Imported by this attempt, with no round succeeded: it
                // holds nothing a peer doesn't, and the caller still has
                // the ticket, so its capability doesn't stay in the store
                // and a join tried again starts afresh. The drop leaves
                // the doc and closes this attempt's handle. Not if another
                // join of the doc has since succeeded: that one syncs it.
                if self.joined.lock().await.contains_key(&namespace) {
                    release_failed_attempt(&doc, true).await;
                } else if let Err(drop) = self.docs.api().drop_doc(namespace).await {
                    tracing::warn!(doc = %namespace.fmt_short(), error = ?drop, "dropping a doc after a failed join");
                }
                Err(e)
            }
        }
    }

    /// The part of [`IrohNode::join_doc`] after the import: set the
    /// policy, watch for owed rounds, start sync and, given a
    /// `first_round_wait`, wait that long for a round to succeed. Also
    /// returns the doc's events from before its sync started. On error
    /// the caller releases what this opened; the re-dial watch has ended
    /// by then, and its re-dial in flight is aborted, so no later re-dial
    /// starts sync on the doc again after the release has left it.
    async fn finish_join(
        &self,
        doc: &Doc,
        policy: DownloadPolicy,
        nodes: Vec<EndpointAddr>,
        first_round_wait: Option<Duration>,
    ) -> std::result::Result<(JoinedDoc, DocEvents), JoinFailure> {
        doc.set_download_policy(policy.into_iroh())
            .await
            .context("set download policy")
            .map_err(SyncError::from)?;

        let joined = JoinedDoc::watch(doc.clone()).await?;
        match Self::start(doc, nodes, first_round_wait).await {
            Ok(kept) => Ok((joined, kept)),
            Err(e) => {
                joined.stop().await;
                Err(e)
            }
        }
    }

    /// Start a joined doc's sync with `nodes` and, given a
    /// `first_round_wait`, wait that long for a round to succeed, so the
    /// caller observes the entry log on return. Returns the doc's events
    /// from before its sync started.
    async fn start(
        doc: &Doc,
        nodes: Vec<EndpointAddr>,
        first_round_wait: Option<Duration>,
    ) -> std::result::Result<DocEvents, JoinFailure> {
        // Subscribed before the sync starts, so no round finishes unseen.
        let first_round = match first_round_wait {
            Some(deadline) => Some((deadline, subscribe_events(doc).await?)),
            None => None,
        };
        let kept = subscribe_events(doc).await?;
        doc.start_sync(nodes)
            .await
            .context("start sync on joined doc")
            .map_err(SyncError::from)?;
        if let Some((deadline, mut events)) = first_round {
            wait_for_first_round(&mut events, deadline).await?;
        }
        Ok(kept)
    }
}

/// Wait up to `deadline` for a sync round to succeed. A failed round (a
/// ticket peer that can't be reached, or that doesn't hold the doc) says
/// nothing about the others, and its peer is re-dialled (see
/// [`watch_redial`]), so the wait goes on; if none succeeds, the join is
/// unanswered, and the error names the last failure.
async fn wait_for_first_round(
    events: &mut (impl Stream<Item = anyhow::Result<LiveEvent>> + Unpin),
    deadline: Duration,
) -> std::result::Result<(), JoinFailure> {
    let give_up_at = tokio::time::Instant::now() + deadline;
    let mut last_failure = None;
    loop {
        match tokio::time::timeout_at(give_up_at, events.next()).await {
            Ok(Some(Ok(LiveEvent::SyncFinished(sync)))) => match sync.result {
                Ok(_) => return Ok(()),
                Err(reason) => last_failure = Some(redact_sync_error(&reason)),
            },
            Ok(Some(Ok(_))) => {} // ignore non-sync events while waiting
            Ok(Some(Err(e))) => {
                return Err(SyncError::from(e.context("sync stream")).into());
            }
            Ok(None) => {
                return Err(SyncError::Generic(
                    "doc event stream ended before initial sync".into(),
                )
                .into());
            }
            Err(_) => {
                let after = deadline.as_secs();
                return Err(JoinFailure::Unanswered(SyncError::Generic(
                    match last_failure {
                        Some(reason) => format!(
                            "initial sync timed out after {after}s; the last round failed: {reason}"
                        ),
                        None => format!("initial sync timed out after {after}s"),
                    },
                )));
            }
        }
    }
}

impl IrohNode {
    /// The part of [`IrohNode::open_existing_doc`] after the open: watch
    /// for owed rounds and start sync. On error the caller releases what
    /// this opened.
    async fn resume(doc: &Doc, namespace: NamespaceId) -> Result<(JoinedDoc, DocEvents)> {
        let joined = JoinedDoc::watch(doc.clone()).await?;
        let events = subscribe_events(doc).await?;
        // Which peers the resume will dial — the first thing to know when
        // a resumed doc never reaches its peer. Diagnostic only, so a
        // failed lookup doesn't fail the resume, and the lookup is skipped
        // unless something will record it.
        if tracing::enabled!(tracing::Level::DEBUG) {
            match doc.get_sync_peers().await {
                Ok(peers) => tracing::debug!(
                    doc = %namespace.fmt_short(),
                    peers = ?short_peer_ids(&peers.unwrap_or_default()),
                    "resuming doc with persisted sync peers"
                ),
                Err(e) => tracing::debug!(
                    doc = %namespace.fmt_short(),
                    error = ?e,
                    "persisted sync peers unavailable"
                ),
            }
        }
        // Enable live sync. Empty peer list — iroh-docs supplies the
        // persisted per-doc peers from its own store and handles
        // address rediscovery.
        doc.start_sync(Vec::new())
            .await
            .context("start sync on resumed doc")
            .map_err(SyncError::from)?;
        Ok((joined, events))
    }
}

/// A subscription to `doc`'s live events.
async fn subscribe_events(doc: &Doc) -> Result<DocEvents> {
    let events = doc
        .subscribe()
        .await
        .context("subscribe to doc events")
        .map_err(SyncError::from)?;
    Ok(Box::pin(events))
}

/// A doc's live events, subscribed before its sync started, so the first
/// events (a peer coming up, the first round) are in it.
pub(crate) type DocEvents = std::pin::Pin<Box<dyn Stream<Item = anyhow::Result<LiveEvent>> + Send>>;

/// What opening a doc from the store found.
pub(crate) enum Opened {
    /// The store doesn't hold it.
    NotHeld,
    /// It was open already, its sync long started.
    AlreadyOpen,
    /// It was resumed now, with its events from before its sync started.
    Resumed(DocEvents),
}

/// Which network a node's endpoint joins.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Network {
    /// Relays, publishing and lookup as [`endpoint_builder`] sets them up.
    Public,
    /// This machine's loopback interface only, for tests.
    #[cfg(any(test, feature = "test-hooks"))]
    Loopback,
}

/// Where the loopback nodes of one process find each other: each adds its
/// own loopback address when it binds.
#[cfg(any(test, feature = "test-hooks"))]
pub(crate) fn loopback_lookup() -> &'static iroh::address_lookup::memory::MemoryLookup {
    static LOOKUP: std::sync::OnceLock<iroh::address_lookup::memory::MemoryLookup> =
        std::sync::OnceLock::new();
    LOOKUP.get_or_init(iroh::address_lookup::memory::MemoryLookup::new)
}

/// Let the process's other loopback nodes find `endpoint` by its id.
#[cfg(any(test, feature = "test-hooks"))]
fn add_to_loopback_lookup(endpoint: &Endpoint) {
    let loopback = endpoint
        .bound_sockets()
        .into_iter()
        .map(iroh::TransportAddr::Ip);
    loopback_lookup().add_endpoint_info(EndpointAddr::from_parts(endpoint.id(), loopback));
}

/// The builder for an endpoint that touches no network but this machine's
/// loopback: no relay, no publishing, no DNS.
#[cfg(any(test, feature = "test-hooks"))]
pub(crate) fn loopback_endpoint_builder(secret: SecretKey) -> Result<iroh::endpoint::Builder> {
    Endpoint::builder(presets::Minimal)
        .relay_mode(RelayMode::Disabled)
        .address_lookup(loopback_lookup().clone())
        .secret_key(secret)
        .transport_config(transport_config())
        .clear_ip_transports()
        .bind_addr(LOOPBACK_BIND_ADDR)
        .map_err(|e| SyncError::Generic(format!("loopback bind address: {e}")))
}

/// Any free port on the IPv4 loopback.
#[cfg(any(test, feature = "test-hooks"))]
const LOOPBACK_BIND_ADDR: &str = "127.0.0.1:0";

/// Test scaffolding for the headless driver: [`IrohNode::bind`] for a node
/// that talks only to other such nodes in this process, over the loopback
/// interface. No relay, no publishing, no lookup beyond a table the nodes
/// share, so dialling one by endpoint id alone works, as it does through a
/// relay on the real network.
#[cfg(feature = "test-hooks")]
#[uniffi::export(async_runtime = "tokio")]
pub async fn bind_local_node_for_testing(config: NodeConfig) -> Result<Arc<IrohNode>> {
    IrohNode::bind_on(config, BLOB_GC_INTERVAL, Network::Loopback).await
}

/// A loopback node for this crate's tests.
#[cfg(test)]
pub(crate) async fn bind_loopback_for_test(config: NodeConfig) -> Result<Arc<IrohNode>> {
    IrohNode::bind_on(config, BLOB_GC_INTERVAL, Network::Loopback).await
}

impl IrohNode {
    /// Closes the node, but holds every shutdown of it until the returned
    /// sender is used or dropped.
    #[cfg(test)]
    pub(crate) async fn hold_shutdown_for_test(self: &Arc<Self>) -> oneshot::Sender<()> {
        self.router.shutdown().await.expect("router shutdown");
        let (release, released) = oneshot::channel::<()>();
        let (took_cell, cell_taken) = oneshot::channel::<()>();
        let node = Arc::clone(self);
        tokio::spawn(async move {
            node.shutdown_cell
                .get_or_init(|| async {
                    let _ = took_cell.send(());
                    let _ = released.await;
                })
                .await;
        });
        // Until the task has the cell, a shutdown could take it first.
        cell_taken.await.expect("nothing has shut the node down");
        release
    }

    /// The endpoint pairing connections use: the node's own.
    pub(crate) fn pairing_endpoint(&self) -> &Endpoint {
        &self.endpoint
    }

    pub(crate) fn pairing_hub(&self) -> &PairingHub {
        &self.pairing
    }

    /// [`IrohNode::bind`] with the blob sweep on a given schedule, so a
    /// test can watch a sweep without waiting [`BLOB_GC_INTERVAL`].
    #[cfg(test)]
    async fn bind_with_gc_interval(config: NodeConfig, gc_interval: Duration) -> Result<Arc<Self>> {
        Self::bind_on(config, gc_interval, Network::Public).await
    }

    async fn bind_on(
        config: NodeConfig,
        gc_interval: Duration,
        network: Network,
    ) -> Result<Arc<Self>> {
        let secret = config.identity.to_secret_key()?;
        let dirs = NodeDirs {
            blob_dir: PathBuf::from(&config.blob_dir),
            doc_dir: PathBuf::from(&config.doc_dir),
            relay_urls: config.relay_urls,
        };
        Ok(Self::bind_secret(secret, dirs, gc_interval, network)
            .await?
            .claim())
    }

    /// [`IrohNode::bind`] from the secret key itself, saying whether the
    /// relay was out of reach.
    ///
    /// The stores take one holder at a time, and the blob store stays open
    /// until it is told to shut down, so one left behind keeps every later
    /// bind out until the process ends. Hence the task: dropping this future
    /// asks it to stop, and it closes whatever it had opened.
    pub(crate) async fn bind_secret(
        secret: SecretKey,
        dirs: NodeDirs,
        gc_interval: Duration,
        network: Network,
    ) -> std::result::Result<UnclaimedNode, BindFailure> {
        let (mut caller, opened) = oneshot::channel();
        tokio::spawn(async move {
            let node = Self::open(secret, dirs, gc_interval, network, &mut caller).await;
            // Refused or never read, the node comes back unclaimed and so
            // shuts down.
            let _ = caller.send(node.map(UnclaimedNode::new));
        });
        opened.await.unwrap_or_else(|_| {
            Err(BindFailure::Failed(SyncError::Generic(
                "the bind stopped before it finished".into(),
            )))
        })
    }

    async fn bind_endpoint(
        secret: SecretKey,
        relay_urls: Vec<String>,
        network: Network,
    ) -> Result<Endpoint> {
        let mut builder = match network {
            Network::Public => endpoint_builder(secret),
            #[cfg(any(test, feature = "test-hooks"))]
            Network::Loopback => loopback_endpoint_builder(secret)?,
        };
        if network == Network::Public && !relay_urls.is_empty() {
            let urls = relay_urls
                .iter()
                .map(|s| {
                    s.parse::<RelayUrl>()
                        .with_context(|| format!("invalid relay url: {s}"))
                })
                .collect::<anyhow::Result<Vec<_>>>()
                .map_err(SyncError::from)?;
            let map: RelayMap = urls.into_iter().collect();
            builder = builder.relay_mode(RelayMode::Custom(map));
        }

        let endpoint = builder
            .bind()
            .await
            .context("bind endpoint")
            .map_err(SyncError::from)?;
        Ok(endpoint)
    }

    /// Loads the blob store, unless `caller` stops waiting: iroh-blobs 0.103
    /// never returns if another node has the store.
    async fn load_blob_store<T>(
        blob_dir: &std::path::Path,
        gc: GcConfig,
        caller: &mut oneshot::Sender<T>,
    ) -> anyhow::Result<FsStore> {
        let mut options = BlobStoreOptions::new(blob_dir);
        options.gc = Some(gc);
        tokio::select! {
            loaded = FsStore::load_with_opts(blob_dir.join(BLOB_STORE_DB_FILE), options) => {
                loaded.context("load fs blob store")
            }
            () = caller.closed() => anyhow::bail!("gave up loading the blob store"),
        }
    }

    /// Opens a node, closing all it opened if any step fails or `caller`
    /// stops waiting.
    async fn open(
        secret: SecretKey,
        dirs: NodeDirs,
        gc_interval: Duration,
        network: Network,
        caller: &mut oneshot::Sender<std::result::Result<UnclaimedNode, BindFailure>>,
    ) -> std::result::Result<Arc<Self>, BindFailure> {
        let NodeDirs {
            blob_dir,
            doc_dir,
            relay_urls,
        } = dirs;

        // Caller owns directory lifecycle but we create the leaf if it
        // doesn't exist — saves every consumer writing the same
        // `create_dir_all` dance.
        tokio::fs::create_dir_all(&blob_dir)
            .await
            .with_context(|| format!("create blob_dir {}", blob_dir.display()))
            .map_err(SyncError::from)?;
        tokio::fs::create_dir_all(&doc_dir)
            .await
            .with_context(|| format!("create doc_dir {}", doc_dir.display()))
            .map_err(SyncError::from)?;

        let endpoint = Self::bind_endpoint(secret, relay_urls, network).await?;

        // The sweep asks the docs engine which content its docs still
        // refer to before each run; the handler is that engine's end of
        // the question.
        let (protect_handler, protect_cb) = ProtectCallbackHandler::new();
        let gc = GcConfig {
            interval: gc_interval,
            add_protected: Some(protect_cb),
        };
        let blobs_store = Self::load_blob_store(&blob_dir, gc, caller).await;
        let blobs_store = match blobs_store {
            Ok(store) => store,
            Err(e) => {
                endpoint.close().await;
                return Err(SyncError::from(e).into());
            }
        };

        let gossip = Gossip::builder().spawn(endpoint.clone());

        let docs = spawn_docs(&doc_dir, protect_handler, &endpoint, &blobs_store, &gossip)
            .await
            .context("spawn docs");
        let (docs, doc_store) = match docs {
            Ok(docs) => docs,
            Err(e) => {
                if let Err(e) = blobs_store.shutdown().await {
                    tracing::warn!(error = ?e, "closing the blob store of a failed bind");
                }
                endpoint.close().await;
                return Err(SyncError::from(e).into());
            }
        };

        let pairing = PairingHub::new();
        let router = Router::builder(endpoint.clone())
            .accept(
                BLOBS_ALPN,
                BlobsProtocol::new(
                    &blobs_store,
                    // A custom mask can only ride on a sender with a sink
                    // behind it. Every notification is off, so upstream's
                    // tracing sink sees nothing but connection-closed
                    // notices.
                    Some(EventSender::DEFAULT.tracing(BLOBS_PROVIDER_MASK)),
                ),
            )
            .accept(GOSSIP_ALPN, gossip)
            .accept(DOCS_ALPN, docs.clone())
            .accept(PAIRING_ALPN, pairing.clone())
            .spawn();

        #[cfg(any(test, feature = "test-hooks"))]
        if network == Network::Loopback {
            add_to_loopback_lookup(&endpoint);
        }

        // Wait for DERP registration but cap the wait at 30s. Without
        // a cap, an unreachable relay (network outage, captive portal,
        // misconfigured custom DERP list) hangs `bind()` indefinitely
        // — and the caller has no way to recover except killing the
        // process. 30s is generous compared to a working DERP (~1-3s)
        // and short enough that a stuck network surfaces as an error.
        if network == Network::Public {
            let mut home_relay = endpoint.home_relay_status();
            let relay = tokio::select! {
                relay = tokio::time::timeout(
                    std::time::Duration::from_secs(30),
                    home_relay.initialized(),
                ) => relay.is_ok(),
                () = caller.closed() => false,
            };
            if !relay {
                // The router shuts the stores down with its protocols, and
                // then the endpoint.
                if let Err(e) = router.shutdown().await {
                    tracing::warn!(error = ?e, "router shutdown error");
                }
                endpoint.close().await;
                return Err(BindFailure::RelayUnreachable(SyncError::Generic(
                    "DERP home-relay registration did not complete within 30s — \
                     check network reachability and the configured relay_urls"
                        .into(),
                )));
            }
        }

        Ok(Arc::new(Self {
            endpoint,
            router,
            blobs_store,
            docs,
            doc_store,
            joined: Mutex::new(HashMap::new()),
            pairing,
            shutdown_cell: Arc::default(),
        }))
    }
}

impl IrohNode {
    /// Native Rust API for subscribing to doc events as a `Stream`.
    /// Not exposed via uniffi (the FFI path uses the listener trait).
    pub async fn subscribe_doc_events(
        &self,
        doc_id: &str,
    ) -> Result<impl Stream<Item = Result<DocEvent>> + Send + Unpin + 'static> {
        let doc = self.get_doc(doc_id).await?;
        let stream = doc
            .subscribe()
            .await
            .context("subscribe doc events")
            .map_err(SyncError::from)?;
        Ok(Box::pin(stream.map(|item| {
            item.map(DocEvent::from_live)
                .map_err(|e| SyncError::Generic(format!("{e}")))
        })))
    }

    /// The endpoint's NodeId as a hex string. Useful in tests and for
    /// callers that want to log who they are.
    #[must_use]
    pub fn node_id(&self) -> String {
        self.endpoint.id().to_string()
    }

    /// Take `namespace`'s joined entry out of the map, stop its re-dial
    /// watch and wait for it to end, so no re-dial reopens sync behind
    /// whatever the caller does next. Returns the entry's doc, whose
    /// handle is still open, or `None` if the doc isn't joined.
    async fn take_joined(&self, namespace: NamespaceId) -> Option<Doc> {
        let joined = self.joined.lock().await.remove(&namespace)?;
        Some(joined.stop().await)
    }

    /// Whether the doc store holds `namespace`, joined or not.
    async fn holds_doc(&self, namespace: NamespaceId) -> Result<bool> {
        Ok(self.doc_ids().await?.contains(&namespace))
    }

    pub(crate) async fn default_author(&self) -> Result<AuthorId> {
        self.docs
            .api()
            .author_default()
            .await
            .context("default author")
            .map_err(SyncError::from)
    }

    async fn get_doc(&self, doc_id: &str) -> Result<Doc> {
        self.with_joined(doc_id, |joined| joined.doc.clone()).await
    }

    /// Run `f` on the joined doc `doc_id` names, under the map's lock.
    async fn with_joined<T>(&self, doc_id: &str, f: impl FnOnce(&JoinedDoc) -> T) -> Result<T> {
        let namespace: NamespaceId = doc_id
            .parse()
            .context("parse doc id (NamespaceId)")
            .map_err(SyncError::from)?;
        let map = self.joined.lock().await;
        // The short form: callers log this, and a full namespace id is
        // enough to ask a peer for the doc.
        map.get(&namespace).map(f).ok_or_else(|| {
            SyncError::Generic(format!(
                "doc {} not joined — call join_doc first",
                namespace.fmt_short()
            ))
        })
    }
}

/// Cancellable handle returned by `subscribe_doc_events_listener`.
/// Drop or call `cancel` to stop the listener early; otherwise it
/// runs until the doc is left or the node is shut down.
#[derive(uniffi::Object)]
pub struct DocSubscription {
    handle: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

#[uniffi::export(async_runtime = "tokio")]
impl DocSubscription {
    pub async fn cancel(&self) {
        if let Some(handle) = self.handle.lock().await.take() {
            handle.abort();
            // Ignore the JoinError — we expect Aborted.
            let _ = handle.await;
        }
    }
}

/// Return the node's own NodeId. Exposed as a free function because
/// uniffi-exposed `impl` blocks can only contain async methods (when
/// `async_runtime = "tokio"`); a sync getter doesn't fit there.
#[uniffi::export]
// uniffi needs `Arc<T>` by value across FFI boundaries; clippy would
// rather see `&Arc<T>`. The FFI shape wins.
#[allow(clippy::needless_pass_by_value)]
pub fn node_id(node: Arc<IrohNode>) -> String {
    node.node_id()
}

#[cfg(test)]
mod tests {
    use iroh::endpoint::Connection;
    use iroh::protocol::{AcceptError, ProtocolHandler};
    use iroh_docs::actor::{OpenOpts, SyncHandle};
    use iroh_docs::engine::SyncEvent;
    use iroh_docs::net::{AcceptOutcome, SyncFinished, Timings, handle_connection};
    use iroh_docs::sync::SyncOutcome;

    use super::*;

    /// The endpoint has a pkarr publisher, a DNS lookup and an HTTPS pkarr
    /// lookup, the last so a resolver caching a stale negative answer can't
    /// leave a peer unaddressable. iroh exposes only how many lookups are
    /// registered, not which, so this catches one being dropped but not
    /// one being swapped for another.
    #[tokio::test]
    async fn endpoint_resolves_peers_over_https_as_well_as_dns() {
        let endpoint = endpoint_builder(SecretKey::generate())
            .relay_mode(RelayMode::Disabled)
            .bind()
            .await
            .expect("bind");
        assert_eq!(endpoint.address_lookup().expect("open").len(), 3);
        endpoint.close().await;
    }

    const DIALLED: Origin = Origin::Connect(iroh_docs::engine::SyncReason::DirectJoin);

    fn peer() -> PublicKey {
        SecretKey::generate().public()
    }

    #[test]
    fn a_failed_round_we_dialled_owes_the_peer_and_a_success_settles_it() {
        let mut peers = RedialSet::default();
        let p = peer();
        assert_eq!(
            peers.record_round(
                p,
                &DIALLED,
                RoundOutcome::Failed,
                tokio::time::Instant::now()
            ),
            RoundEffect::Owed
        );
        assert!(peers.owed.contains(&p));
        assert_eq!(
            peers.record_round(
                p,
                &Origin::Accept,
                RoundOutcome::Succeeded,
                tokio::time::Instant::now()
            ),
            RoundEffect::NothingOwed
        );
        assert!(peers.owed.is_empty());
    }

    #[test]
    fn a_failed_round_the_peer_dialled_owes_nothing() {
        let mut peers = RedialSet::default();
        assert_eq!(
            peers.record_round(
                peer(),
                &Origin::Accept,
                RoundOutcome::Failed,
                tokio::time::Instant::now()
            ),
            RoundEffect::NothingOwed
        );
        assert!(peers.owed.is_empty());
    }

    #[test]
    fn forgetting_a_peer_settles_its_debt_and_later_failures_owe_nothing() {
        let mut peers = RedialSet::default();
        let gone = peer();
        let other = peer();
        peers.record_round(
            gone,
            &DIALLED,
            RoundOutcome::Failed,
            tokio::time::Instant::now(),
        );
        peers.record_round(
            other,
            &DIALLED,
            RoundOutcome::Failed,
            tokio::time::Instant::now(),
        );

        peers.forget(gone);
        assert_eq!(peers.owed, HashSet::from([other]));
        assert_eq!(
            peers.record_round(
                gone,
                &DIALLED,
                RoundOutcome::Failed,
                tokio::time::Instant::now()
            ),
            RoundEffect::NothingOwed
        );
        assert_eq!(peers.owed, HashSet::from([other]));
    }

    #[test]
    fn a_forgotten_peer_that_syncs_again_is_owed_after_its_next_failure() {
        let mut peers = RedialSet::default();
        let p = peer();
        peers.forget(p);
        peers.record_round(
            p,
            &Origin::Accept,
            RoundOutcome::Succeeded,
            tokio::time::Instant::now(),
        );
        assert_eq!(
            peers.record_round(
                p,
                &DIALLED,
                RoundOutcome::Failed,
                tokio::time::Instant::now()
            ),
            RoundEffect::Owed
        );
        assert!(peers.owed.contains(&p));
    }

    /// The message iroh-docs gives a round the peer refused because it
    /// doesn't hold the doc. Spelt out here, unlike in [`RoundOutcome::of`],
    /// so a change to it upstream shows up as a failing test.
    const NOT_HOSTED_REASON: &str = "Remote peer aborted sync: NotFound";

    #[test]
    fn a_round_is_classed_by_how_it_ended() {
        assert_eq!(
            RoundOutcome::of(&Ok::<(), String>(())),
            RoundOutcome::Succeeded
        );
        assert_eq!(
            RoundOutcome::of(&Err::<(), _>(NOT_HOSTED_REASON.to_owned())),
            RoundOutcome::NotHosted
        );
        for other in [
            "Remote peer aborted sync: AlreadySyncing",
            "Remote peer aborted sync: InternalServerError",
            "Failed to establish connection",
        ] {
            assert_eq!(
                RoundOutcome::of(&Err::<(), _>(other.to_owned())),
                RoundOutcome::Failed,
                "{other}"
            );
        }
    }

    /// A peer that keeps answering it isn't syncing the doc is owed a
    /// round each time until it has answered so for the give-up time, which
    /// forgets it; later answers owe nothing.
    #[test]
    fn a_peer_that_keeps_refusing_the_doc_is_forgotten() {
        let mut peers = RedialSet::default();
        let gone = peer();
        let first = tokio::time::Instant::now();
        for since in [Duration::ZERO, NOT_HOSTED_GIVE_UP_AFTER / 2] {
            assert_eq!(
                peers.record_round(gone, &DIALLED, RoundOutcome::NotHosted, first + since),
                RoundEffect::Owed
            );
        }
        let at_limit = first + NOT_HOSTED_GIVE_UP_AFTER;
        assert_eq!(
            peers.record_round(gone, &DIALLED, RoundOutcome::NotHosted, at_limit),
            RoundEffect::GaveUp
        );
        assert!(peers.owed.is_empty());
        assert!(peers.forgotten.contains(&gone));
        assert_eq!(
            peers.record_round(gone, &DIALLED, RoundOutcome::NotHosted, at_limit),
            RoundEffect::NothingOwed
        );
    }

    /// However many refusals come at once (a burst of writes each dials),
    /// none gives up on the peer: only time since the first does. Failing
    /// to reach the peer stops that clock, and a refusal of a round the
    /// peer dialled doesn't start it.
    #[test]
    fn only_a_stretch_of_refusals_gives_up_on_a_peer() {
        let mut peers = RedialSet::default();
        let gone = peer();
        let first = tokio::time::Instant::now();
        for _ in 0..100 {
            assert_eq!(
                peers.record_round(gone, &DIALLED, RoundOutcome::NotHosted, first),
                RoundEffect::Owed
            );
        }
        let later = first + NOT_HOSTED_GIVE_UP_AFTER;
        assert_eq!(
            peers.record_round(gone, &DIALLED, RoundOutcome::NotHosted, later),
            RoundEffect::GaveUp
        );

        let back = peer();
        peers.record_round(back, &DIALLED, RoundOutcome::NotHosted, first);
        assert_eq!(
            peers.record_round(back, &DIALLED, RoundOutcome::Failed, first),
            RoundEffect::Owed
        );
        assert_eq!(
            peers.record_round(back, &DIALLED, RoundOutcome::NotHosted, later),
            RoundEffect::Owed,
            "a stretch away starts the clock again"
        );

        let other = peer();
        peers.record_round(other, &Origin::Accept, RoundOutcome::NotHosted, first);
        peers.record_round(other, &DIALLED, RoundOutcome::Failed, first);
        assert_eq!(
            peers.record_round(other, &DIALLED, RoundOutcome::NotHosted, later),
            RoundEffect::Owed,
            "the clock starts at the first refusal of a round we dialled"
        );
    }

    /// A round that succeeds un-forgets a peer given up on and starts its
    /// clock again, before and after giving up alike.
    #[test]
    fn a_round_that_succeeds_starts_the_refusals_over() {
        let mut peers = RedialSet::default();
        let p = peer();
        let first = tokio::time::Instant::now();
        let at_limit = first + NOT_HOSTED_GIVE_UP_AFTER;
        peers.record_round(p, &DIALLED, RoundOutcome::NotHosted, first);
        peers.record_round(p, &DIALLED, RoundOutcome::NotHosted, at_limit);
        assert!(peers.forgotten.contains(&p));

        peers.record_round(p, &Origin::Accept, RoundOutcome::Succeeded, at_limit);
        assert!(!peers.forgotten.contains(&p));
        peers.record_round(p, &DIALLED, RoundOutcome::NotHosted, at_limit);
        peers.record_round(p, &DIALLED, RoundOutcome::Succeeded, at_limit);
        assert_eq!(
            peers.record_round(
                p,
                &DIALLED,
                RoundOutcome::NotHosted,
                at_limit + NOT_HOSTED_GIVE_UP_AFTER
            ),
            RoundEffect::Owed,
            "a success between refusals starts the clock again"
        );
    }

    /// The first round to end after the latest write was stored is re-run
    /// for that write, and no other. One that ended before it, or before
    /// any write, isn't, and doesn't use up the re-run.
    #[test]
    fn the_first_round_to_end_after_a_write_is_rerun_for_it() {
        let mut peers = RedialSet::default();
        let p = peer();
        let write = a_write_time();
        assert!(
            !peers.may_have_missed_write(p, after(write)),
            "no write yet"
        );
        peers.record_write(write);
        assert!(!peers.may_have_missed_write(p, before(write)));
        assert!(peers.may_have_missed_write(p, after(write)));
        assert!(
            !peers.may_have_missed_write(p, after(write)),
            "once per write"
        );

        let next = after(after(write));
        peers.record_write(next);
        assert!(peers.may_have_missed_write(p, after(next)), "a later write");
        peers.record_write(write);
        assert!(
            !peers.may_have_missed_write(p, after(next)),
            "an older write changes nothing"
        );
    }

    /// When a write is in the store, in tests. Any time will do.
    fn a_write_time() -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(1_000)
    }

    fn before(at: SystemTime) -> SystemTime {
        at - Duration::from_secs(1)
    }

    fn after(at: SystemTime) -> SystemTime {
        at + Duration::from_secs(1)
    }

    /// A finished round with `peer`, as the live engine reports it.
    fn round(peer: PublicKey, origin: Origin, succeeded: bool) -> LiveEvent {
        let at = SystemTime::UNIX_EPOCH;
        round_between(peer, origin, succeeded, (at, at))
    }

    /// [`round`], running from `started` to `finished`.
    fn round_between(
        peer: PublicKey,
        origin: Origin,
        succeeded: bool,
        (started, finished): (SystemTime, SystemTime),
    ) -> LiveEvent {
        let details = SyncFinished {
            namespace: TEST_NAMESPACE.into(),
            peer,
            outcome: SyncOutcome::default(),
            timings: Timings::default(),
        };
        LiveEvent::SyncFinished(SyncEvent {
            peer,
            origin,
            started,
            finished,
            result: if succeeded {
                Ok((&details).into())
            } else {
                Err("unreachable".to_owned())
            },
        })
    }

    fn failed_dial(peer: PublicKey) -> LiveEvent {
        round(peer, DIALLED, false)
    }

    fn accepted_round(peer: PublicKey) -> LiveEvent {
        round(peer, Origin::Accept, true)
    }

    /// A round we dialled that the peer refused, not holding the doc.
    fn refused_dial(peer: PublicKey) -> LiveEvent {
        let LiveEvent::SyncFinished(mut sync) = failed_dial(peer) else {
            unreachable!("a round is a SyncFinished");
        };
        sync.result = Err(NOT_HOSTED_REASON.to_owned());
        LiveEvent::SyncFinished(sync)
    }

    /// A live-event stream that yields `events` and then stays open.
    fn then_open(events: Vec<LiveEvent>) -> impl Stream<Item = anyhow::Result<LiveEvent>> + Unpin {
        n0_future::stream::iter(events.into_iter().map(Ok)).chain(n0_future::stream::pending())
    }

    #[tokio::test(start_paused = true)]
    async fn a_join_waits_past_a_failed_round_for_one_that_succeeds() {
        let mut events = then_open(vec![failed_dial(peer()), accepted_round(peer())]);
        wait_for_first_round(&mut events, FIRST_ROUND_DEADLINE)
            .await
            .expect("joined");
    }

    /// A peer away when a join dials it, and back before that dial fails:
    /// the doc's first re-dial reaches it, within the join's own wait.
    #[tokio::test(start_paused = true)]
    async fn a_join_outlasts_an_unanswered_dial_and_one_re_dial() {
        let mut watch = TestWatch::start();
        let (joining, rounds) = mpsc::unbounded_channel();
        let mut events = Box::pin(futures_util::stream::unfold(rounds, async |mut rounds| {
            rounds.recv().await.map(|event| (Ok(event), rounds))
        }));
        let join =
            tokio::spawn(
                async move { wait_for_first_round(&mut events, FIRST_ROUND_DEADLINE).await },
            );
        let p = peer();

        tokio::time::sleep(UNANSWERED_DIAL).await;
        joining.send(failed_dial(p)).expect("still joining");
        watch.report(failed_dial(p)).await;
        tokio::time::sleep(redial_delay(0)).await;
        assert_eq!(watch.dialled_so_far(), [HashSet::from([p])]);

        tokio::time::sleep(REDIALLED_ROUND / 2).await;
        joining
            .send(round(p, DIALLED, true))
            .expect("the join gave up before its re-dial was answered");
        join.await.expect("join task").expect("joined");
    }

    /// A join whose rounds all fail, however soon, fails at its deadline
    /// and names the last failure.
    #[tokio::test(start_paused = true)]
    async fn a_join_whose_rounds_all_fail_names_the_last_failure() {
        let mut events = then_open(vec![failed_dial(peer()), refused_dial(peer())]);
        let started = tokio::time::Instant::now();
        let err = wait_for_first_round(&mut events, FIRST_ROUND_DEADLINE)
            .await
            .expect_err("no round succeeded");
        assert_eq!(started.elapsed(), FIRST_ROUND_DEADLINE);
        let JoinFailure::Unanswered(err) = err else {
            panic!("not taken as unanswered: {err:?}");
        };
        assert!(err.to_string().contains("NotFound"), "{err}");
    }

    #[tokio::test(start_paused = true)]
    async fn a_join_no_round_answers_times_out() {
        let err = wait_for_first_round(&mut then_open(Vec::new()), FIRST_ROUND_DEADLINE)
            .await
            .expect_err("no round finished");
        let JoinFailure::Unanswered(err) = err else {
            panic!("not taken as unanswered: {err:?}");
        };
        assert!(err.to_string().contains("timed out"), "{err}");
    }

    /// The doc's events ending is no peer's silence: waiting for one to come
    /// back wouldn't help.
    #[tokio::test(start_paused = true)]
    async fn a_join_whose_events_end_is_not_unanswered() {
        let mut events = n0_future::stream::empty();
        let err = wait_for_first_round(&mut events, FIRST_ROUND_DEADLINE)
            .await
            .expect_err("no round finished");
        assert!(matches!(err, JoinFailure::Failed(_)), "{err:?}");
    }

    /// The doc a [`TestWatch`] stands for. No doc has this id.
    const TEST_NAMESPACE: [u8; 32] = [0; 32];

    /// Long enough for every step of the re-dial schedule to fall due,
    /// and two steady intervals after that. Tests run it on a paused
    /// clock, so it costs no time.
    fn whole_redial_schedule() -> Duration {
        REDIAL_BACKOFF.iter().sum::<Duration>() + REDIAL_STEADY_INTERVAL * 3
    }

    fn no_dial() -> Vec<HashSet<PublicKey>> {
        Vec::new()
    }

    /// A dial that names nobody, so it reaches the doc's persisted peers.
    fn persisted_peers_only() -> HashSet<PublicKey> {
        HashSet::new()
    }

    /// A re-dial watch on a doc whose rounds and dials are the test's own:
    /// no node, no network. Dials are recorded, never made, so nothing
    /// but the watch itself can produce one.
    struct TestWatch {
        events: mpsc::UnboundedSender<anyhow::Result<LiveEvent>>,
        commands: mpsc::UnboundedSender<RedialCommand>,
        dials: mpsc::UnboundedReceiver<(Duration, HashSet<PublicKey>)>,
        _watch: AbortOnDropHandle<()>,
    }

    impl TestWatch {
        fn start() -> Self {
            let (events, rounds) = mpsc::unbounded_channel();
            let (commands, received) = mpsc::unbounded_channel();
            let (dialled, dials) = mpsc::unbounded_channel();
            let started = tokio::time::Instant::now();
            let start_sync = move |owed: Vec<EndpointAddr>| {
                let peers = owed.into_iter().map(|addr| addr.id).collect();
                dialled
                    .send((started.elapsed(), peers))
                    .expect("the test outlives the watch");
                std::future::ready(Ok(()))
            };
            let rounds = Box::pin(futures_util::stream::unfold(rounds, async |mut rounds| {
                rounds.recv().await.map(|event| (event, rounds))
            }));
            let watch = tokio::spawn(watch_redial(
                TEST_NAMESPACE.into(),
                start_sync,
                rounds,
                received,
            ));
            Self {
                events,
                commands,
                dials,
                _watch: AbortOnDropHandle::new(watch),
            }
        }

        /// Hand the watch an event and let it act on it.
        async fn report(&self, event: LiveEvent) {
            self.events.send(Ok(event)).expect("watch is running");
            settle().await;
        }

        /// Tell the watch a write was in the store by `at`, with no round in
        /// the doc ended lately, and see it dial the persisted peers at once.
        async fn wrote(&mut self, at: SystemTime) {
            assert_eq!(self.dialled_after_settling().await, no_dial());
            self.command(RedialCommand::Wrote(at)).await;
            assert_eq!(self.dialled_so_far(), [persisted_peers_only()]);
        }

        /// Every peer dialled once a dial just asked for has come due, one
        /// set per dial.
        async fn dialled_after_settling(&mut self) -> Vec<HashSet<PublicKey>> {
            assert_eq!(self.dialled_so_far(), no_dial());
            tokio::time::sleep(ROUND_SETTLE_DELAY).await;
            self.dialled_so_far()
        }

        /// Every peer dialled so far, one set per dial.
        fn dialled_so_far(&mut self) -> Vec<HashSet<PublicKey>> {
            self.dials_so_far().into_iter().map(|(_, to)| to).collect()
        }

        /// Forget `peer` and let the watch act on it.
        async fn forget(&self, peer: PublicKey) {
            self.command(RedialCommand::Forget(peer)).await;
        }

        /// Tell the watch the network changed and let it act on it.
        async fn network_changed(&self) {
            self.command(RedialCommand::NetworkChanged).await;
        }

        async fn command(&self, command: RedialCommand) {
            self.commands.send(command).expect("watch is running");
            settle().await;
        }

        /// Every dial made so far: how long after the watch started, and
        /// to whom.
        fn dials_so_far(&mut self) -> Vec<(Duration, HashSet<PublicKey>)> {
            let mut dials = Vec::new();
            while let Ok(dial) = self.dials.try_recv() {
                dials.push(dial);
            }
            dials
        }

        /// Run the clock over the whole re-dial schedule and return every
        /// dial made: how long after the watch started, and to whom.
        async fn dials_over_the_schedule(&mut self) -> Vec<(Duration, HashSet<PublicKey>)> {
            tokio::time::sleep(whole_redial_schedule()).await;
            self.dials_so_far()
        }
    }

    /// Let the watch drain its queues. On a paused clock a sleep returns
    /// only once every other task is idle.
    async fn settle() {
        tokio::time::sleep(Duration::from_millis(1)).await;
    }

    /// Where a test's log lines go.
    #[derive(Clone, Default)]
    struct LogLines(Arc<std::sync::Mutex<Vec<u8>>>);

    impl LogLines {
        /// Keeps what this thread logs until the guards are dropped.
        fn capture() -> (Self, (tracing::Dispatch, tracing::subscriber::DefaultGuard)) {
            let lines = Self::default();
            let sink = lines.clone();
            // With one subscriber alive, `tracing` decides whether a line is
            // ever logged by the thread that reaches it first, which may be
            // another test's, with no subscriber. With two it asks them all.
            let second = tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default());
            let logging = tracing::subscriber::set_default(
                tracing_subscriber::fmt()
                    .with_max_level(tracing::Level::TRACE)
                    .with_ansi(false)
                    .with_writer(move || sink.clone())
                    .finish(),
            );
            (lines, (second, logging))
        }

        fn text(&self) -> String {
            String::from_utf8(self.0.lock().expect("log").clone()).expect("text")
        }
    }

    impl std::io::Write for LogLines {
        fn write(&mut self, line: &[u8]) -> std::io::Result<usize> {
            self.0.lock().expect("log").extend_from_slice(line);
            Ok(line.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// A full doc id is enough to ask a peer for the doc, so the watch names
    /// its doc in the log by a short form only: re-dialling after a network
    /// change, re-dialling on the schedule, dialling for a write and giving
    /// up on a peer.
    #[tokio::test(start_paused = true)]
    async fn the_re_dial_watch_logs_no_full_doc_id() {
        let (lines, _logging) = LogLines::capture();
        let mut watch = TestWatch::start();
        let p = peer();
        watch.wrote(a_write_time()).await;
        watch.network_changed().await;
        watch.report(refused_dial(p)).await;
        tokio::time::sleep(NOT_HOSTED_GIVE_UP_AFTER).await;
        watch.report(refused_dial(p)).await;

        let log = lines.text();
        for line in [
            "for a local write",
            "after a network change",
            "owed a sync round",
            "no longer re-dialling",
        ] {
            assert!(log.contains(line), "nothing logged {line:?}:\n{log}");
        }
        let doc = NamespaceId::from(TEST_NAMESPACE);
        assert!(log.contains(&doc.fmt_short()), "{log}");
        assert!(!log.contains(&doc.to_string()), "{log}");
    }

    /// The first round with a peer to succeed once a write is stored is run
    /// again with that peer after [`ROUND_SETTLE_DELAY`], and only once for that
    /// write. A round that ended before the write, run first, doesn't use up
    /// that re-run, and the schedule stays idle.
    #[tokio::test(start_paused = true)]
    async fn the_first_round_to_succeed_after_a_write_is_run_again_once() {
        let mut watch = TestWatch::start();
        let (p, other) = (peer(), peer());
        let write = a_write_time();
        let across = (before(write), after(write));
        watch.wrote(write).await;

        let ended_before = (before(before(write)), before(write));
        watch
            .report(round_between(p, DIALLED, true, ended_before))
            .await;
        assert_eq!(watch.dialled_after_settling().await, no_dial());

        watch
            .report(round_between(p, Origin::Accept, true, across))
            .await;
        assert_eq!(watch.dialled_after_settling().await, [HashSet::from([p])]);

        let since = (after(write), after(after(write)));
        watch.report(round_between(p, DIALLED, true, across)).await;
        watch.report(round_between(p, DIALLED, true, since)).await;
        assert_eq!(watch.dialled_after_settling().await, no_dial());

        // Said to have started after the write, which can be the start of a
        // later round the peer refused while this one was still running.
        watch
            .report(round_between(other, DIALLED, true, since))
            .await;
        assert_eq!(
            watch.dialled_after_settling().await,
            [HashSet::from([other])]
        );
        assert_eq!(watch.dials_over_the_schedule().await, []);
    }

    /// Peers whose rounds end close together are run again in one dial, a
    /// full [`ROUND_SETTLE_DELAY`] after the last of them, and without one forgotten
    /// meanwhile.
    #[tokio::test(start_paused = true)]
    async fn rounds_to_run_again_go_in_one_dial() {
        let mut watch = TestWatch::start();
        let (first, last, gone) = (peer(), peer(), peer());
        let write = a_write_time();
        let across = (before(write), after(write));
        watch.wrote(write).await;
        for p in [first, gone] {
            watch.report(round_between(p, DIALLED, true, across)).await;
        }
        tokio::time::sleep(ROUND_SETTLE_DELAY / 2).await;
        watch
            .report(round_between(last, DIALLED, true, across))
            .await;
        watch.forget(gone).await;
        tokio::time::sleep(ROUND_SETTLE_DELAY / 2).await;
        assert_eq!(
            watch.dialled_after_settling().await,
            [HashSet::from([first, last])]
        );
    }

    /// A round that ends while a re-run waits starts the wait over, whoever
    /// it was with, but not past [`ROUND_SETTLE_LATEST`].
    #[tokio::test(start_paused = true)]
    async fn a_round_ending_meanwhile_puts_a_rerun_off_only_so_far() {
        let mut watch = TestWatch::start();
        let (p, dialler) = (peer(), peer());
        let write = a_write_time();
        let across = (before(write), after(write));
        watch.wrote(write).await;
        watch.report(round_between(p, DIALLED, true, across)).await;
        tokio::time::sleep(ROUND_SETTLE_DELAY / 2).await;
        watch.report(round_between(p, DIALLED, true, across)).await;
        tokio::time::sleep(ROUND_SETTLE_DELAY / 2).await;
        assert_eq!(watch.dialled_after_settling().await, [HashSet::from([p])]);

        let next = after(after(write));
        watch.wrote(next).await;
        let asked = tokio::time::Instant::now();
        let across = (before(next), after(next));
        watch.report(round_between(p, DIALLED, true, across)).await;
        while watch.dialled_so_far().is_empty() {
            assert!(
                asked.elapsed() <= ROUND_SETTLE_LATEST + ROUND_SETTLE_DELAY,
                "the re-run was put off for good"
            );
            tokio::time::sleep(ROUND_SETTLE_DELAY / 2).await;
            watch
                .report(round_between(dialler, Origin::Accept, true, across))
                .await;
        }
        assert!(
            asked.elapsed() >= ROUND_SETTLE_LATEST,
            "the rounds put it off"
        );
    }

    /// A failed round that was running when a write was stored starts no
    /// re-run of its own: an unreachable peer is the owed schedule's to re-dial.
    #[tokio::test(start_paused = true)]
    async fn a_failed_round_at_a_write_is_left_to_the_schedule() {
        let mut watch = TestWatch::start();
        let away = peer();
        let write = a_write_time();
        watch.wrote(write).await;
        watch
            .report(round_between(
                away,
                DIALLED,
                false,
                (before(write), after(write)),
            ))
            .await;
        assert_eq!(watch.dialled_so_far(), no_dial());
        tokio::time::sleep(REDIAL_BACKOFF[0]).await;
        assert_eq!(watch.dialled_so_far(), [HashSet::from([away])]);
    }

    /// A write and the outcome of a round that missed it, queued together,
    /// still re-run the round: the watch reads the write first.
    #[tokio::test(start_paused = true)]
    async fn a_write_is_read_before_a_round_queued_with_it() {
        let mut watch = TestWatch::start();
        let p = peer();
        let write = a_write_time();
        watch
            .events
            .send(Ok(round_between(
                p,
                Origin::Accept,
                true,
                (before(write), after(write)),
            )))
            .expect("watch is running");
        watch
            .commands
            .send(RedialCommand::Wrote(write))
            .expect("watch is running");
        settle().await;
        assert_eq!(watch.dialled_after_settling().await, [HashSet::from([p])]);
    }

    /// A write made just after a round ends isn't dialled for until the peer
    /// has had time to note the round's end, and more such writes share the
    /// dial.
    #[tokio::test(start_paused = true)]
    async fn a_write_just_after_a_round_waits_to_be_dialled_for() {
        let mut watch = TestWatch::start();
        let write = a_write_time();
        let ended_before = (before(before(write)), before(write));
        watch
            .report(round_between(peer(), DIALLED, true, ended_before))
            .await;
        watch.command(RedialCommand::Wrote(write)).await;
        watch.command(RedialCommand::Wrote(after(write))).await;
        assert_eq!(
            watch.dialled_after_settling().await,
            [persisted_peers_only()]
        );
        assert_eq!(watch.dials_over_the_schedule().await, []);
    }

    /// So does a write the watch reads of before it reads that the round
    /// ended.
    #[tokio::test(start_paused = true)]
    async fn a_write_waits_for_a_round_whose_end_is_still_queued() {
        let mut watch = TestWatch::start();
        let write = a_write_time();
        let ended_before = (before(before(write)), before(write));
        watch
            .events
            .send(Ok(round_between(peer(), DIALLED, true, ended_before)))
            .expect("watch is running");
        watch.command(RedialCommand::Wrote(write)).await;
        assert_eq!(
            watch.dialled_after_settling().await,
            [persisted_peers_only()]
        );
    }

    /// How long the peer in the test below goes on refusing rounds: about
    /// the longest a peer was measured to take to note a round's end.
    const PEER_NOTES_END_AFTER: Duration = Duration::from_millis(260);
    const _: () = assert!(PEER_NOTES_END_AFTER.as_millis() < ROUND_SETTLE_DELAY.as_millis());

    /// How long the test below waits for the write. iroh-docs never dials
    /// again for one whose dial was refused, so a longer wait proves no more.
    const REFUSED_WRITE_WAIT: Duration = Duration::from_secs(10);

    /// A doc's peer that isn't a node, so no gossip reaches it. It accepts
    /// its first round and refuses others as already syncing for
    /// [`PEER_NOTES_END_AFTER`], as a peer slow to note a round's end does.
    #[derive(Clone, Debug)]
    struct SlowToNoteRoundEnd {
        replica: SyncHandle,
        first_round: Arc<std::sync::OnceLock<tokio::time::Instant>>,
        /// How many entries each round it accepted brought it.
        received: mpsc::UnboundedSender<usize>,
    }

    impl ProtocolHandler for SlowToNoteRoundEnd {
        async fn accept(&self, connection: Connection) -> std::result::Result<(), AcceptError> {
            let answer = |_, _| {
                let is_first = self.first_round.get().is_none();
                let first_round = self.first_round.get_or_init(tokio::time::Instant::now);
                let is_busy = !is_first && first_round.elapsed() < PEER_NOTES_END_AFTER;
                std::future::ready(if is_busy {
                    AcceptOutcome::Reject(AbortReason::AlreadySyncing)
                } else {
                    AcceptOutcome::Allow
                })
            };
            if let Ok(round) =
                handle_connection(self.replica.clone(), connection.clone(), answer, None).await
            {
                // The test may be over.
                let _ = self.received.send(round.outcome.num_recv);
            }
            // The dialler closes it, once it has read the answer.
            connection.closed().await;
            Ok(())
        }
    }

    /// How long the tests below give an entry to cross once every refusal is
    /// over. Nothing is left to wait for by then but the round itself.
    const AFTER_REFUSAL_WAIT: Duration = Duration::from_secs(30);

    /// Which of the rounds the node dials its peer answers as already syncing.
    #[derive(Clone, Copy, Debug)]
    enum Refuses {
        /// None: the control.
        None,
        /// The second only, as a peer still noting the end of the first does.
        Second,
    }

    /// A doc's peer that isn't a node, so no gossip reaches it and every round
    /// it dials is the test's own.
    #[derive(Clone, Debug)]
    struct RefusingPeer {
        replica: SyncHandle,
        refuses: Refuses,
        dialled: Arc<std::sync::atomic::AtomicUsize>,
        /// Told of each round dialled to it: how many entries an accepted one
        /// brought, or `None` for one it refused.
        answered: mpsc::UnboundedSender<Option<usize>>,
    }

    impl ProtocolHandler for RefusingPeer {
        async fn accept(&self, connection: Connection) -> std::result::Result<(), AcceptError> {
            let answer = |_, _| {
                let before = self
                    .dialled
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let refused = matches!(self.refuses, Refuses::Second) && before == 1;
                std::future::ready(if refused {
                    AcceptOutcome::Reject(AbortReason::AlreadySyncing)
                } else {
                    AcceptOutcome::Allow
                })
            };
            let round =
                handle_connection(self.replica.clone(), connection.clone(), answer, None).await;
            // The test may be over.
            let _ = self.answered.send(round.ok().map(|r| r.outcome.num_recv));
            // The dialler closes it, once it has read the answer.
            connection.closed().await;
            Ok(())
        }
    }

    /// A node and a peer sharing a doc. The node has run one round with the
    /// peer and dialled a second, which the peer answered as `refuses` says.
    struct AfterSecondRound {
        node: Arc<IrohNode>,
        doc_id: String,
        namespace: NamespaceId,
        peer: Endpoint,
        replica: SyncHandle,
        answered: mpsc::UnboundedReceiver<Option<usize>>,
        router: Router,
        _dirs: (tempfile::TempDir, tempfile::TempDir),
    }

    /// The node's id sorts below the peer's. Of two devices dialling each
    /// other iroh-docs keeps the dial of the one with the lower id, so while
    /// that one counts a round of its own as running it refuses the other's.
    async fn after_second_round(refuses: Refuses) -> AfterSecondRound {
        let dirs = (
            tempfile::tempdir().expect("blob tempdir"),
            tempfile::tempdir().expect("doc tempdir"),
        );
        let node = bind_loopback_for_test(NodeConfig {
            identity: Identity::generate(),
            blob_dir: dirs.0.path().to_string_lossy().into_owned(),
            doc_dir: dirs.1.path().to_string_lossy().into_owned(),
            relay_urls: vec![],
        })
        .await
        .expect("bind");
        let peer_secret = loop {
            let secret = SecretKey::generate();
            if secret.public().as_bytes() > node.endpoint.id().as_bytes() {
                break secret;
            }
        };
        let doc_id = node.create_doc().await.expect("create doc");
        let ticket: DocTicket = node
            .share_doc(doc_id.clone(), true)
            .await
            .expect("share")
            .parse()
            .expect("ticket");

        let replica = SyncHandle::spawn(iroh_docs::store::Store::memory(), None, "peer".into());
        let namespace = replica
            .import_namespace(ticket.capability)
            .await
            .expect("import");
        replica
            .open(namespace, OpenOpts::default().sync())
            .await
            .expect("open");
        let peer = loopback_endpoint_builder(peer_secret)
            .expect("builder")
            .bind()
            .await
            .expect("bind peer");
        add_to_loopback_lookup(&peer);
        let (told, mut answered) = mpsc::unbounded_channel();
        let router = Router::builder(peer.clone())
            .accept(
                DOCS_ALPN,
                RefusingPeer {
                    replica: replica.clone(),
                    refuses,
                    dialled: Arc::default(),
                    answered: told,
                },
            )
            .spawn();

        let doc = node.get_doc(&doc_id).await.expect("doc");
        let mut events = doc.subscribe().await.expect("events");
        // The second stands in for the round iroh-docs dials by itself with a
        // new gossip neighbour, which no wait of ours puts off.
        for _ in 0..2 {
            doc.start_sync(vec![EndpointAddr::new(peer.id())])
                .await
                .expect("start sync");
            let answer = tokio::time::timeout(LOCAL_ROUND_WAIT, answered.recv())
                .await
                .expect("the peer is dialled")
                .expect("the peer is up");
            if answer.is_some() {
                assert_eq!(
                    next_round_with(&mut events, peer.id(), LOCAL_ROUND_WAIT).await,
                    Some(RoundOutcome::Succeeded)
                );
            }
        }
        // The node has read the last answer and any write is well clear of it.
        tokio::time::sleep(ROUND_SETTLE_LATEST).await;
        AfterSecondRound {
            node,
            doc_id,
            namespace,
            peer,
            replica,
            answered,
            router,
            _dirs: dirs,
        }
    }

    impl AfterSecondRound {
        /// Whether an entry the node writes now reaches the peer in time.
        async fn own_write_crosses(&mut self) -> bool {
            self.node
                .set_entry(
                    self.doc_id.clone(),
                    b"from the node".to_vec(),
                    b"1".to_vec(),
                )
                .await
                .expect("write");
            tokio::time::timeout(AFTER_REFUSAL_WAIT, async {
                while self
                    .answered
                    .recv()
                    .await
                    .expect("the peer is up")
                    .is_none_or(|entries| entries == 0)
                {}
            })
            .await
            .is_ok()
        }

        /// Whether an entry the peer writes now reaches the node in time, with
        /// the peer dialling until it does.
        async fn peers_write_crosses(&self) -> bool {
            let author = self
                .replica
                .import_author(iroh_docs::Author::from_bytes(&[7; 32]))
                .await
                .expect("author");
            let (key, content) = (b"from the peer", b"1");
            self.replica
                .insert_local(
                    self.namespace,
                    author,
                    key.to_vec().into(),
                    iroh_blobs::Hash::new(content),
                    content.len() as u64,
                )
                .await
                .expect("write");
            tokio::time::timeout(AFTER_REFUSAL_WAIT, async {
                // The node's store, not the round's outcome: a round the node
                // dialled may have carried it first.
                while !holds_entry(&self.node, self.namespace, key).await {
                    // Refused or failed, it is dialled again.
                    let _ = iroh_docs::net::connect_and_sync(
                        &self.peer,
                        &self.replica,
                        self.namespace,
                        EndpointAddr::new(self.node.endpoint.id()),
                        None,
                    )
                    .await;
                    tokio::time::sleep(ROUND_SETTLE_DELAY).await;
                }
            })
            .await
            .is_ok()
        }

        async fn shutdown(self) {
            self.node.shutdown().await.expect("shutdown");
            self.router.shutdown().await.expect("peer shutdown");
        }
    }

    /// The control for the two tests below: with no refusal, both cross.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn with_no_round_refused_writes_cross_both_ways() {
        let mut pair = after_second_round(Refuses::None).await;
        let (own, peers) = (
            pair.own_write_crosses().await,
            pair.peers_write_crosses().await,
        );
        pair.shutdown().await;
        assert!(own, "the node's write never reached the peer");
        assert!(peers, "the peer's write never reached the node");
    }

    /// One round refused as already syncing doesn't keep the node's later
    /// writes from a peer that would take them.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_write_crosses_after_the_peer_refused_a_round() {
        let mut pair = after_second_round(Refuses::Second).await;
        let arrived = pair.own_write_crosses().await;
        pair.shutdown().await;
        assert!(arrived, "the node's write never reached the peer");
    }

    /// Nor does it have the node refuse that peer's own rounds from then on.
    /// The peer can do nothing about it: it dials, and is turned away.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_peers_write_arrives_after_the_peer_refused_a_round() {
        let pair = after_second_round(Refuses::Second).await;
        let arrived = pair.peers_write_crosses().await;
        pair.shutdown().await;
        assert!(arrived, "the peer's write never reached the node");
    }

    /// A write made just as a round ends reaches a peer that hasn't noted the
    /// end yet. Dialled at once, the peer refuses, iroh-docs doesn't dial
    /// again, and with no gossip between the two the write waits for a round
    /// that nothing here starts.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_write_as_a_round_ends_reaches_a_peer_slow_to_note_the_end() {
        let (blob_dir, doc_dir) = (
            tempfile::tempdir().expect("blob tempdir"),
            tempfile::tempdir().expect("doc tempdir"),
        );
        let writer = bind_loopback_for_test(NodeConfig {
            identity: Identity::generate(),
            blob_dir: blob_dir.path().to_string_lossy().into_owned(),
            doc_dir: doc_dir.path().to_string_lossy().into_owned(),
            relay_urls: vec![],
        })
        .await
        .expect("bind");
        let doc_id = writer.create_doc().await.expect("create doc");
        let ticket: DocTicket = writer
            .share_doc(doc_id.clone(), true)
            .await
            .expect("share")
            .parse()
            .expect("ticket");

        let replica = SyncHandle::spawn(iroh_docs::store::Store::memory(), None, "peer".into());
        let namespace = replica
            .import_namespace(ticket.capability)
            .await
            .expect("import");
        replica
            .open(namespace, OpenOpts::default().sync())
            .await
            .expect("open");
        let endpoint = loopback_endpoint_builder(SecretKey::generate())
            .expect("builder")
            .bind()
            .await
            .expect("bind peer");
        add_to_loopback_lookup(&endpoint);
        let peer = endpoint.id();
        let (received, mut rounds) = mpsc::unbounded_channel();
        let router = Router::builder(endpoint)
            .accept(
                DOCS_ALPN,
                SlowToNoteRoundEnd {
                    replica,
                    first_round: Arc::default(),
                    received,
                },
            )
            .spawn();

        let doc = writer.get_doc(&doc_id).await.expect("doc");
        let mut events = doc.subscribe().await.expect("events");
        doc.start_sync(vec![EndpointAddr::new(peer)])
            .await
            .expect("start sync");
        assert_eq!(
            next_round_with(&mut events, peer, LOCAL_ROUND_WAIT).await,
            Some(RoundOutcome::Succeeded)
        );
        writer
            .set_entry(doc_id, b"as the round ends".to_vec(), b"1".to_vec())
            .await
            .expect("write");
        let arrived = tokio::time::timeout(REFUSED_WRITE_WAIT, async {
            while rounds.recv().await.expect("the peer is up") == 0 {}
        })
        .await
        .is_ok();

        writer.shutdown().await.expect("shutdown");
        router.shutdown().await.expect("peer shutdown");
        assert!(arrived, "the write never reached the peer");
    }

    #[tokio::test(start_paused = true)]
    async fn an_owed_peer_is_redialled_on_the_whole_schedule() {
        let mut watch = TestWatch::start();
        let away = peer();
        watch.report(failed_dial(away)).await;

        let mut due = Duration::ZERO;
        let expected: Vec<_> = REDIAL_BACKOFF
            .into_iter()
            .chain([REDIAL_STEADY_INTERVAL; 2])
            .map(|delay| {
                due += delay;
                (due, HashSet::from([away]))
            })
            .collect();
        let dials = watch.dials_over_the_schedule().await;
        assert_eq!(dials[..expected.len()], expected);
    }

    /// Forgetting a peer already owed a round stops its re-dials, later
    /// failed rounds start none, and a round with it that succeeds makes
    /// it worth re-dialling again.
    #[tokio::test(start_paused = true)]
    async fn a_forgotten_peer_is_not_redialled_until_it_syncs_again() {
        let mut watch = TestWatch::start();
        let gone = peer();
        watch.report(failed_dial(gone)).await;
        watch.forget(gone).await;
        assert_eq!(watch.dials_over_the_schedule().await, []);

        watch.report(failed_dial(gone)).await;
        assert_eq!(watch.dials_over_the_schedule().await, []);

        watch.report(accepted_round(gone)).await;
        watch.report(failed_dial(gone)).await;
        assert_ne!(watch.dials_over_the_schedule().await, []);
    }

    /// A peer that answers each re-dial by refusing the doc is re-dialled
    /// on the schedule until it has refused for the give-up time, then no
    /// more, while another owed peer goes on being re-dialled.
    #[tokio::test(start_paused = true)]
    async fn a_peer_that_keeps_refusing_the_doc_stops_being_redialled() {
        let mut watch = TestWatch::start();
        let (gone, away) = (peer(), peer());
        let first = tokio::time::Instant::now();
        let mut attempt = 0;
        loop {
            watch.report(refused_dial(gone)).await;
            if first.elapsed() >= NOT_HOSTED_GIVE_UP_AFTER {
                break;
            }
            tokio::time::sleep(redial_delay(attempt)).await;
            settle().await;
            assert_eq!(
                watch.dialled_so_far(),
                [HashSet::from([gone])],
                "refusal {attempt} is answered by a re-dial on the schedule"
            );
            attempt += 1;
        }
        assert!(
            attempt > REDIAL_BACKOFF.len(),
            "backed off before giving up"
        );
        assert_eq!(watch.dials_over_the_schedule().await, []);

        watch.report(failed_dial(away)).await;
        let dials = watch.dials_over_the_schedule().await;
        assert_ne!(dials, []);
        assert!(dials.iter().all(|(_, to)| *to == HashSet::from([away])));
    }

    /// Forgetting one peer leaves the others' re-dials alone, and the
    /// forgotten one out of them.
    #[tokio::test(start_paused = true)]
    async fn forgetting_one_peer_keeps_redialling_the_others() {
        let mut watch = TestWatch::start();
        let (gone, away) = (peer(), peer());
        watch.report(failed_dial(gone)).await;
        watch.report(failed_dial(away)).await;
        watch.forget(gone).await;

        let dials = watch.dials_over_the_schedule().await;
        assert_ne!(dials, []);
        assert!(dials.iter().all(|(_, to)| *to == HashSet::from([away])));
    }

    /// A network change dials straight away, with no peer owed: the doc's
    /// persisted peers are what `start_sync` re-joins.
    #[tokio::test(start_paused = true)]
    async fn a_network_change_dials_at_once_with_nothing_owed() {
        let mut watch = TestWatch::start();
        watch.network_changed().await;
        assert_eq!(watch.dials_so_far(), [(Duration::ZERO, HashSet::new())]);
        assert_eq!(
            watch.dials_over_the_schedule().await,
            [],
            "and no re-dials follow"
        );
    }

    /// A network change re-dials an owed peer at once and starts the
    /// schedule over, so a peer deep in the steady interval is tried again
    /// after the first short step, not minutes later.
    #[tokio::test(start_paused = true)]
    async fn a_network_change_starts_the_schedule_over() {
        let mut watch = TestWatch::start();
        let away = peer();
        watch.report(failed_dial(away)).await;
        tokio::time::sleep(whole_redial_schedule()).await;
        watch.dials_so_far();
        let changed_at = whole_redial_schedule() + Duration::from_millis(1);

        watch.network_changed().await;
        watch.report(failed_dial(away)).await;
        tokio::time::sleep(REDIAL_BACKOFF[0]).await;

        let since: Vec<_> = watch
            .dials_so_far()
            .into_iter()
            .map(|(at, to)| {
                (
                    at.checked_sub(changed_at)
                        .expect("dialled after the change"),
                    to,
                )
            })
            .collect();
        let owed = HashSet::from([away]);
        assert_eq!(
            since,
            [
                (Duration::ZERO, owed.clone()),
                (REDIAL_BACKOFF[0] + Duration::from_millis(1), owed)
            ]
        );
    }

    /// The node hands a network change to every joined doc's watch.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn network_change_reaches_every_docs_redial_watch() {
        let (node, _blobs, _docs) = bind_test_node().await;
        let mut received = Vec::new();
        for _ in 0..2 {
            let doc_id = node.create_doc().await.expect("create doc");
            let namespace: NamespaceId = doc_id.parse().expect("doc id");
            let (commands, rx) = mpsc::unbounded_channel();
            node.joined
                .lock()
                .await
                .get_mut(&namespace)
                .expect("joined")
                .commands = commands;
            received.push(rx);
        }

        node.network_change().await;
        for rx in &mut received {
            assert_eq!(
                rx.try_recv().expect("handed over"),
                RedialCommand::NetworkChanged
            );
        }
        node.shutdown().await.expect("shutdown");
        node.network_change().await;
    }

    /// The node hands a forgotten peer to the watch of the doc it names.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn forget_peer_reaches_the_docs_redial_watch() {
        let (node, _blobs, _docs) = bind_test_node().await;
        let doc_id = node.create_doc().await.expect("create doc");
        let other_doc = node.create_doc().await.expect("create doc");
        let namespace: NamespaceId = doc_id.parse().expect("doc id");
        let (commands, mut forgotten) = mpsc::unbounded_channel();
        node.joined
            .lock()
            .await
            .get_mut(&namespace)
            .expect("joined")
            .commands = commands;

        let (gone, elsewhere) = (peer(), peer());
        node.forget_peer(other_doc, elsewhere.to_string())
            .await
            .expect("forget in the other doc");
        node.forget_peer(doc_id, gone.to_string())
            .await
            .expect("forget");
        assert_eq!(
            forgotten.try_recv().expect("handed over"),
            RedialCommand::Forget(gone)
        );
        assert!(forgotten.try_recv().is_err(), "and nothing else");
        node.shutdown().await.expect("shutdown");
    }

    async fn bind_test_node() -> (Arc<IrohNode>, tempfile::TempDir, tempfile::TempDir) {
        let blob_dir = tempfile::tempdir().expect("blob tempdir");
        let doc_dir = tempfile::tempdir().expect("doc tempdir");
        let node = bind_node_in(&blob_dir, &doc_dir, Identity::generate(), BLOB_GC_INTERVAL).await;
        (node, blob_dir, doc_dir)
    }

    /// Bind a node on given store directories with the blob sweep on a
    /// given schedule; binding twice on the same directories with the
    /// same identity brings "the same device" back.
    async fn bind_node_in(
        blob_dir: &tempfile::TempDir,
        doc_dir: &tempfile::TempDir,
        identity: Identity,
        gc_interval: Duration,
    ) -> Arc<IrohNode> {
        IrohNode::bind_with_gc_interval(
            NodeConfig {
                identity,
                blob_dir: blob_dir.path().to_string_lossy().into_owned(),
                doc_dir: doc_dir.path().to_string_lossy().into_owned(),
                relay_urls: vec![],
            },
            gc_interval,
        )
        .await
        .expect("bind")
    }

    /// A sweep schedule short enough to watch several sweeps in a test.
    const TEST_GC_INTERVAL: Duration = Duration::from_millis(100);

    /// How long a test waits for a sweep to delete something: many
    /// [`TEST_GC_INTERVAL`]s.
    const SWEEP_WAIT: Duration = Duration::from_secs(10);

    async fn holds_content(node: &IrohNode, hash: &str) -> bool {
        let hash: iroh_blobs::Hash = hash.parse().expect("hash");
        node.blobs_store
            .has(hash)
            .await
            .expect("blob store answers")
    }

    /// Wait up to [`SWEEP_WAIT`] for a sweep to delete `hash`.
    async fn swept(node: &IrohNode, hash: &str) -> bool {
        tokio::time::timeout(SWEEP_WAIT, async {
            while holds_content(node, hash).await {
                tokio::time::sleep(TEST_GC_INTERVAL).await;
            }
        })
        .await
        .is_ok()
    }

    /// Each save replaces the vault's blob; the replaced one is referred
    /// to by nothing and must be swept, or the store grows by a vault
    /// file per save. The current one must survive.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_sweep_deletes_replaced_content_and_keeps_the_current() {
        let blob_dir = tempfile::tempdir().expect("blob tempdir");
        let doc_dir = tempfile::tempdir().expect("doc tempdir");
        let node = bind_node_in(&blob_dir, &doc_dir, Identity::generate(), TEST_GC_INTERVAL).await;
        let doc_id = node.create_doc().await.expect("create doc");
        let replaced = node
            .set_entry(doc_id.clone(), b"vault".to_vec(), b"first save".to_vec())
            .await
            .expect("first save");
        let current = node
            .set_entry(doc_id, b"vault".to_vec(), b"second save".to_vec())
            .await
            .expect("second save");

        assert!(
            swept(&node, &replaced).await,
            "the replaced content is swept"
        );
        assert!(
            holds_content(&node, &current).await,
            "the current content stays"
        );
        node.shutdown().await.expect("shutdown");
    }

    /// A sweep schedule with no pause between sweeps, so writes land in
    /// every part of one.
    const BACK_TO_BACK_SWEEPS: Duration = Duration::from_millis(1);
    /// How many own writes a test makes under back-to-back sweeps: enough
    /// that many of them land inside a sweep.
    const WRITES_UNDER_SWEEPS: usize = 3_000;
    /// How big each is: an account record's size.
    const RECORD_BYTES: usize = 7_000;
    /// How long those writes may take, at most.
    const WRITES_UNDER_SWEEPS_WAIT: Duration = Duration::from_secs(180);

    /// Every own write keeps its content, whatever point of a sweep it
    /// lands at: the doc names it, and nobody else has it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn an_own_write_made_during_a_sweep_keeps_its_content() {
        let blob_dir = tempfile::tempdir().expect("blob tempdir");
        let doc_dir = tempfile::tempdir().expect("doc tempdir");
        let node = bind_node_in(
            &blob_dir,
            &doc_dir,
            Identity::generate(),
            BACK_TO_BACK_SWEEPS,
        )
        .await;
        let doc_id = node.create_doc().await.expect("create doc");
        let written = tokio::time::timeout(WRITES_UNDER_SWEEPS_WAIT, async {
            let mut written = Vec::with_capacity(WRITES_UNDER_SWEEPS);
            for n in 0..WRITES_UNDER_SWEEPS {
                let mut value = vec![0x5a; RECORD_BYTES];
                value[..8].copy_from_slice(&(n as u64).to_be_bytes());
                let hash = node
                    .set_entry(doc_id.clone(), n.to_be_bytes().to_vec(), value)
                    .await
                    .expect("write");
                written.push(hash);
            }
            written
        })
        .await
        .expect("the writes finish in time");
        let mut lost = Vec::new();
        for (n, hash) in written.iter().enumerate() {
            if !holds_content(&node, hash).await {
                lost.push(n);
            }
        }
        node.shutdown().await.expect("shutdown");
        assert_eq!(
            lost,
            Vec::<usize>::new(),
            "own writes whose content was swept"
        );
    }

    /// How many times a test writes a key back to content it replaced.
    const REWRITES_UNDER_SWEEPS: usize = 1_500;

    /// A write of content the store still holds from a replaced save, which
    /// nothing refers to any more, keeps it too, whatever point of a sweep
    /// it lands at. The test counts the writes that found their content
    /// still stored just before, so it fails if it never met that case.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn an_own_write_of_content_already_stored_keeps_it() {
        let blob_dir = tempfile::tempdir().expect("blob tempdir");
        let doc_dir = tempfile::tempdir().expect("doc tempdir");
        let node = bind_node_in(
            &blob_dir,
            &doc_dir,
            Identity::generate(),
            BACK_TO_BACK_SWEEPS,
        )
        .await;
        let doc_id = node.create_doc().await.expect("create doc");
        let value = |n: usize| {
            let mut value = vec![0xa5; RECORD_BYTES];
            value[..8].copy_from_slice(&(n as u64).to_be_bytes());
            value
        };
        let (lost, rewrites_of_stored) = tokio::time::timeout(WRITES_UNDER_SWEEPS_WAIT, async {
            let mut lost = Vec::new();
            let mut rewrites_of_stored = 0;
            for n in 0..REWRITES_UNDER_SWEEPS {
                // Two contents in turn under one key: each write puts back
                // the one the last write replaced.
                let content = value(n % 2);
                let expected = iroh_blobs::Hash::new(&content).to_string();
                if holds_content(&node, &expected).await {
                    rewrites_of_stored += 1;
                }
                let hash = node
                    .set_entry(doc_id.clone(), b"record".to_vec(), content)
                    .await
                    .expect("write");
                if !holds_content(&node, &hash).await {
                    lost.push(n);
                }
            }
            (lost, rewrites_of_stored)
        })
        .await
        .expect("the writes finish in time");
        node.shutdown().await.expect("shutdown");
        assert_eq!(
            lost,
            Vec::<usize>::new(),
            "rewrites whose content was swept"
        );
        assert!(
            rewrites_of_stored > 0,
            "none of {REWRITES_UNDER_SWEEPS} writes found its content still stored"
        );
    }

    /// A doc held in the store but not opened this run (a vault not yet
    /// unlocked, say) still refers to its content, so no sweep may
    /// delete it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_sweep_keeps_content_of_a_doc_not_opened_this_run() {
        let blob_dir = tempfile::tempdir().expect("blob tempdir");
        let doc_dir = tempfile::tempdir().expect("doc tempdir");
        let identity = Identity::generate();
        let node = bind_node_in(&blob_dir, &doc_dir, identity.clone(), BLOB_GC_INTERVAL).await;
        let doc_id = node.create_doc().await.expect("create doc");
        let held = node
            .set_entry(
                doc_id.clone(),
                b"vault".to_vec(),
                b"saved last run".to_vec(),
            )
            .await
            .expect("save");
        node.shutdown().await.expect("shutdown");
        drop(node);

        let node = bind_node_in(&blob_dir, &doc_dir, identity, TEST_GC_INTERVAL).await;
        // A doc opened this run, saved twice, shows the sweeps running.
        let other = node.create_doc().await.expect("create doc");
        let replaced_here = node
            .set_entry(other.clone(), b"vault".to_vec(), b"first save".to_vec())
            .await
            .expect("save");
        node.set_entry(other, b"vault".to_vec(), b"second save".to_vec())
            .await
            .expect("save");
        assert!(swept(&node, &replaced_here).await, "sweeps are running");
        assert!(
            holds_content(&node, &held).await,
            "the unopened doc's content stays"
        );
        assert!(
            node.open_existing_doc(doc_id).await.expect("open"),
            "the doc is still held"
        );
        node.shutdown().await.expect("shutdown");
    }

    /// The hashes this node's own-head tags hold for `doc_id`.
    async fn own_head_hashes(node: &IrohNode, doc_id: &str) -> Vec<String> {
        let namespace: NamespaceId = doc_id.parse().expect("doc id");
        let mut tags = node
            .blobs_store
            .tags()
            .list_prefix(own_head_tag_prefix(namespace))
            .await
            .expect("list tags");
        let mut hashes = Vec::new();
        while let Some(tag) = tags.next().await {
            hashes.push(tag.expect("tag").hash.to_string());
        }
        hashes
    }

    /// How many tags of any name the node's store holds.
    async fn tag_count(node: &IrohNode) -> usize {
        let mut tags = node.blobs_store.tags().list().await.expect("list tags");
        let mut count = 0;
        while let Some(tag) = tags.next().await {
            tag.expect("tag");
            count += 1;
        }
        count
    }

    /// A save is held by an own-head tag from the moment it is written,
    /// one tag per key that moves to each new save and no other tag left
    /// behind, and a drop takes the doc's tags with it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn own_saves_are_held_by_one_tag_per_key_until_the_doc_is_dropped() {
        let (node, _b, _d) = bind_test_node().await;
        let doc_id = node.create_doc().await.expect("create doc");
        let tags_before = tag_count(&node).await;
        node.set_entry(doc_id.clone(), b"vault".to_vec(), b"first save".to_vec())
            .await
            .expect("save");
        let latest = node
            .set_entry(doc_id.clone(), b"vault".to_vec(), b"second save".to_vec())
            .await
            .expect("save");
        assert_eq!(own_head_hashes(&node, &doc_id).await, vec![latest]);
        assert_eq!(
            tag_count(&node).await,
            tags_before + 1,
            "the key's own-head tag is the only tag the saves leave"
        );

        node.drop_doc(doc_id.clone()).await.expect("drop");
        assert_eq!(own_head_hashes(&node, &doc_id).await, Vec::<String>::new());
        node.shutdown().await.expect("shutdown");
    }

    /// Leaving a doc stops it being joined but keeps it: it resumes, and
    /// a resumed doc can still be dropped, so the leave closed exactly
    /// the handles it held. A second leave is a no-op.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_left_doc_is_kept_resumes_and_can_be_dropped() {
        let (node, _b, _d) = bind_test_node().await;
        let doc_id = node.create_doc().await.expect("create doc");
        let saved = node
            .set_entry(doc_id.clone(), b"vault".to_vec(), b"saved".to_vec())
            .await
            .expect("save");

        node.leave_doc(doc_id.clone()).await.expect("leave");
        assert!(
            node.set_entry(doc_id.clone(), b"vault".to_vec(), b"x".to_vec())
                .await
                .is_err(),
            "a left doc isn't joined"
        );
        node.leave_doc(doc_id.clone())
            .await
            .expect("a second leave is a no-op");
        assert!(holds_content(&node, &saved).await, "the content stays");

        assert!(
            node.open_existing_doc(doc_id.clone())
                .await
                .expect("resume")
        );
        node.drop_doc(doc_id.clone()).await.expect("drop");
        let namespace: NamespaceId = doc_id.parse().expect("doc id");
        assert!(!node.holds_doc(namespace).await.expect("list"));
        node.shutdown().await.expect("shutdown");
    }

    /// A doc joined twice from the same ticket can still be dropped: the
    /// re-join must not leave the first join's handle open.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_doc_joined_twice_can_be_dropped() {
        let (publisher, _pb, _pd) = bind_test_node().await;
        let (subscriber, _sb, _sd) = bind_test_node().await;
        let body = async {
            let doc_id = share_one_entry(
                &publisher,
                &subscriber,
                b"vault",
                b"shared vault",
                true,
                DownloadPolicy::Everything,
            )
            .await;
            let ticket = publisher
                .share_doc(doc_id.clone(), true)
                .await
                .expect("share");
            subscriber
                .join_doc(ticket, DownloadPolicy::Everything)
                .await
                .expect("join again");
            subscriber.drop_doc(doc_id.clone()).await.expect("drop");
            let namespace: NamespaceId = doc_id.parse().expect("doc id");
            assert!(!subscriber.holds_doc(namespace).await.expect("list"));
        };
        tokio::time::timeout(Duration::from_secs(90), body)
            .await
            .expect("test finished in time");
        publisher.shutdown().await.expect("shutdown");
        subscriber.shutdown().await.expect("shutdown");
    }

    /// Far longer than a round between local nodes takes to be refused, so
    /// a join's wait ends with the refusal in it.
    const REFUSED_JOIN_WAIT: Duration = Duration::from_secs(10);

    /// Far longer than a dial of this node by itself takes to fail.
    const SELF_DIAL_WAIT: Duration = Duration::from_secs(5);

    /// Well short of the ~30s a dial of an absent peer takes to fail, so
    /// the test needn't wait that long for the join to give up.
    const ABSENT_PEER_JOIN_WAIT: Duration = Duration::from_secs(3);

    /// A join that fails (here the only peer is gone) leaves nothing
    /// behind: the doc it imported is dropped, so a second drop is a no-op.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_failed_join_leaves_no_doc_behind() {
        let (publisher, _pb, _pd) = bind_test_node().await;
        let (subscriber, _sb, _sd) = bind_test_node().await;
        let doc_id = publisher.create_doc().await.expect("create doc");
        let ticket = publisher
            .share_doc(doc_id.clone(), true)
            .await
            .expect("share");
        publisher.shutdown().await.expect("shutdown");

        let body = async {
            assert!(
                subscriber
                    .join_doc_within(ticket, DownloadPolicy::Everything, ABSENT_PEER_JOIN_WAIT)
                    .await
                    .is_err(),
                "the join fails with its only peer gone"
            );
            let namespace: NamespaceId = doc_id.parse().expect("doc id");
            assert!(!subscriber.holds_doc(namespace).await.expect("list"));
            subscriber.drop_doc(doc_id.clone()).await.expect("drop");
        };
        tokio::time::timeout(Duration::from_secs(90), body)
            .await
            .expect("test finished in time");
        subscriber.shutdown().await.expect("shutdown");
    }

    /// A doc already in the store, whose re-join fails because its only
    /// peer is gone, stays as it was: still syncing if it was, still in the
    /// store if it had been left. A join by a ticket naming only this node
    /// has no peer to wait for, and doesn't dial this node itself.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_failed_rejoin_keeps_the_doc_and_an_own_ticket_joins_at_once() {
        let (publisher, _pb, _pd) = bind_test_node().await;
        let (subscriber, _sb, _sd) = bind_test_node().await;
        let body = async {
            let doc_id = share_one_entry(
                &publisher,
                &subscriber,
                b"vault",
                b"shared vault",
                true,
                DownloadPolicy::Everything,
            )
            .await;
            let ticket = publisher
                .share_doc(doc_id.clone(), true)
                .await
                .expect("share");
            publisher.shutdown().await.expect("shutdown");
            let namespace: NamespaceId = doc_id.parse().expect("doc id");
            // Minted while the doc syncs: a left doc has no ticket to give.
            let own = subscriber
                .share_doc(doc_id.clone(), true)
                .await
                .expect("share");

            for (state, leave_first) in [("syncing", false), ("left", true)] {
                if leave_first {
                    subscriber.leave_doc(doc_id.clone()).await.expect("leave");
                }
                assert!(
                    subscriber
                        .join_doc_within(
                            ticket.clone(),
                            DownloadPolicy::Everything,
                            ABSENT_PEER_JOIN_WAIT
                        )
                        .await
                        .is_err(),
                    "a re-join of a {state} doc with its only peer gone"
                );
                assert_eq!(
                    subscriber.joined_doc(namespace).await.is_some(),
                    !leave_first,
                    "{state}"
                );
                assert!(
                    subscriber.holds_doc(namespace).await.expect("list"),
                    "{state}"
                );
            }

            let (_, mut events) = subscriber
                .join_doc_events(
                    own,
                    Vec::new(),
                    DownloadPolicy::Everything,
                    ABSENT_PEER_JOIN_WAIT,
                )
                .await
                .expect("a join by a ticket naming only this node");
            assert!(subscriber.joined_doc(namespace).await.is_some());
            let me: PublicKey = subscriber.node_id().parse().expect("node id");
            assert_eq!(
                next_round_with(&mut events, me, SELF_DIAL_WAIT).await,
                None,
                "the join dialled this node itself, which only fails and is re-dialled"
            );
        };
        tokio::time::timeout(Duration::from_secs(90), body)
            .await
            .expect("test finished in time");
        subscriber.shutdown().await.expect("shutdown");
    }

    /// A doc imported by a join that never finished (the process stopped
    /// mid-wait) is in the store with nothing synced. Joining it again with
    /// its only peer gone fails rather than taking the store as proof of a
    /// join, and leaves the doc where it was.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_join_cut_short_earlier_is_not_taken_as_joined() {
        let (publisher, _pb, _pd) = bind_test_node().await;
        let (subscriber, _sb, _sd) = bind_test_node().await;
        let doc_id = publisher.create_doc().await.expect("create doc");
        let ticket = publisher
            .share_doc(doc_id.clone(), true)
            .await
            .expect("share");
        publisher.shutdown().await.expect("shutdown");

        let body = async {
            let parsed: DocTicket = ticket.parse().expect("ticket");
            subscriber
                .docs
                .api()
                .import_namespace(parsed.capability)
                .await
                .expect("import")
                .close()
                .await
                .expect("close");
            let namespace: NamespaceId = doc_id.parse().expect("doc id");
            assert!(subscriber.holds_doc(namespace).await.expect("list"));

            assert!(
                subscriber
                    .join_doc_within(ticket, DownloadPolicy::Everything, ABSENT_PEER_JOIN_WAIT)
                    .await
                    .is_err(),
                "a join with nothing synced and its only peer gone"
            );
            assert!(subscriber.joined_doc(namespace).await.is_none());
            assert!(subscriber.holds_doc(namespace).await.expect("list"));
        };
        tokio::time::timeout(Duration::from_secs(90), body)
            .await
            .expect("test finished in time");
        subscriber.shutdown().await.expect("shutdown");
    }

    /// A join whose only ticket peer is up but no longer holds the doc
    /// fails: its round ends at once, refused, and a failed round isn't a
    /// first round. The doc it imported is dropped.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_join_the_ticket_peer_refuses_fails() {
        let (publisher, _pb, _pd) = bind_test_node().await;
        let (subscriber, _sb, _sd) = bind_test_node().await;
        let body = async {
            let doc_id = publisher.create_doc().await.expect("create doc");
            let ticket = publisher
                .share_doc(doc_id.clone(), true)
                .await
                .expect("share");
            publisher.leave_doc(doc_id.clone()).await.expect("leave");

            let err = subscriber
                .join_doc_within(ticket, DownloadPolicy::Everything, REFUSED_JOIN_WAIT)
                .await
                .expect_err("a refused round isn't a first round");
            assert!(err.to_string().contains("NotFound"), "{err}");
            let namespace: NamespaceId = doc_id.parse().expect("doc id");
            assert!(subscriber.joined_doc(namespace).await.is_none());
            assert!(!subscriber.holds_doc(namespace).await.expect("list"));
        };
        tokio::time::timeout(Duration::from_secs(90), body)
            .await
            .expect("test finished in time");
        publisher.shutdown().await.expect("shutdown");
        subscriber.shutdown().await.expect("shutdown");
    }

    /// How the next round with `peer` reported on `events` went, if one
    /// finishes within `wait`.
    async fn next_round_with(
        events: &mut (impl Stream<Item = anyhow::Result<LiveEvent>> + Unpin),
        peer: PublicKey,
        wait: Duration,
    ) -> Option<RoundOutcome> {
        let found = async {
            while let Some(event) = events.next().await {
                if let Ok(LiveEvent::SyncFinished(sync)) = event
                    && sync.peer == peer
                {
                    return Some(RoundOutcome::of(&sync.result));
                }
            }
            None
        };
        tokio::time::timeout(wait, found).await.ok().flatten()
    }

    /// The key of an entry written while a peer is away from its doc.
    const WHILE_AWAY: &[u8] = b"while away";

    /// Whether `node`'s store has an entry under `key` in `namespace`,
    /// which it needn't be syncing.
    async fn holds_entry(node: &IrohNode, namespace: NamespaceId, key: &[u8]) -> bool {
        let doc = node
            .docs
            .api()
            .open(namespace)
            .await
            .expect("open")
            .expect("doc in the store");
        let entry = doc
            .get_one(iroh_docs::store::Query::key_exact(key).build())
            .await
            .expect("read");
        doc.close().await.expect("close");
        entry.is_some()
    }

    /// A peer that left the doc answers our rounds with the refusal the
    /// re-dial watch counts, and once it opens the doc again its own
    /// resume runs a round with us that succeeds, which is what un-forgets
    /// a peer given up on. Nothing written while it was away reaches it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_peer_that_left_the_doc_refuses_until_it_opens_it_again() {
        let (writer, _wb, _wd) = bind_test_node().await;
        let (reader, _rb, _rd) = bind_test_node().await;
        let body = async {
            let doc_id = share_one_entry(
                &writer,
                &reader,
                b"vault",
                b"shared vault",
                true,
                DownloadPolicy::Everything,
            )
            .await;
            let namespace: NamespaceId = doc_id.parse().expect("doc id");
            let reader_id: PublicKey = reader.node_id().parse().expect("node id");
            reader.leave_doc(doc_id.clone()).await.expect("leave");

            let mut events = writer
                .joined_doc(namespace)
                .await
                .expect("joined")
                .subscribe()
                .await
                .expect("subscribe");
            writer
                .set_entry(doc_id.clone(), WHILE_AWAY.to_vec(), b"1".to_vec())
                .await
                .expect("write");
            // A round from before the reader left can be reported after the
            // write, in place of the write's own (see `watch_redial`), which
            // then runs again.
            loop {
                match next_round_with(&mut events, reader_id, LOCAL_ROUND_WAIT).await {
                    Some(RoundOutcome::NotHosted) => break,
                    Some(_) => {}
                    None => panic!("the peer that left never refused a round"),
                }
            }
            assert!(
                !holds_entry(&reader, namespace, WHILE_AWAY).await,
                "a peer that left the doc was sent what was written since"
            );

            assert!(
                reader
                    .open_existing_doc(doc_id.clone())
                    .await
                    .expect("resume")
            );
            loop {
                match next_round_with(&mut events, reader_id, LOCAL_ROUND_WAIT).await {
                    Some(RoundOutcome::Succeeded) => break,
                    Some(_) => {} // a re-dial still refused before the resume
                    None => panic!("no round with the reader succeeded after its resume"),
                }
            }
        };
        tokio::time::timeout(Duration::from_secs(90), body)
            .await
            .expect("test finished in time");
        writer.shutdown().await.expect("shutdown");
        reader.shutdown().await.expect("shutdown");
    }

    /// Content fetched from a peer for a doc joined with nothing downloaded
    /// by default leaves the store at the next sweep once that doc is
    /// dropped: what a reader fetched for a document it no longer holds
    /// doesn't stay on its disk.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn content_fetched_from_a_peer_is_swept_once_its_doc_is_dropped() {
        const PAYLOAD: &[u8] = b"a friend's record";
        let (writer, _wb, _wd) = bind_test_node().await;
        let reader_blobs = tempfile::tempdir().expect("blob tempdir");
        let reader_docs = tempfile::tempdir().expect("doc tempdir");
        let reader = bind_node_in(
            &reader_blobs,
            &reader_docs,
            Identity::generate(),
            TEST_GC_INTERVAL,
        )
        .await;
        let body = async {
            let doc_id = share_one_entry(
                &writer,
                &reader,
                b"record",
                PAYLOAD,
                true,
                DownloadPolicy::NothingExcept {
                    key_prefixes: Vec::new(),
                },
            )
            .await;
            let hash = iroh_blobs::Hash::new(PAYLOAD).to_string();
            let fetched = reader
                .fetch_checked_blob(doc_id.clone(), hash.clone(), PAYLOAD.len() as u64)
                .await
                .expect("fetch");
            assert_eq!(fetched, PAYLOAD);
            assert!(holds_content(&reader, &hash).await, "the fetch landed");

            reader.drop_doc(doc_id).await.expect("drop");
            assert!(
                swept(&reader, &hash).await,
                "content fetched for a dropped doc is swept"
            );
        };
        tokio::time::timeout(Duration::from_secs(90), body)
            .await
            .expect("test finished in time");
        writer.shutdown().await.expect("shutdown");
        reader.shutdown().await.expect("shutdown");
    }

    /// Dropping a doc deletes it and, at the next sweep, the content only
    /// it referred to, while another doc's content stays. A second drop
    /// of the same doc is a no-op.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn drop_doc_deletes_the_doc_and_its_content_only() {
        let blob_dir = tempfile::tempdir().expect("blob tempdir");
        let doc_dir = tempfile::tempdir().expect("doc tempdir");
        let node = bind_node_in(&blob_dir, &doc_dir, Identity::generate(), TEST_GC_INTERVAL).await;
        let dropped = node.create_doc().await.expect("create doc");
        let kept = node.create_doc().await.expect("create doc");
        let dropped_content = node
            .set_entry(
                dropped.clone(),
                b"vault".to_vec(),
                b"removed vault".to_vec(),
            )
            .await
            .expect("save");
        let kept_content = node
            .set_entry(kept.clone(), b"vault".to_vec(), b"kept vault".to_vec())
            .await
            .expect("save");

        node.drop_doc(dropped.clone()).await.expect("drop");
        let namespace: NamespaceId = dropped.parse().expect("doc id");
        assert!(
            !node.holds_doc(namespace).await.expect("list"),
            "the dropped doc is gone from the store"
        );
        assert!(swept(&node, &dropped_content).await, "its content is swept");
        assert!(
            holds_content(&node, &kept_content).await,
            "the other doc's content stays"
        );
        node.set_entry(kept, b"vault".to_vec(), b"kept vault, saved again".to_vec())
            .await
            .expect("the other doc still syncs");
        node.drop_doc(dropped)
            .await
            .expect("a second drop is a no-op");
        node.shutdown().await.expect("shutdown");
    }

    /// Join `subscriber` to a doc of `publisher`'s that holds one entry
    /// under `key` naming `payload`'s hash, and wait until the entry has
    /// synced. `with_content` decides whether the publisher holds the
    /// content at sync time.
    async fn share_one_entry(
        publisher: &IrohNode,
        subscriber: &IrohNode,
        key: &[u8],
        payload: &[u8],
        with_content: bool,
        policy: DownloadPolicy,
    ) -> String {
        let hash = iroh_blobs::Hash::new(payload);
        let doc_id = publisher.create_doc().await.expect("create_doc");
        if with_content {
            publisher
                .set_entry(doc_id.clone(), key.to_vec(), payload.to_vec())
                .await
                .expect("set_entry");
        } else {
            let author = publisher.default_author().await.expect("author");
            publisher
                .get_doc(&doc_id)
                .await
                .expect("doc")
                .set_hash(author, key.to_vec(), hash, payload.len() as u64)
                .await
                .expect("set_hash");
        }
        let ticket = publisher
            .share_doc(doc_id.clone(), true)
            .await
            .expect("share");
        subscriber.join_doc(ticket, policy).await.expect("join");
        loop {
            let entries = subscriber.list_entries(doc_id.clone()).await.expect("list");
            if entries.iter().any(|e| e.hash_hex == hash.to_string()) {
                return doc_id;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }

    /// A download the doc's peers can't serve is logged without the content's
    /// full hash, which iroh-blobs puts in its reason.
    #[tokio::test]
    async fn a_failed_download_logs_no_full_hash() {
        const LINE: &str = "requested blob download failed";

        let (lines, _logging) = LogLines::capture();
        let (publisher, _pb, _pd) = bind_test_node().await;
        let (subscriber, _sb, _sd) = bind_test_node().await;
        let payload = b"named by an entry, held by nobody";
        let hash = iroh_blobs::Hash::new(payload).to_string();
        let doc_id = share_one_entry(
            &publisher,
            &subscriber,
            b"copy",
            payload,
            false,
            DownloadPolicy::NothingExcept {
                key_prefixes: Vec::new(),
            },
        )
        .await;
        let fetched = subscriber
            .fetch_blob_within(
                doc_id,
                hash.clone(),
                MISSING_BLOB_REQUEST_INTERVAL * 2,
                FetchReach::Checked {
                    max_size_bytes: payload.len() as u64,
                },
            )
            .await;
        assert!(fetched.is_err());

        let log = lines.text();
        let failed: Vec<&str> = log.lines().filter(|line| line.contains(LINE)).collect();
        assert!(!failed.is_empty(), "no failed download was logged");
        for line in failed {
            assert!(!line.contains(&hash), "{line}");
        }
        publisher.shutdown().await.expect("shutdown");
        subscriber.shutdown().await.expect("shutdown");
    }

    /// The entries `node` lists under `key`, once there are `count` of them.
    async fn entries_under(
        node: &IrohNode,
        doc_id: &str,
        key: &[u8],
        count: usize,
    ) -> Vec<EntryInfo> {
        loop {
            let mut entries = node.list_entries(doc_id.to_owned()).await.expect("list");
            entries.retain(|e| e.key == key);
            if entries.len() >= count {
                return entries;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }

    /// Another writer's entry under a key this node also writes is listed
    /// beside this node's own, each under the author that signed it, and
    /// this node's own head stays the one it wrote.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_foreign_entry_under_our_key_is_listed_under_its_own_author() {
        let (ours, _ob, _od) = bind_test_node().await;
        let (theirs, _tb, _td) = bind_test_node().await;
        let key = b"our head";
        let payload = b"our content";

        let body = async {
            let doc_id = share_one_entry(
                &ours,
                &theirs,
                key,
                payload,
                true,
                DownloadPolicy::Everything,
            )
            .await;
            let before = entries_under(&ours, &doc_id, key, 1).await.remove(0);
            // A later stamp than ours: the newest entry under the key is
            // the foreign one.
            let foreign_hash = theirs
                .set_entry(doc_id.clone(), key.to_vec(), b"foreign content".to_vec())
                .await
                .expect("foreign write");

            let our_author = ours.author_id().await.expect("author");
            let their_author = theirs.author_id().await.expect("author");
            assert_ne!(our_author, their_author);
            for node in [&ours, &theirs] {
                let entries = entries_under(node, &doc_id, key, 2).await;
                assert_eq!(entries.len(), 2, "one entry per author");
                let by = |author: &str| {
                    entries
                        .iter()
                        .find(|e| e.author == author)
                        .expect("an entry by each author")
                };
                assert_eq!(by(&our_author).hash_hex, before.hash_hex);
                assert_eq!(by(&our_author).timestamp_micros, before.timestamp_micros);
                assert_eq!(by(&their_author).hash_hex, foreign_hash);
                assert!(by(&their_author).timestamp_micros > before.timestamp_micros);
            }
        };
        tokio::time::timeout(Duration::from_secs(60), body)
            .await
            .expect("both nodes list both entries");
        ours.shutdown().await.expect("shutdown");
        theirs.shutdown().await.expect("shutdown");
    }

    /// The author survives a restart on the same store, so entries written
    /// before it are still recognised as this node's own.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_author_survives_a_restart() {
        let blob_dir = tempfile::tempdir().expect("blob tempdir");
        let doc_dir = tempfile::tempdir().expect("doc tempdir");
        let identity = Identity::generate();
        let node = bind_node_in(&blob_dir, &doc_dir, identity.clone(), BLOB_GC_INTERVAL).await;
        let author = node.author_id().await.expect("author");
        let doc_id = node.create_doc().await.expect("create doc");
        node.set_entry(doc_id.clone(), b"vault".to_vec(), b"content".to_vec())
            .await
            .expect("save");
        node.shutdown().await.expect("shutdown");
        drop(node);

        let node = bind_node_in(&blob_dir, &doc_dir, identity, BLOB_GC_INTERVAL).await;
        assert!(node.open_existing_doc(doc_id.clone()).await.expect("open"));
        assert_eq!(node.author_id().await.expect("author"), author);
        let entries = node.list_entries(doc_id).await.expect("list");
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].author, author);
        node.shutdown().await.expect("shutdown");
    }

    /// A blob the doc engine recorded as missing — here because its author
    /// didn't have the content when the entry synced — is never fetched by
    /// the engine afterwards. `fetch_blob` must request it from the doc's
    /// peers itself rather than wait out its deadline.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn fetch_requests_a_blob_the_doc_engine_recorded_as_missing() {
        let (publisher, _pb, _pd) = bind_test_node().await;
        let (subscriber, _sb, _sd) = bind_test_node().await;
        let payload = b"content that arrives after its entry".to_vec();
        let hash = iroh_blobs::Hash::new(&payload);

        let body = async {
            let doc_id = share_one_entry(
                &publisher,
                &subscriber,
                b"head",
                &payload,
                false,
                DownloadPolicy::Everything,
            )
            .await;
            // Only now does the publisher hold the content.
            publisher
                .blobs_store
                .add_bytes(payload.clone())
                .await
                .expect("add");
            subscriber
                .fetch_blob_with_deadline(doc_id, hash.to_string(), 0, Duration::from_secs(20))
                .await
        };
        let fetched = tokio::time::timeout(Duration::from_secs(60), body)
            .await
            .expect("test finished in time")
            .expect("fetch requests the blob from the doc's peers");
        assert_eq!(fetched, payload);
        publisher.shutdown().await.expect("shutdown");
        subscriber.shutdown().await.expect("shutdown");
    }

    /// How long a peer gets to pick up a lost blob after a round with a holder
    /// succeeds. Far longer than the transfer takes between local nodes.
    const LOST_BLOB_RECOVERY_WAIT: Duration = Duration::from_secs(30);
    /// How long a round between local nodes may take.
    const LOCAL_ROUND_WAIT: Duration = Duration::from_secs(30);
    /// How long the doc's event stream must stay silent before the rounds of
    /// the subscriber's join count as finished.
    const JOIN_ROUNDS_QUIET: Duration = Duration::from_secs(2);

    /// KNOWN GAP, red today. A successful round with a peer holding a blob the
    /// doc engine lost doesn't recover it: only a caller's `fetch_blob` does,
    /// or a neighbour announcing that it just finished downloading that blob.
    /// So a peer that only fetches and never reads keeps an entry without its
    /// content when the blob's holder comes back already holding it, and can't
    /// pass that content on. A transfer interrupted because its source went
    /// offline ends up here too.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[ignore = "known gap: a successful round doesn't recover a blob the doc engine lost"]
    async fn a_lost_blob_is_fetched_once_a_round_with_its_holder_succeeds() {
        let (publisher, _pb, _pd) = bind_test_node().await;
        let (subscriber, _sb, _sd) = bind_test_node().await;
        let payload = b"content that arrives after its entry".to_vec();
        let hash = iroh_blobs::Hash::new(&payload);

        let doc_id = share_one_entry(
            &publisher,
            &subscriber,
            b"head",
            &payload,
            false,
            DownloadPolicy::Everything,
        )
        .await;
        let mut events = subscriber
            .subscribe_doc_events(&doc_id)
            .await
            .expect("events");
        while tokio::time::timeout(JOIN_ROUNDS_QUIET, events.next())
            .await
            .is_ok()
        {}
        publisher
            .blobs_store
            .add_bytes(payload.clone())
            .await
            .expect("add");

        // A fresh round between them, as when the holder comes back.
        let subscriber_id: PublicKey = subscriber.node_id().parse().expect("node id");
        publisher
            .get_doc(&doc_id)
            .await
            .expect("doc")
            .start_sync(vec![EndpointAddr::new(subscriber_id)])
            .await
            .expect("start_sync");
        tokio::time::timeout(LOCAL_ROUND_WAIT, async {
            while let Some(event) = events.next().await {
                if matches!(
                    event.expect("event"),
                    DocEvent::SyncFinished { error: None, .. }
                ) {
                    return;
                }
            }
            panic!("the event stream ended");
        })
        .await
        .expect("a round with the holder succeeds");
        drop(events);

        let recovered = tokio::time::timeout(LOST_BLOB_RECOVERY_WAIT, async {
            while !matches!(
                subscriber.blobs_store.status(hash).await.expect("status"),
                iroh_blobs::api::blobs::BlobStatus::Complete { .. }
            ) {
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
        })
        .await
        .is_ok();
        publisher.shutdown().await.expect("shutdown");
        subscriber.shutdown().await.expect("shutdown");
        assert!(recovered, "the lost blob was never fetched");
    }

    /// The recovery request honours the doc's download policy: content the
    /// policy excludes is never pulled, even though a peer holds it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn fetch_never_requests_content_the_policy_excludes() {
        let (publisher, _pb, _pd) = bind_test_node().await;
        let (subscriber, _sb, _sd) = bind_test_node().await;
        let payload = b"content outside the subscriber's policy".to_vec();
        let hash = iroh_blobs::Hash::new(&payload);

        let body = async {
            let doc_id = share_one_entry(
                &publisher,
                &subscriber,
                b"excluded",
                &payload,
                true,
                DownloadPolicy::NothingExcept {
                    key_prefixes: vec![b"admitted".to_vec()],
                },
            )
            .await;
            subscriber
                .fetch_blob_with_deadline(
                    doc_id,
                    hash.to_string(),
                    0,
                    MISSING_BLOB_REQUEST_INTERVAL * 3,
                )
                .await
        };
        let fetched = tokio::time::timeout(Duration::from_secs(60), body)
            .await
            .expect("test finished in time");
        assert!(fetched.is_err(), "excluded content must not be fetched");
        let status = subscriber.blobs_store.status(hash).await.expect("status");
        assert!(
            matches!(status, iroh_blobs::api::blobs::BlobStatus::NotFound),
            "excluded content must not reach disk, got {status:?}"
        );
        publisher.shutdown().await.expect("shutdown");
        subscriber.shutdown().await.expect("shutdown");
    }

    /// A checked fetch reads content a nothing-by-default doc excludes, and
    /// asks at once rather than leaving it to the doc engine first.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_checked_fetch_reads_content_the_policy_excludes() {
        let (publisher, _pb, _pd) = bind_test_node().await;
        let (subscriber, _sb, _sd) = bind_test_node().await;
        let payload = b"content the caller checked".to_vec();
        let hash = iroh_blobs::Hash::new(&payload);

        let body = async {
            let doc_id = share_one_entry(
                &publisher,
                &subscriber,
                b"copy",
                &payload,
                true,
                DownloadPolicy::NothingExcept {
                    key_prefixes: Vec::new(),
                },
            )
            .await;
            // Nothing was fetched by the doc engine.
            assert!(matches!(
                subscriber.blobs_store.status(hash).await.expect("status"),
                iroh_blobs::api::blobs::BlobStatus::NotFound
            ));
            tokio::time::timeout(
                MISSING_BLOB_REQUEST_INTERVAL,
                subscriber.fetch_checked_blob(doc_id, hash.to_string(), payload.len() as u64),
            )
            .await
        };
        let fetched = tokio::time::timeout(Duration::from_secs(60), body)
            .await
            .expect("test finished in time")
            .expect("requested at once, inside the policy's wait")
            .expect("the checked fetch reads it");
        assert_eq!(fetched, payload);
        publisher.shutdown().await.expect("shutdown");
        subscriber.shutdown().await.expect("shutdown");
    }

    /// A peer that takes every request for a blob and never answers one.
    #[derive(Clone, Debug)]
    struct NeverAnswers;

    impl ProtocolHandler for NeverAnswers {
        async fn accept(&self, connection: Connection) -> std::result::Result<(), AcceptError> {
            // Held open, so that the asker isn't told it was given up on.
            let _asked = connection.accept_bi().await;
            connection.closed().await;
            Ok(())
        }
    }

    async fn loopback_node() -> (Arc<IrohNode>, tempfile::TempDir, tempfile::TempDir) {
        let (blob_dir, doc_dir) = (
            tempfile::tempdir().expect("blob tempdir"),
            tempfile::tempdir().expect("doc tempdir"),
        );
        let node = bind_loopback_for_test(NodeConfig {
            identity: Identity::generate(),
            blob_dir: blob_dir.path().to_string_lossy().into_owned(),
            doc_dir: doc_dir.path().to_string_lossy().into_owned(),
            relay_urls: vec![],
        })
        .await
        .expect("bind");
        (node, blob_dir, doc_dir)
    }

    /// Reads `hash`, named by `publisher`'s entry under `copy`, on
    /// `subscriber`, asking `writer` first.
    async fn fetch_asking_first(
        subscriber: &IrohNode,
        publisher: &IrohNode,
        doc_id: String,
        hash: iroh_blobs::Hash,
        writer: PublicKey,
    ) -> std::result::Result<Vec<u8>, FetchFailure> {
        let author = publisher.default_author().await.expect("author");
        subscriber
            .fetch_blob_within(
                doc_id,
                hash.to_string(),
                PEER_HEAD_START * 3,
                FetchReach::Named {
                    author,
                    key: b"copy".to_vec(),
                    max_size_bytes: 1024,
                    writer: Some(writer),
                },
            )
            .await
    }

    /// A peer that takes the request and never answers holds a fetch up for
    /// its head start only: the next peer is asked meanwhile.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_peer_that_never_answers_does_not_keep_others_from_being_asked() {
        let (publisher, _pb, _pd) = loopback_node().await;
        let (subscriber, _sb, _sd) = loopback_node().await;
        let endpoint = loopback_endpoint_builder(SecretKey::generate())
            .expect("builder")
            .bind()
            .await
            .expect("bind the silent peer");
        add_to_loopback_lookup(&endpoint);
        let silent = endpoint.id();
        let router = Router::builder(endpoint)
            .accept(BLOBS_ALPN, NeverAnswers)
            .spawn();
        let payload = b"served by the second peer asked".to_vec();
        let hash = iroh_blobs::Hash::new(&payload);
        let nothing = DownloadPolicy::NothingExcept {
            key_prefixes: Vec::new(),
        };
        let doc_id =
            share_one_entry(&publisher, &subscriber, b"copy", &payload, true, nothing).await;
        let fetched = fetch_asking_first(&subscriber, &publisher, doc_id, hash, silent).await;
        assert_eq!(fetched.expect("the publisher serves it"), payload);
        router.shutdown().await.expect("shutdown");
        publisher.shutdown().await.expect("shutdown");
        subscriber.shutdown().await.expect("shutdown");
    }

    /// How soon another peer has to have served what an offline writer
    /// can't: a caller fetching many entries takes one longer than this for
    /// slow.
    const SERVED_IN_TIME: Duration = Duration::from_secs(5);

    /// An entry whose writer is asked first and is offline comes from
    /// another peer without much delay.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn an_offline_writers_entry_comes_from_another_peer_in_time() {
        let (publisher, _pb, _pd) = loopback_node().await;
        let (subscriber, _sb, _sd) = loopback_node().await;
        let endpoint = loopback_endpoint_builder(SecretKey::generate())
            .expect("builder")
            .bind()
            .await
            .expect("bind the writer");
        // Its address is known, and nobody is there any more.
        add_to_loopback_lookup(&endpoint);
        let writer = endpoint.id();
        endpoint.close().await;
        let payload = b"served by another peer".to_vec();
        let hash = iroh_blobs::Hash::new(&payload);
        let nothing = DownloadPolicy::NothingExcept {
            key_prefixes: Vec::new(),
        };
        let doc_id =
            share_one_entry(&publisher, &subscriber, b"copy", &payload, true, nothing).await;
        let fetched = tokio::time::timeout(
            SERVED_IN_TIME,
            fetch_asking_first(&subscriber, &publisher, doc_id, hash, writer),
        )
        .await
        .expect("before it counts as slow");
        assert_eq!(fetched.expect("the publisher serves it"), payload);
        publisher.shutdown().await.expect("shutdown");
        subscriber.shutdown().await.expect("shutdown");
    }

    /// The node an entry's author writes from is asked for its content even
    /// where it isn't one of the few peers the doc keeps.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn an_entrys_writer_is_asked_though_the_doc_keeps_no_such_peer() {
        let (publisher, _pb, _pd) = loopback_node().await;
        let (subscriber, _sb, _sd) = loopback_node().await;
        let (writer, _wb, _wd) = loopback_node().await;
        let payload = b"held by the writer alone".to_vec();
        let hash = iroh_blobs::Hash::new(&payload);
        let held = writer.create_doc().await.expect("create_doc");
        writer
            .set_entry(held, b"copy".to_vec(), payload.clone())
            .await
            .expect("set_entry");
        let nothing = DownloadPolicy::NothingExcept {
            key_prefixes: Vec::new(),
        };
        let doc_id =
            share_one_entry(&publisher, &subscriber, b"copy", &payload, false, nothing).await;
        let fetched =
            fetch_asking_first(&subscriber, &publisher, doc_id, hash, writer.endpoint.id()).await;
        assert_eq!(fetched.expect("the writer serves it"), payload);
        for node in [publisher, subscriber, writer] {
            node.shutdown().await.expect("shutdown");
        }
    }

    /// A checked fetch never requests a hash whose entry records a size over
    /// the cap, and the cap of a checked fetch is never "none": a cap of
    /// zero admits only empty content.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_checked_fetch_never_requests_an_entry_over_its_cap() {
        let (publisher, _pb, _pd) = bind_test_node().await;
        let (subscriber, _sb, _sd) = bind_test_node().await;
        let payload = b"content bigger than the cap".to_vec();
        let hash = iroh_blobs::Hash::new(&payload);

        let body = async {
            let doc_id = share_one_entry(
                &publisher,
                &subscriber,
                b"copy",
                &payload,
                true,
                DownloadPolicy::NothingExcept {
                    key_prefixes: Vec::new(),
                },
            )
            .await;
            for cap in [0, payload.len() as u64 - 1] {
                let fetched = subscriber
                    .fetch_blob_within(
                        doc_id.clone(),
                        hash.to_string(),
                        MISSING_BLOB_REQUEST_INTERVAL,
                        FetchReach::Checked {
                            max_size_bytes: cap,
                        },
                    )
                    .await;
                assert!(fetched.is_err(), "cap {cap}: an over-cap entry was fetched");
            }
        };
        tokio::time::timeout(Duration::from_secs(60), body)
            .await
            .expect("test finished in time");
        let status = subscriber.blobs_store.status(hash).await.expect("status");
        assert!(
            matches!(status, iroh_blobs::api::blobs::BlobStatus::NotFound),
            "over-cap content must not reach disk, got {status:?}"
        );
        publisher.shutdown().await.expect("shutdown");
        subscriber.shutdown().await.expect("shutdown");
    }
}
