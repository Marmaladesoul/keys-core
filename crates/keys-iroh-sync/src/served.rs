//! What this node served: each blob a peer fetched from it in full, named
//! by the endpoint its connection authenticated.
//!
//! The blobs protocol tells a listener about connections and requests
//! ([`iroh_blobs::provider::events`]). The listener here takes three kinds
//! of notice: a connection opened (with the endpoint id it authenticated),
//! a connection closed, and a whole-blob get request with that request's
//! progress, ending in "completed" once every byte was sent. It reports
//! each completed whole-blob get as a [`ServedContent`]. Only notices are
//! asked for, never a decision, so nothing here can admit a request; a
//! request that asks for a decision anyway is refused (see
//! [`BLOBS_PROVIDER_MASK`]).

use std::collections::HashMap;

use iroh::PublicKey;
use iroh_blobs::Hash;
use iroh_blobs::provider::events::{
    AbortReason, ConnectMode, EventMask, EventSender, ObserveMode, ProviderMessage, RequestMode,
    RequestUpdate, ThrottleMode,
};
use n0_future::task::{self, AbortOnDropHandle};
use tokio::sync::broadcast;

/// What the node's blobs protocol serves to a connecting peer, and what it
/// tells the listener: reads (`get`, `get_many`, `observe`) only. Inbound
/// `push` is refused outright.
///
/// A push writes into our store on the peer's initiative, and any peer
/// that can dial us could send one (no doc membership required) to fill
/// the disk or plant content. The node has no use for it: blobs arrive by
/// our own fetch of content named in a doc we joined, under that doc's
/// download policy (what a doc *writer* may name is a separate trust
/// boundary, governed there). Reads stay open to any dialler, as before:
/// they are content-addressed, so a peer must already know a hash, and
/// vault payloads are ciphertext.
///
/// Upstream's default mask also disables push, but we pin our own so the
/// posture is ours rather than inherited. A pinned mask is not the whole
/// guard: `iroh-blobs` 0.99.0, 0.100.0, 0.101.0, 0.102.0 and 0.103.0 (all
/// yanked; each line's .1 fixes it) checked every request kind against the
/// `get` mode, so push was accepted whatever the mask said. The
/// `blobs_protocol_serves_fetch_but_refuses_push` integration test is what
/// catches that class on a dependency bump.
///
/// Connections and get requests are notified (gets with their progress),
/// so the listener can say which endpoint fetched which blob in full;
/// nothing else is. No mode is an `Intercept*` variant: an intercept would
/// make the protocol wait for the listener's decision, and the listener
/// refuses any it is asked for.
///
/// Written as a full struct literal (no `..` spread) on purpose: a request
/// kind added upstream then fails to compile here until someone decides
/// whether we serve it.
pub(crate) const BLOBS_PROVIDER_MASK: EventMask = EventMask {
    connected: ConnectMode::Notify,
    get: RequestMode::NotifyLog,
    get_many: RequestMode::None,
    push: RequestMode::Disabled,
    observe: ObserveMode::None,
    throttle: ThrottleMode::None,
};

/// How many notices from the blobs protocol wait for the listener before
/// the protocol waits for it.
const PROVIDER_NOTICE_CAPACITY: usize = 64;

/// How many served blobs wait for each subscriber before the oldest go. A
/// report is a hint: a subscriber that misses one waits for nothing that
/// can't be asked for again.
const SERVED_CAPACITY: usize = 64;

/// A blob a peer fetched from this node in full.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServedContent {
    pub hash: Hash,
    /// The endpoint the connection authenticated.
    pub peer: PublicKey,
}

/// The listener: the sender to hand the blobs protocol, where served blobs
/// are reported, and the task that turns one into the other (it ends when
/// the protocol drops the sender).
pub(crate) struct ServedListener {
    pub(crate) events: EventSender,
    pub(crate) served: broadcast::Sender<ServedContent>,
    pub(crate) task: AbortOnDropHandle<()>,
}

/// Reads a request's progress to its end.
macro_rules! drain {
    ($updates:expr) => {{
        let mut updates = $updates;
        task::spawn(async move { while let Ok(Some(_)) = updates.recv().await {} });
    }};
}

/// Starts the listener.
pub(crate) fn listen() -> ServedListener {
    let (events, mut notices) = EventSender::channel(PROVIDER_NOTICE_CAPACITY, BLOBS_PROVIDER_MASK);
    let (served, _) = broadcast::channel(SERVED_CAPACITY);
    let report = served.clone();
    let task = task::spawn(async move {
        let mut endpoints: HashMap<u64, PublicKey> = HashMap::new();
        while let Some(notice) = notices.recv().await {
            match notice {
                ProviderMessage::ClientConnectedNotify(msg) => {
                    if let Some(endpoint) = msg.inner.endpoint_id {
                        endpoints.insert(msg.inner.connection_id, endpoint);
                    }
                }
                ProviderMessage::ConnectionClosed(msg) => {
                    endpoints.remove(&msg.inner.connection_id);
                }
                ProviderMessage::GetRequestReceivedNotify(msg) => {
                    let request = &msg.inner.request;
                    let whole = request
                        .ranges
                        .as_single()
                        .is_some_and(|(offset, ranges)| offset == 0 && ranges.is_all());
                    let reported = endpoints
                        .get(&msg.inner.connection_id)
                        .filter(|_| whole)
                        .map(|peer| ServedContent {
                            hash: request.hash,
                            peer: *peer,
                        });
                    let mut updates = msg.rx;
                    let report = report.clone();
                    // Every request's progress is drained to its end, or
                    // the protocol would wait on a full channel.
                    task::spawn(async move {
                        while let Ok(Some(update)) = updates.recv().await {
                            if let (RequestUpdate::Completed(_), Some(served)) = (&update, reported)
                            {
                                let _ = report.send(served);
                            }
                        }
                    });
                }
                // Notices the mask doesn't ask for: drained all the same.
                ProviderMessage::GetManyRequestReceivedNotify(msg) => drain!(msg.rx),
                ProviderMessage::PushRequestReceivedNotify(msg) => drain!(msg.rx),
                ProviderMessage::ObserveRequestReceivedNotify(msg) => drain!(msg.rx),
                // Decisions the mask never asks for: refused.
                ProviderMessage::ClientConnected(msg) => {
                    let _ = msg.tx.send(Err(AbortReason::Permission)).await;
                }
                ProviderMessage::GetRequestReceived(msg) => {
                    let _ = msg.tx.send(Err(AbortReason::Permission)).await;
                }
                ProviderMessage::GetManyRequestReceived(msg) => {
                    let _ = msg.tx.send(Err(AbortReason::Permission)).await;
                }
                ProviderMessage::PushRequestReceived(msg) => {
                    let _ = msg.tx.send(Err(AbortReason::Permission)).await;
                }
                ProviderMessage::ObserveRequestReceived(msg) => {
                    let _ = msg.tx.send(Err(AbortReason::Permission)).await;
                }
                ProviderMessage::Throttle(msg) => {
                    let _ = msg.tx.send(Err(AbortReason::Permission)).await;
                }
            }
        }
    });
    ServedListener {
        events,
        served,
        task: AbortOnDropHandle::new(task),
    }
}

