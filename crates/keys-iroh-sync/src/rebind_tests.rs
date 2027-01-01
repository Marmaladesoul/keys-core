//! A node bound again on the stores of the one before it.
//!
//! Both nodes open the same two databases, which take one holder at a time.
//! Everything here is bound to loopback only.

use std::path::Path;
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

use keys_pairing::DeviceSyncKeys;
use keys_pairing::vault_seal::KEYFILE_KEY_BYTES;
use keys_sync::{
    EventSink, FileError, IdentityError, KeyError, NodePhase, NodeSecret, SyncActivity, SyncConfig,
    SyncHint, SyncHost, SyncIdentityStore, SyncObserver, SyncService, Transport, TransportBinder,
    TransportError, Tunables, VaultFileSnapshot, VaultFiles, VaultId, VaultKey, VaultKeyProvider,
};
use tokio::sync::Notify;
use zeroize::Zeroizing;

use crate::node::bind_loopback_for_test;
use crate::sync_transport::{IrohBinder, IrohTransport, end_documents, loopback_binder_for_test};
use crate::{
    Identity, IrohNode, NodeConfig, PairingRole, PairingTransportError, PairingTransportKind,
};

/// Well short of the core's limit on one bind, which is what a bind stuck
/// on a held store runs into.
const BINDS_WITHIN: Duration = Duration::from_secs(20);

fn config(identity: &Identity, dir: &Path) -> NodeConfig {
    NodeConfig {
        identity: identity.clone(),
        blob_dir: dir.join("blobs").to_string_lossy().into_owned(),
        doc_dir: dir.join("docs").to_string_lossy().into_owned(),
        relay_urls: Vec::new(),
    }
}

async fn bind(identity: &Identity, dir: &Path) -> Arc<IrohNode> {
    tokio::time::timeout(BINDS_WITHIN, bind_loopback_for_test(config(identity, dir)))
        .await
        .expect("the bind isn't stuck on a held store")
        .expect("bind")
}

/// A bind that fails once it has opened the blob store closes it again, so
/// the next one finds it free.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_bind_leaves_the_stores_free() {
    let dir = tempfile::tempdir().expect("tempdir");
    let identity = Identity::generate();
    bind(&identity, dir.path())
        .await
        .shutdown()
        .await
        .expect("shutdown");

    let held = iroh_docs::store::Store::persistent(dir.path().join("docs").join("docs.redb"))
        .expect("hold the docs store");
    assert!(
        bind_loopback_for_test(config(&identity, dir.path()))
            .await
            .is_err(),
        "the docs store is held"
    );
    drop(held);

    bind(&identity, dir.path())
        .await
        .shutdown()
        .await
        .expect("shutdown");
}

/// A bind given up on, however far it had got, lets go of what it opened.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bind_given_up_on_leaves_the_stores_free() {
    /// Past the end of a whole bind on a slow machine.
    const LATEST: Duration = Duration::from_millis(60);
    const STEP: Duration = Duration::from_millis(2);
    /// Long enough for what was opened to close.
    const CLOSES_WITHIN: Duration = Duration::from_secs(1);

    let mut given = Duration::ZERO;
    let mut given_up = 0;
    while given <= LATEST {
        let dir = tempfile::tempdir().expect("tempdir");
        let identity = Identity::generate();
        let first = bind_loopback_for_test(config(&identity, dir.path()));
        if let Ok(node) = tokio::time::timeout(given, first).await {
            node.expect("bind").shutdown().await.expect("shutdown");
        } else {
            given_up += 1;
            tokio::time::sleep(CLOSES_WITHIN).await;
        }
        bind(&identity, dir.path())
            .await
            .shutdown()
            .await
            .expect("shutdown");
        given += STEP;
    }
    assert!(given_up > 0, "no bind was given up on");
}

/// A shutdown its caller stops waiting for still finishes, and one asked for
/// after it waits for that.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_shutdown_given_up_on_still_closes_the_stores() {
    /// Within a loopback node's shutdown, which takes some 30 ms.
    const LATEST: Duration = Duration::from_millis(20);
    const STEP: Duration = Duration::from_millis(1);

    let mut given = Duration::ZERO;
    while given <= LATEST {
        let dir = tempfile::tempdir().expect("tempdir");
        let identity = Identity::generate();
        let node = bind(&identity, dir.path()).await;
        let _ = tokio::time::timeout(given, node.shutdown()).await;
        node.shutdown().await.expect("shutdown");
        bind(&identity, dir.path())
            .await
            .shutdown()
            .await
            .expect("shutdown");
        given += STEP;
    }
}

/// A client with no vaults and no account: only the node's own secret, which
/// can't be read while `reading` is locked.
#[derive(Default)]
struct NodeOnly {
    secret: Mutex<Option<Vec<u8>>>,
    reading: tokio::sync::Mutex<()>,
}

impl SyncIdentityStore for NodeOnly {
    fn load(&self) -> Result<Option<NodeSecret>, IdentityError> {
        let _reading = self.reading.blocking_lock();
        let secret = self.secret.lock().expect("lock");
        Ok(secret
            .as_ref()
            .map(|s| NodeSecret::new(Zeroizing::new(s.clone()))))
    }

    fn store(&self, secret: &NodeSecret) -> Result<(), IdentityError> {
        *self.secret.lock().expect("lock") = Some(secret.expose().to_vec());
        Ok(())
    }

    fn device_keys(&self) -> Result<Option<Arc<DeviceSyncKeys>>, IdentityError> {
        Ok(None)
    }
}

impl VaultFiles for NodeOnly {
    fn read(&self, _: &VaultId) -> Result<VaultFileSnapshot, FileError> {
        Err(FileError::Unavailable)
    }
}

impl VaultKeyProvider for NodeOnly {
    fn vault_key(&self, _: &VaultId) -> Result<VaultKey, KeyError> {
        Err(KeyError::NotFound)
    }

    fn keyfile_key(
        &self,
        _: &VaultId,
    ) -> Result<Option<Zeroizing<[u8; KEYFILE_KEY_BYTES]>>, KeyError> {
        Err(KeyError::NotFound)
    }
}

impl SyncObserver for NodeOnly {
    fn status_changed(&self, _: Option<VaultId>) {}
    fn activity(&self, _: SyncActivity) {}
}

/// The core over loopback nodes on stores under `dir`.
fn service(dir: &Path, tunables: Tunables) -> SyncService<IrohBinder> {
    service_for(Arc::new(NodeOnly::default()), dir, tunables)
}

fn service_for(client: Arc<NodeOnly>, dir: &Path, tunables: Tunables) -> SyncService<IrohBinder> {
    service_with(loopback_binder_for_test(dir), client, dir, tunables)
}

fn service_with<B: TransportBinder>(
    binder: B,
    client: Arc<NodeOnly>,
    dir: &Path,
    tunables: Tunables,
) -> SyncService<B> {
    let mut config = SyncConfig::new(dir.join("state"), dir.join("temp"));
    config.tunables = tunables;
    SyncService::start(
        config,
        SyncHost {
            files: Arc::clone(&client) as _,
            keys: Arc::clone(&client) as _,
            identity: Arc::clone(&client) as _,
            observer: client,
        },
        binder,
    )
}

/// The node bound once the app is back from the background.
async fn node_after(service: &SyncService<IrohBinder>, away: Duration) -> Arc<IrohTransport> {
    service.hint(SyncHint::AppBackground);
    tokio::time::sleep(away).await;
    service.hint(SyncHint::AppForeground);
    tokio::time::timeout(BINDS_WITHIN, service.node())
        .await
        .expect("the bind isn't stuck behind the old node")
        .expect("a new node")
}

/// An app sent to the background and straight back gets its node again at
/// once, not when the core gives up on a bind stuck behind the old node.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_binds_again_while_the_old_one_shuts_down() {
    const ROUNDS_EACH: usize = 5;

    let dir = tempfile::tempdir().expect("tempdir");
    let service = service(dir.path(), Tunables::default());
    let mut old = service.node().await.expect("the first node");
    for away in [Duration::ZERO, Duration::from_millis(5)] {
        for _ in 0..ROUNDS_EACH {
            let next = node_after(&service, away).await;
            assert!(!Arc::ptr_eq(&old, &next), "the old node went on");
            old.node().shutdown().await.expect("the old node's end");
            next.node().create_doc().await.expect("a working node");
            old = next;
        }
    }
    service.shutdown().await;
}

/// A node whose document engine stops is replaced, with its endpoint still
/// open, by one that holds the same docs. A pairing sheet open on the old
/// node is told it has closed, and one opened next is on the new node.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_whose_documents_end_is_bound_again() {
    let dir = tempfile::tempdir().expect("tempdir");
    let service = service(dir.path(), Tunables::default());
    let old = service.node().await.expect("the first node");
    let doc = old.create_doc().await.expect("create");
    let sheet = (old.node())
        .pairing_listen(PairingRole::Display, PairingTransportKind::Device)
        .expect("listen");
    end_documents(&old).await;
    let next = tokio::time::timeout(BINDS_WITHIN, async {
        loop {
            match service.node().await {
                Ok(node) if !Arc::ptr_eq(&node, &old) => return node,
                _ => tokio::time::sleep(Duration::from_millis(20)).await,
            }
        }
    })
    .await
    .expect("another node");
    assert_eq!(next.list_docs().await, Ok(vec![doc]));
    let told = tokio::time::timeout(BINDS_WITHIN, sheet.next_link())
        .await
        .expect("the open sheet is told");
    assert_eq!(told.err(), Some(PairingTransportError::Closed));
    (next.node())
        .pairing_listen(PairingRole::Display, PairingTransportKind::Device)
        .expect("a sheet on the new node");
    next.create_doc().await.expect("a working node");
    service.shutdown().await;
}

/// A node that never finishes shutting down delays the next one by the
/// handover's limit and no more.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_that_never_finishes_shutting_down_only_delays_the_next() {
    const HANDOVER: Duration = Duration::from_millis(500);

    let dir = tempfile::tempdir().expect("tempdir");
    let service = service(
        dir.path(),
        Tunables {
            node_handover_deadline: HANDOVER,
            ..Tunables::default()
        },
    );
    let old = service.node().await.expect("the first node");
    let _held = old.node().hold_shutdown_for_test().await;

    let asked = tokio::time::Instant::now();
    let next = node_after(&service, Duration::ZERO).await;
    assert!(
        asked.elapsed() >= HANDOVER,
        "it didn't wait for the old node"
    );
    next.node().create_doc().await.expect("a working node");
    service.shutdown().await;
}

/// A node bound without waiting out the one before it is still waited for
/// itself, once that one has finished.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_bound_past_the_limit_is_waited_for_in_its_turn() {
    const HANDOVER: Duration = Duration::from_millis(500);
    /// Long enough for a released shutdown to end.
    const ENDS_WITHIN: Duration = Duration::from_millis(200);

    let dir = tempfile::tempdir().expect("tempdir");
    let service = service(
        dir.path(),
        Tunables {
            node_handover_deadline: HANDOVER,
            ..Tunables::default()
        },
    );
    let old = service.node().await.expect("the first node");
    let held = old.node().hold_shutdown_for_test().await;
    node_after(&service, Duration::ZERO).await;
    drop(held);
    tokio::time::sleep(ENDS_WITHIN).await;

    let next = node_after(&service, Duration::ZERO).await;
    next.node().create_doc().await.expect("a working node");
    service.shutdown().await;
}

/// A bind no longer wanted by the time it has read its identity opens
/// nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bind_no_longer_wanted_opens_no_stores() {
    /// Long enough for a bind to start, and to have opened the stores.
    const STARTS_WITHIN: Duration = Duration::from_millis(500);

    let dir = tempfile::tempdir().expect("tempdir");
    let client = Arc::new(NodeOnly::default());
    let service = service_for(Arc::clone(&client), dir.path(), Tunables::default());
    let slow = client.reading.lock().await;
    let asked = async {
        service.node().await.map(|_| ()).expect_err("suspended");
    };
    let away = async {
        tokio::time::sleep(STARTS_WITHIN).await;
        assert_eq!(service.node_status().phase, NodePhase::Binding);
        service.hint(SyncHint::AppBackground);
    };
    tokio::join!(asked, away);
    drop(slow);
    tokio::time::sleep(STARTS_WITHIN).await;
    assert!(!dir.path().join("blobs").exists(), "the stores were opened");
    service.shutdown().await;
}

/// Hands its node over only when told to.
struct HeldBinder {
    inner: IrohBinder,
    /// The node, once it is bound.
    bound: Arc<Mutex<Weak<IrohTransport>>>,
    is_bound: Arc<Notify>,
    hand_over: Arc<Notify>,
}

impl TransportBinder for HeldBinder {
    type Transport = IrohTransport;

    fn new_node_secret(&self) -> Result<NodeSecret, TransportError> {
        self.inner.new_node_secret()
    }

    async fn bind(
        &self,
        secret: NodeSecret,
        events: EventSink,
    ) -> Result<Arc<IrohTransport>, TransportError> {
        let node = self.inner.bind(secret, events).await?;
        *self.bound.lock().expect("lock") = Arc::downgrade(&node);
        self.is_bound.notify_one();
        self.hand_over.notified().await;
        Ok(node)
    }
}

/// A node that arrives as the service stops, too late for it to be run, is
/// shut down all the same. On one thread, so that it is always behind the
/// stop in the queue.
#[tokio::test]
async fn a_node_bound_as_the_service_stops_is_shut_down() {
    let dir = tempfile::tempdir().expect("tempdir");
    let bound = Arc::new(Mutex::new(Weak::new()));
    let (is_bound, hand_over) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
    let binder = HeldBinder {
        inner: loopback_binder_for_test(dir.path()),
        bound: Arc::clone(&bound),
        is_bound: Arc::clone(&is_bound),
        hand_over: Arc::clone(&hand_over),
    };
    let service = service_with(
        binder,
        Arc::new(NodeOnly::default()),
        dir.path(),
        Tunables::default(),
    );
    tokio::join!(
        async {
            service.node().await.map(|_| ()).expect_err("stopped");
        },
        async {
            is_bound.notified().await;
            // The bind is woken first, then the service it answers to.
            hand_over.notify_one();
            service.shutdown().await;
        },
    );
    // Nobody waits for the late node, so its end is waited for here: it is
    // let go of once it has shut down, or without that if nothing did it.
    let late = bound.lock().expect("lock").clone();
    tokio::time::timeout(BINDS_WITHIN, async {
        while late.strong_count() > 0 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("the late node is let go of");

    bind(&Identity::generate(), dir.path())
        .await
        .shutdown()
        .await
        .expect("shutdown");
}
