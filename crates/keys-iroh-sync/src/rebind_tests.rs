//! A node bound again on the stores of the one before it.
//!
//! Both nodes open the same two databases, which take one holder at a time.
//! Everything here is bound to loopback only.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use crate::node::bind_loopback_for_test;
use crate::{Identity, IrohNode, NodeConfig};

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
