//! Says which of a stopped device's fleet-document entries it holds no
//! content for: each one's author, key, hash, size and timestamp, never the
//! content itself. Reads only: the device's node is bound offline, on its
//! own folders, and nothing is written. A running device's stores are its
//! node's, and this refuses rather than wait for them. For a scenario that
//! gave up on a read that stayed incomplete, to say whose entry it was
//! waiting for.

use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result};
use keys_ffi::keys_iroh_sync::{Identity, IrohNode, NodeConfig, bind_local_node_for_testing};

use crate::account::read;
use crate::account_pair::{BLOB_DIR, DOC_DIR, FLEET_DOC_FILE, NODE_IDENTITY_FILE};
use crate::pairing::hex;

/// How long to wait for an entry's content from the device's own store: it
/// is there at once or not at all, as the node has no peers.
const OWN_STORE_WAIT: Duration = Duration::from_millis(200);
/// How long to wait for the device's stores: a stopped device's open at
/// once, and a running device's node keeps them, which would otherwise
/// leave the bind waiting for good.
const STORES_FREE_WAIT: Duration = Duration::from_secs(10);

/// Prints `missing-content:` lines for each entry of the fleet document of
/// the stopped device kept in `device` whose content its store doesn't
/// hold, then how many entries there were and how many lacked content.
pub async fn report(device: &Path) -> Result<()> {
    let node = tokio::time::timeout(STORES_FREE_WAIT, bind(device))
        .await
        .map_err(|_| anyhow::anyhow!("the device's stores are in use: stop its run first"))??;
    let doc = String::from_utf8(read(device, FLEET_DOC_FILE)?).context("the fleet doc id")?;
    let doc = doc.trim().to_owned();
    if !node.open_existing_doc(doc.clone()).await? {
        println!("missing-content: no fleet document here");
        return Ok(node.shutdown().await?);
    }
    let own = node.author_id().await?;
    let entries = node.list_entries(doc.clone()).await?;
    let mut missing = 0;
    for entry in &entries {
        let held = node
            .fetch_blob_with_deadline(
                doc.clone(),
                entry.hash_hex.clone(),
                entry.size_bytes,
                OWN_STORE_WAIT,
            )
            .await
            .is_ok();
        if !held {
            missing += 1;
            println!(
                "missing-content: author={} own={} key={} hash={} size={} at={}",
                entry.author,
                entry.author == own,
                hex(&entry.key),
                entry.hash_hex,
                entry.size_bytes,
                entry.timestamp_micros
            );
        }
    }
    println!(
        "missing-content: entries={} missing={missing}",
        entries.len()
    );
    Ok(node.shutdown().await?)
}

/// The device's own node, offline: no relay, and no peers to dial.
async fn bind(device: &Path) -> Result<std::sync::Arc<IrohNode>> {
    Ok(bind_local_node_for_testing(NodeConfig {
        identity: Identity {
            secret_key_bytes: read(device, NODE_IDENTITY_FILE)?,
        },
        blob_dir: device.join(BLOB_DIR).to_string_lossy().into_owned(),
        doc_dir: device.join(DOC_DIR).to_string_lossy().into_owned(),
        relay_urls: Vec::new(),
    })
    .await?)
}
