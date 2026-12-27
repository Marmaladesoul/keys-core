//! `durable-write` and `durable-check`: whether what a node says it has
//! done is on disk when it says so.
//!
//! `durable-write` binds a node on `dir`'s stores, makes a document and
//! prints `write: created doc=<id>`, then writes `--writes` entries and
//! prints `write: wrote doc=<id> hash=<hash of the last> writes=<n>
//! took_ms=<ms>`. With `--stop-after replaced` it
//! instead replaces the node's author and prints
//! `write: replaced author=<id>`. After the line `--stop-after` names it
//! waits, still running, for the scenario to kill it: a crash at the moment
//! the node has told its caller (who may have recorded the id, or told
//! another device) and nothing has shut it down.
//!
//! `durable-check` binds a node on the same stores, as a relaunch does, and
//! says what is there: `check: author=<id> authors=<n>` (its author, and how
//! many it holds; a node that can't start fails here), then, with `--doc`, `check: doc missing` or
//! `check: doc open`, then `check: entry missing`, `check: content missing`
//! or `check: whole` for the entry with `--hash`.

use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result};
use keys_ffi::keys_iroh_sync::{Identity, IrohNode, NodeConfig, bind_local_node_for_testing};

const IDENTITY_FILE: &str = "node.identity";
const BLOB_DIR: &str = "node-blobs";
const DOC_DIR: &str = "node-docs";
const ENTRY_KEY: &[u8] = b"durable";
/// About the size of a sealed fleet record.
const ENTRY_BYTES: usize = 6 * 1024;
/// How long the check waits for content: with no peer, only the node's own
/// store can give it, at once.
const OWN_STORE_WAIT: Duration = Duration::from_secs(2);
/// Longer than any scenario waits before it kills the writer.
const WAIT_TO_BE_KILLED: Duration = Duration::from_secs(600);

/// Which line `durable-write` stops after.
#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub enum StopAfter {
    Created,
    Wrote,
    Replaced,
}

async fn bind(dir: &Path) -> Result<std::sync::Arc<IrohNode>> {
    let identity = dir.join(IDENTITY_FILE);
    if !identity.exists() {
        std::fs::create_dir_all(dir.join(BLOB_DIR))?;
        std::fs::create_dir_all(dir.join(DOC_DIR))?;
        std::fs::write(&identity, Identity::generate().secret_key_bytes)?;
    }
    Ok(bind_local_node_for_testing(NodeConfig {
        identity: Identity {
            secret_key_bytes: std::fs::read(&identity).context("reading the node identity")?,
        },
        blob_dir: dir.join(BLOB_DIR).to_string_lossy().into_owned(),
        doc_dir: dir.join(DOC_DIR).to_string_lossy().into_owned(),
        relay_urls: Vec::new(),
    })
    .await?)
}

pub async fn write(dir: &Path, stop_after: StopAfter, writes: usize) -> Result<()> {
    let node = bind(dir).await?;
    if stop_after == StopAfter::Replaced {
        node.replace_author().await?;
        println!("write: replaced author={}", node.author_id().await?);
        tokio::time::sleep(WAIT_TO_BE_KILLED).await;
        anyhow::bail!("nobody stopped the writer");
    }
    let doc = node.create_doc().await?;
    println!("write: created doc={doc}");
    if stop_after == StopAfter::Wrote {
        let started = std::time::Instant::now();
        let mut hash = String::new();
        for n in 1..=writes {
            // The last is the entry `durable-check` looks for; the others
            // are each under a key and with content of their own.
            let key = if n == writes {
                ENTRY_KEY.to_vec()
            } else {
                format!("bulk-{n}").into_bytes()
            };
            // Any content will do: each run has stores of its own.
            let value: Vec<u8> = n
                .to_string()
                .bytes()
                .chain(doc.bytes().cycle())
                .take(ENTRY_BYTES)
                .collect();
            hash = node.set_entry(doc.clone(), key, value).await?;
        }
        println!(
            "write: wrote doc={doc} hash={hash} writes={writes} took_ms={}",
            started.elapsed().as_millis()
        );
    }
    tokio::time::sleep(WAIT_TO_BE_KILLED).await;
    anyhow::bail!("nobody stopped the writer")
}

pub async fn check(dir: &Path, doc: Option<&str>, hash: Option<&str>) -> Result<()> {
    let node = bind(dir).await?;
    println!(
        "check: author={} authors={}",
        node.author_id().await?,
        node.held_author_count().await?
    );
    let Some(doc) = doc else {
        return Ok(node.shutdown().await?);
    };
    if !node.open_existing_doc(doc.to_owned()).await? {
        println!("check: doc missing");
        return Ok(node.shutdown().await?);
    }
    println!("check: doc open");
    if let Some(hash) = hash {
        let entries = node.list_entries(doc.to_owned()).await?;
        match entries
            .iter()
            .find(|e| e.key == ENTRY_KEY && e.hash_hex == hash)
        {
            None => println!("check: entry missing"),
            Some(entry) => {
                let content = node
                    .fetch_blob_with_deadline(
                        doc.to_owned(),
                        hash.to_owned(),
                        entry.size_bytes,
                        OWN_STORE_WAIT,
                    )
                    .await;
                match content {
                    Ok(_) => println!("check: whole"),
                    Err(_) => println!("check: content missing"),
                }
            }
        }
    }
    Ok(node.shutdown().await?)
}
