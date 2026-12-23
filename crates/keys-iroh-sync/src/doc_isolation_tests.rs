//! A sync round is about one document, whatever the peer's messages say.
//!
//! The peer here is a bare endpoint speaking the docs protocol by hand, so
//! it can send what a well-behaved iroh-docs never would. The node is
//! bound to loopback only.

use std::time::Duration;

use iroh::endpoint::Connection;
use iroh::{Endpoint, SecretKey};
use iroh_docs::{
    ALPN as DOCS_ALPN, AuthorId, ContentStatus, DocTicket, NamespaceId, RecordIdentifier,
    SignedEntry,
};
use serde::{Deserialize, Serialize};

use crate::node::{bind_loopback_for_test, loopback_endpoint_builder};
use crate::{Identity, IrohNode, NodeConfig};

/// The docs protocol's messages, field for field and variant for variant
/// (iroh-docs keeps its own private). `K` is a record id: raw bytes when
/// sent, so a malformed one can be, and iroh-docs' own type when read.
#[derive(Debug, Serialize, Deserialize)]
enum WireMessage<K> {
    Init {
        namespace: NamespaceId,
        message: WireParts<K>,
    },
    Sync(WireParts<K>),
    Abort {
        reason: iroh_docs::net::AbortReason,
    },
}

#[derive(Debug, Serialize, Deserialize)]
struct WireParts<K> {
    parts: Vec<WirePart<K>>,
}

#[derive(Debug, Serialize, Deserialize)]
enum WirePart<K> {
    Fingerprint {
        range: WireRange<K>,
        fingerprint: [u8; 32],
    },
    Items {
        range: WireRange<K>,
        values: Vec<(SignedEntry, ContentStatus)>,
        have_local: bool,
    },
}

#[derive(Debug, Serialize, Deserialize)]
struct WireRange<K> {
    x: K,
    y: K,
}

/// Longest a round, or a call into the node after one, may take.
const ROUND_DEADLINE: Duration = Duration::from_secs(20);
/// More than any reply here comes to.
const MAX_REPLY_BYTES: usize = 1024 * 1024;

/// The record id with every byte of its document and author `fill`: with
/// 0 or 0xff, the lowest or highest there is.
fn record_id_of(fill: u8) -> Vec<u8> {
    RecordIdentifier::new(
        NamespaceId::from(&[fill; 32]),
        AuthorId::from(&[fill; 32]),
        b"",
    )
    .as_bytes()
    .to_vec()
}

/// Opens a round for `doc` that asks for everything from `x` to `y`, and
/// returns the entries in the first reply: `None` if the node ended the
/// round without one.
async fn ask_for_range(
    conn: &Connection,
    doc: NamespaceId,
    x: Vec<u8>,
    y: Vec<u8>,
) -> Option<Vec<SignedEntry>> {
    let request = WireMessage::Init {
        namespace: doc,
        message: WireParts {
            parts: vec![WirePart::Items {
                range: WireRange { x, y },
                values: Vec::new(),
                have_local: false,
            }],
        },
    };
    let request = postcard::to_stdvec(&request).expect("encode request");
    let (mut send, mut recv) = conn.open_bi().await.expect("open stream");
    let len = u32::try_from(request.len()).expect("short request");
    send.write_all(&len.to_be_bytes()).await.expect("send len");
    send.write_all(&request).await.expect("send request");
    send.finish().expect("finish request");

    let mut len = [0; 4];
    recv.read_exact(&mut len).await.ok()?;
    let len = usize::try_from(u32::from_be_bytes(len)).expect("fits");
    assert!(len <= MAX_REPLY_BYTES, "reply of {len} bytes");
    let mut reply = vec![0; len];
    recv.read_exact(&mut reply).await.ok()?;
    let reply: WireMessage<RecordIdentifier> = postcard::from_bytes(&reply).expect("decode reply");
    match reply {
        WireMessage::Sync(message) => Some(
            message
                .parts
                .into_iter()
                .flat_map(|part| match part {
                    WirePart::Items { values, .. } => values,
                    WirePart::Fingerprint { .. } => Vec::new(),
                })
                .map(|(entry, _)| entry)
                .collect(),
        ),
        other => panic!("expected entries, got {other:?}"),
    }
}

/// A loopback node, and fresh bare endpoints to dial it with.
struct NodeAndPeer {
    node: std::sync::Arc<IrohNode>,
    _dirs: [tempfile::TempDir; 2],
}

impl NodeAndPeer {
    async fn new() -> Self {
        let blob_dir = tempfile::tempdir().expect("blob dir");
        let doc_dir = tempfile::tempdir().expect("doc dir");
        let node = bind_loopback_for_test(NodeConfig {
            identity: Identity::generate(),
            blob_dir: blob_dir.path().to_string_lossy().into_owned(),
            doc_dir: doc_dir.path().to_string_lossy().into_owned(),
            relay_urls: vec![],
        })
        .await
        .expect("bind node");
        Self {
            node,
            _dirs: [blob_dir, doc_dir],
        }
    }

    /// A fresh dialling endpoint: the node tracks sync state per peer, so a
    /// new one each round keeps a second round from being refused as
    /// already syncing, which the test would otherwise misread.
    async fn new_peer() -> Endpoint {
        loopback_endpoint_builder(SecretKey::generate())
            .expect("peer builder")
            .bind()
            .await
            .expect("bind peer")
    }

    /// Makes a document holding one entry.
    async fn doc_with_entry(&self) -> String {
        let doc = self.node.create_doc().await.expect("create doc");
        self.node
            .set_entry(doc.clone(), b"key".to_vec(), doc.clone().into_bytes())
            .await
            .expect("set entry");
        doc
    }

    /// Connects a fresh peer to the node's docs protocol, and returns the
    /// peer, the connection and `doc`'s id.
    async fn connect(&self, doc: &str) -> (Endpoint, Connection, NamespaceId) {
        let ticket: DocTicket = self
            .node
            .share_doc(doc.to_owned(), false)
            .await
            .expect("share doc")
            .parse()
            .expect("parse ticket");
        let addr = ticket.nodes.first().expect("node address").clone();
        let peer = Self::new_peer().await;
        let conn = peer.connect(addr, DOCS_ALPN).await.expect("connect");
        (peer, conn, ticket.capability.id())
    }

    async fn close(self) {
        self.node.shutdown().await.expect("shutdown");
    }
}

/// Whatever range a peer names, a round answers with entries of the
/// document it was opened for, and all of them: never another document's.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_round_answers_only_for_the_document_it_was_opened_for() {
    let nodes = NodeAndPeer::new().await;
    let shared = nodes.doc_with_entry().await;
    // Ids are random, so with several others some sort below the shared one
    // and some above it (all on one side in 2 runs of 9).
    for _ in 0..8 {
        nodes.doc_with_entry().await;
    }

    let (lowest, highest) = (record_id_of(0), record_id_of(0xff));
    let mut below_highest = highest.clone();
    *below_highest.last_mut().expect("not empty") -= 1;
    let mut above_lowest = lowest.clone();
    *above_lowest.last_mut().expect("not empty") += 1;
    let ranges = [
        ("lowest to highest", lowest.clone(), highest.clone()),
        ("wrapping round the top", highest, below_highest),
        ("wrapping round the bottom", above_lowest, lowest.clone()),
        ("the whole document", lowest.clone(), lowest),
    ];
    let mut wrong = Vec::new();
    for (name, x, y) in ranges {
        let (peer, conn, doc) = nodes.connect(&shared).await;
        let entries = tokio::time::timeout(ROUND_DEADLINE, ask_for_range(&conn, doc, x, y))
            .await
            .expect("round took too long")
            .expect("the node answers");
        let of_shared = entries
            .iter()
            .filter(|e| e.entry().namespace() == doc)
            .count();
        if (of_shared, entries.len()) != (1, 1) {
            wrong.push(format!("{name}: {of_shared} of {}", entries.len()));
        }
        peer.close().await;
    }
    assert!(
        wrong.is_empty(),
        "entries of the shared document, of all returned: {wrong:?}"
    );
    nodes.close().await;
}

/// A record id too short to be one ends that round and nothing else: the
/// node still writes, and still answers the next round.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_malformed_record_id_ends_only_its_own_round() {
    let nodes = NodeAndPeer::new().await;
    let doc = nodes.doc_with_entry().await;
    let (peer, conn, id) = nodes.connect(&doc).await;
    let answer = tokio::time::timeout(
        ROUND_DEADLINE,
        ask_for_range(&conn, id, vec![0], vec![0xff]),
    )
    .await
    .expect("round took too long");
    assert!(answer.is_none(), "a malformed id was answered: {answer:?}");
    peer.close().await;

    tokio::time::timeout(
        ROUND_DEADLINE,
        nodes
            .node
            .set_entry(doc.clone(), b"after".to_vec(), b"after".to_vec()),
    )
    .await
    .expect("write took too long")
    .expect("the node still writes");
    let (peer, conn, id) = nodes.connect(&doc).await;
    let entries = tokio::time::timeout(
        ROUND_DEADLINE,
        ask_for_range(&conn, id, record_id_of(0), record_id_of(0)),
    )
    .await
    .expect("round took too long")
    .expect("the node still answers");
    assert_eq!(entries.len(), 2);
    peer.close().await;
    nodes.close().await;
}
