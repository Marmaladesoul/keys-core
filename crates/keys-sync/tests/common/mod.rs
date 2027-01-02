//! Fakes for driving the core: an in-memory document network shared by any
//! number of nodes, and the host's stores, observer and engine.
//!
//! The network is instantly consistent: an entry written by one node is in
//! every node's listing at once. Peers' heads and copies can also be
//! written straight into it, as any author, which is how tests play a
//! remote device (honest or hostile) without running a second core.

#![allow(dead_code, clippy::missing_panics_doc, clippy::must_use_candidate)]
// The trait is async; most of an in-memory fake's answers aren't.
#![allow(clippy::unused_async_trait_impl)]

pub mod index;
pub mod rekey;

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use ed25519_dalek::SigningKey;

use keys_account::fleet::{FleetRecord, LeftDocument, MovedFrom, VaultEpoch};
use keys_account::vault_head::{VAULT_COPY_KEY, VAULT_HEAD_KEY};
use keys_account::{
    AccountIdentity, DeviceEnrolment, EnrolmentRequest, OtherAccounts, Roster, VaultHead,
    sign_vault_head,
};
use keys_pairing::vault_seal::KEYFILE_KEY_BYTES;
use keys_pairing::{
    AccountKeys, DeviceKeys, DeviceSyncKeys, DeviceVaultKey, FleetKey, RecoverySecret,
};
use keys_sync::{
    AccountConfig, AuthorId, ContentHash, DeviceId, DocEvent, DocId, Entry, EntryPick, EntryQuery,
    EntryRef, EventSink, FileError, IdentityError, IngestError, IngestOutcome, Ingested, KdfBounds,
    KeyError, MirrorHeld, MirrorPoint, NodeId, NodeSecret, PersistenceTap, Picked, RoundEnd,
    SyncActivity, SyncConfig, SyncHost, SyncIdentityStore, SyncObserver, SyncService, Transport,
    TransportBinder, TransportError, TransportEvent, Tunables, VaultEngine, VaultFileSnapshot,
    VaultFiles, VaultId, VaultKey, VaultKeyProvider, VaultSyncStatus, VaultSyncWanted, Vouched,
    WriteAccess, Writers,
};
use tempfile::TempDir;
use zeroize::Zeroizing;

/// How long a test waits for the core before failing.
pub const WAIT_LIMIT: Duration = Duration::from_secs(10);
const POLL: Duration = Duration::from_millis(5);
/// Long enough that a test reads "nothing happened" as nothing will.
pub const SETTLE: Duration = Duration::from_millis(300);
const TICKET_PREFIX: &str = "fake-ticket:";

pub fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Timings small enough for tests, with a derive budget that doesn't
/// refill within one.
pub fn tunables() -> Tunables {
    Tunables {
        foreign_call_timeout: Duration::from_millis(400),
        ingest_timeout: Duration::from_secs(2),
        transport_call_timeout: Duration::from_secs(2),
        safety_tick: Duration::from_millis(250),
        backoff_initial: Duration::from_millis(10),
        backoff_max: Duration::from_millis(80),
        network_debounce: Duration::from_millis(10),
        derive_burst: 3,
        derive_refill: Duration::from_secs(600),
        others_turn_free: Duration::from_secs(1),
        rounds_failing_after: Duration::from_millis(50),
        fleet_read_deadline: Duration::from_secs(1),
        fleet_fetch_patience: Duration::from_millis(100),
        friendship_read_deadline: Duration::from_secs(1),
        fleet_read_interval: Duration::from_millis(20),
        fleet_follow_deadline: Duration::from_secs(2),
        // Served only while a device is still to follow, unless a test
        // gives a move a window of its own.
        previous_doc_serve_window: Duration::ZERO,
        ..Tunables::default()
    }
}

/// Polls `cond` until it holds.
pub async fn until(what: &str, mut cond: impl FnMut() -> bool) {
    let deadline = tokio::time::Instant::now() + WAIT_LIMIT;
    while !cond() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for {what}"
        );
        tokio::time::sleep(POLL).await;
    }
}

pub fn vault(name: &str) -> VaultId {
    VaultId::new(name).expect("vault id")
}

pub fn wanted(vault: &VaultId, doc: Option<DocId>) -> VaultSyncWanted {
    VaultSyncWanted {
        vault: vault.clone(),
        doc,
        enabled: true,
        fleet_vault: None,
    }
}

// ---- the account --------------------------------------------------------

/// A device of the test account.
pub struct Device {
    pub keys: DeviceKeys,
    pub author: AuthorId,
    pub enrolment: DeviceEnrolment,
}

impl Device {
    pub fn id(&self) -> DeviceId {
        self.enrolment.device_id().into()
    }

    /// The device's id as the fleet's records name it.
    pub fn fleet_id(&self) -> keys_account::fleet::DeviceId {
        self.enrolment.device_id()
    }

    pub fn sync_keys(&self) -> Arc<DeviceSyncKeys> {
        Arc::new(
            DeviceSyncKeys::from_stored(&self.keys.sync_keys().to_stored()).expect("sync keys"),
        )
    }

    pub fn vault_key(&self) -> Arc<DeviceVaultKey> {
        Arc::new(
            DeviceVaultKey::from_stored(&self.keys.vault_key().to_stored()).expect("vault key"),
        )
    }
}

/// A usable Ed25519 key that is no device's: the Ed25519 half of a fresh
/// signing key, as a stand-in transport id.
fn usable_key() -> [u8; 32] {
    keys_pairing::keys::ed25519_half(&DeviceKeys::generate().expect("rng").public_keys().signing)
}

pub struct Account {
    keys: Arc<AccountKeys>,
    recovery: Arc<RecoverySecret>,
}

impl Account {
    pub fn new() -> Self {
        let (keys, recovery) = AccountKeys::generate().expect("rng");
        Self {
            keys: Arc::new(keys),
            recovery: Arc::new(recovery),
        }
    }

    /// The account's recovery key, as the user's recovery code gives it.
    pub fn recovery_secret(&self) -> Arc<RecoverySecret> {
        Arc::clone(&self.recovery)
    }

    /// The account's keys, as a removal is given them.
    pub fn keys(&self) -> Arc<AccountKeys> {
        Arc::clone(&self.keys)
    }

    /// An enrolment of a device of someone else's that reuses `of`'s
    /// endpoint id, as whoever holds the account identity key can sign: it
    /// clashes with `of`'s. (Naming `of`'s device id with other keys needs
    /// `of`'s own signature, which nobody else has.)
    pub fn squatting_enrolment(&self, of: &Device) -> DeviceEnrolment {
        let other = DeviceKeys::generate().expect("rng");
        DeviceEnrolment::sign(
            &self.keys,
            &EnrolmentRequest::sign(&other, of.enrolment.endpoint_id(), usable_key()),
        )
        .expect("signs")
    }

    pub fn device(&self) -> Arc<Device> {
        self.device_writing_under(AuthorId(usable_key()))
    }

    /// A device claiming the author id `author`, whoever writes under it.
    pub fn device_writing_under(&self, author: AuthorId) -> Arc<Device> {
        let keys = DeviceKeys::generate().expect("rng");
        let enrolment = DeviceEnrolment::sign(
            &self.keys,
            &EnrolmentRequest::sign(&keys, usable_key(), author.0),
        )
        .expect("enrols");
        Arc::new(Device {
            keys,
            author,
            enrolment,
        })
    }

    /// The account identity public key.
    pub fn identity(&self) -> [u8; keys_pairing::keys::SIGNING_PUBLIC_KEY_BYTES] {
        self.keys.public_keys().identity
    }

    pub fn recovery(&self) -> [u8; 32] {
        self.keys.public_keys().recovery
    }

    /// The account's statement that `vault`'s epoch `epoch` syncs through
    /// `doc`, under the keyfile whose key is [`index::KEYFILE_KEY`].
    pub fn vault_epoch(&self, vault: [u8; 16], doc: DocId, epoch: u64) -> VaultEpoch {
        self.epoch_with(vault, doc, epoch, index::KEYFILE_KEY, &[])
    }

    /// The account's statement that `vault` moved to `doc` at `epoch`, under
    /// the keyfile whose key is [`rekey::NEW_KEYFILE_KEY`], carrying
    /// `moved_from`, the proof of the move under the old epoch's keyfile.
    pub fn moved_epoch(
        &self,
        vault: [u8; 16],
        doc: DocId,
        epoch: u64,
        moved_from: Option<&MovedFrom<'_>>,
    ) -> VaultEpoch {
        let left: Vec<_> = moved_from.map(LeftDocument::from).into_iter().collect();
        self.epoch_with(vault, doc, epoch, rekey::NEW_KEYFILE_KEY, &left)
    }

    /// The account's statement that `vault` is on `doc` at `epoch`, under the
    /// keyfile whose key is `keyfile_key`, having left `left`.
    pub fn epoch_with(
        &self,
        vault: [u8; 16],
        doc: DocId,
        epoch: u64,
        keyfile_key: [u8; KEYFILE_KEY_BYTES],
        left: &[LeftDocument],
    ) -> VaultEpoch {
        let factors = index::factors(keyfile_key);
        VaultEpoch::sign(&self.keys, &vault, &access(doc), epoch, &factors, left)
    }

    pub fn roster(&self, devices: &[&Arc<Device>]) -> Roster {
        self.roster_of(devices.iter().map(|d| d.enrolment.clone()))
    }

    /// The account as one of the others that write a vault, listing
    /// `devices`: its own, or someone else's just as they enrolled
    /// themselves, which is the most it can say of them.
    pub fn listing(&self, devices: &[&Arc<Device>]) -> (AccountIdentity, Roster) {
        let roster =
            self.roster_of(devices.iter().map(|d| {
                DeviceEnrolment::sign(&self.keys, &d.enrolment.request()).expect("enrols")
            }));
        (self.identity(), roster)
    }

    fn roster_of(&self, enrolments: impl Iterator<Item = DeviceEnrolment>) -> Roster {
        let forms: Vec<_> = enrolments.map(|enrolment| enrolment.to_bytes()).collect();
        Roster::open(
            &self.identity(),
            forms
                .iter()
                .map(<[u8; keys_account::enrolment::ENROLMENT_BYTES]>::as_slice),
        )
        .expect("roster")
    }
}

/// Two accounts, the first of which comes first where accounts are taken in
/// turn: that one is the hostile one in a test of what it can do to the
/// other. Which of two comes first is chance.
pub fn hostile_then_honest() -> (Account, Account) {
    let (one, two) = (Account::new(), Account::new());
    if one.identity() < two.identity() {
        (one, two)
    } else {
        (two, one)
    }
}

/// The other accounts that write a vault, from what each lists
/// ([`Account::listing`]).
pub fn others<const N: usize>(listings: [(AccountIdentity, Roster); N]) -> OtherAccounts {
    let mut accounts = OtherAccounts::default();
    for (account, roster) in listings {
        accounts.insert(account, roster).expect("few enough");
    }
    accounts
}

// ---- the network --------------------------------------------------------

/// Switches a test flips to make one device's transport misbehave.
#[derive(Default)]
pub struct Faults {
    pub offline: AtomicBool,
    pub hang_open: AtomicBool,
    pub hang_drop: AtomicBool,
    pub newer_entry_exists: AtomicBool,
    pub fail_set_entry: AtomicBool,
    /// Writes to these documents fail.
    pub fail_set_entry_in: Mutex<BTreeSet<DocId>>,
    /// Writes to this document fail once this many more have landed.
    pub fail_set_entry_in_after: Mutex<Option<(DocId, usize)>>,
    /// Opens fail while set.
    pub fail_open: AtomicBool,
    /// Binding a node waits while set.
    pub hang_bind: AtomicBool,
    /// Creates and joins wait while set.
    pub hang_pairing: AtomicBool,
    /// Listings wait while set.
    pub hang_list: AtomicBool,
    /// Full listings, as a fleet read makes, wait while set.
    pub hang_list_all: AtomicBool,
    /// Asking this device's own store for a value waits while set.
    pub hang_held: AtomicBool,
    /// Writes wait while set.
    pub hang_set_entry: AtomicBool,
    /// Ticket shares wait while set.
    pub hang_share_ticket: AtomicBool,
    /// Shares of this document's ticket wait while set.
    pub hang_share_ticket_of: Mutex<Option<DocId>>,
    /// Listings of unknown writers say there are too many while set, as a
    /// document flooded with them does.
    pub flooded: AtomicBool,
    /// Entries a full listing gives as they were here, though they have been
    /// replaced since, as one under way when the newer ones land does.
    pub listed_before_replaced: Mutex<Vec<Entry>>,
    /// Entries a read gives as they were here, with the values this device
    /// holds, though they have been replaced since: as one that ended just before the newer
    /// ones landed did, so what it read was whole but is overtaken.
    pub read_before_replaced: Mutex<Vec<Entry>>,
    /// Blobs this device fetches with their last byte changed.
    pub corrupt: Mutex<BTreeSet<ContentHash>>,
    /// Content gone from this device's own store, as evicted content is,
    /// though it fetched or wrote it.
    pub gone_from_store: Mutex<BTreeSet<ContentHash>>,
    /// Content of which a failed fetch left part in this device's store.
    pub landed_in_part: Mutex<BTreeSet<ContentHash>>,
    /// Content this device's own store can't read back.
    pub unreadable_in_store: Mutex<BTreeSet<ContentHash>>,
    /// Content this device's own store gives back cut short, as a read the
    /// store's end of stopped part way through can.
    pub cut_short_in_store: Mutex<BTreeSet<ContentHash>>,
}

#[derive(Default)]
struct NodeState {
    sink: Option<EventSink>,
    bound: bool,
    open: BTreeSet<DocId>,
    store: BTreeSet<DocId>,
}

#[derive(Default)]
struct NetState {
    docs: BTreeMap<DocId, BTreeMap<(AuthorId, Vec<u8>), Entry>>,
    blobs: BTreeMap<ContentHash, Vec<u8>>,
    nodes: BTreeMap<NodeId, NodeState>,
    faults: BTreeMap<AuthorId, Arc<Faults>>,
    next_doc: u64,
    clock: u64,
    /// Every join: the document, and the endpoints it was to dial besides
    /// its ticket's.
    joins: Vec<(DocId, Vec<NodeId>)>,
    network_changes: u64,
    rounds_held: bool,
    drops_started: Vec<(NodeId, DocId)>,
    opens: Vec<(NodeId, DocId)>,
    /// Every fetch: the hash and the most bytes it would take.
    fetches: Vec<(ContentHash, u64)>,
    /// Every listing of a document's entries, one per round.
    lists: usize,
    /// Each node's listings of the entries under one of a document's keys.
    key_lists: BTreeMap<(NodeId, DocId), usize>,
    /// The query and the number of entries returned, for each listing.
    listed: Vec<(EntryQuery, usize)>,
    /// Content no peer serves: a fetch of it finds nothing.
    withheld: BTreeSet<ContentHash>,
    /// Content a fetch waits on forever, as when its only holder never
    /// answers.
    hung: BTreeSet<ContentHash>,
    /// The node each enrolled endpoint runs on, as last bound.
    endpoints: BTreeMap<NodeId, NodeId>,
    /// What each endpoint's store holds whole: what it wrote and what it
    /// fetched.
    held: BTreeSet<(NodeId, ContentHash)>,
    /// Authors whose entries' content a fetch waits on forever.
    stalled: BTreeSet<AuthorId>,
    /// The author of each entry a fetch waited on so.
    stalls: Vec<AuthorId>,
    /// How many times each node was lost.
    losses: BTreeMap<NodeId, u32>,
    /// Authors whose entries' content takes this long to fetch, until the
    /// store that fetches it holds it.
    slow: BTreeMap<AuthorId, Duration>,
    /// The authors a node was asked to replace, in order.
    replaced_authors: Vec<AuthorId>,
}

#[derive(Clone, Default)]
pub struct FakeNet(Arc<Mutex<NetState>>);

/// How often a fetch nobody answers looks whether its node is lost.
const STALL_POLL: Duration = Duration::from_millis(20);

impl FakeNet {
    /// The authors a node was asked to replace, in order.
    pub fn replaced_authors(&self) -> Vec<AuthorId> {
        lock(&self.0).replaced_authors.clone()
    }

    pub fn faults(&self, author: AuthorId) -> Arc<Faults> {
        Arc::clone(lock(&self.0).faults.entry(author).or_default())
    }

    /// Writes an entry as anyone, waking the nodes that have the doc open.
    pub fn write(&self, doc: DocId, author: AuthorId, key: &[u8], value: Vec<u8>) -> ContentHash {
        let hash = ContentHash::of(&value);
        let sinks = {
            let mut net = lock(&self.0);
            net.clock += 1;
            let entry = Entry {
                author,
                key: key.to_vec(),
                hash,
                size: value.len() as u64,
                timestamp_micros: net.clock,
            };
            net.blobs.insert(hash, value);
            net.docs
                .entry(doc)
                .or_default()
                .insert((author, key.to_vec()), entry);
            net.nodes
                .values()
                .filter(|n| n.bound && n.open.contains(&doc))
                .filter_map(|n| n.sink.clone())
                .collect::<Vec<_>>()
        };
        for sink in sinks {
            sink.send(TransportEvent::Doc {
                doc,
                event: DocEvent::EntriesChanged,
            });
        }
        hash
    }

    /// Tells `node` that its round on `doc` with `peer` ended so.
    pub fn round_ended(&self, node: NodeId, doc: DocId, peer: NodeId, end: RoundEnd) {
        let sink = lock(&self.0).nodes[&node].sink.clone();
        sink.expect("a node running").send(TransportEvent::Doc {
            doc,
            event: DocEvent::SyncFinished { peer, end },
        });
    }

    /// `node` has just opened `doc`: a round with each other node that has
    /// it open finishes, on both sides, unless [`Self::hold_rounds`].
    fn first_rounds(&self, node: NodeId, doc: DocId) {
        let ended: Vec<_> = {
            let net = lock(&self.0);
            if net.rounds_held {
                return;
            }
            let open = |n: &&NodeState| n.bound && n.open.contains(&doc);
            let Some(sink) = net.nodes.get(&node).filter(open).map(|n| n.sink.clone()) else {
                return;
            };
            (net.nodes.iter())
                .filter(|(other, n)| **other != node && open(n))
                .flat_map(|(other, n)| [(sink.clone(), *other), (n.sink.clone(), node)])
                .collect()
        };
        for (sink, peer) in ended {
            if let Some(sink) = sink {
                sink.send(TransportEvent::Doc {
                    doc,
                    event: DocEvent::SyncFinished {
                        peer,
                        end: RoundEnd::Synced,
                    },
                });
            }
        }
    }

    /// Opening a document finishes no round from now on: a test says when
    /// one ends ([`Self::round_ended`]).
    pub fn hold_rounds(&self) {
        lock(&self.0).rounds_held = true;
    }

    /// Writes `count` small entries under `author`, each under its own key,
    /// as a writer flooding the document does.
    pub fn flood(&self, doc: DocId, author: AuthorId, count: usize) {
        for index in 0..count {
            let key = format!("flood-{index}");
            self.write(doc, author, key.as_bytes(), index.to_le_bytes().to_vec());
        }
    }

    /// `count` strangers, numbered from `from`, each write junk under every
    /// key in `doc`. Returns who they are.
    pub fn crowd(&self, doc: DocId, from: u32, count: u32) -> Vec<AuthorId> {
        let keys: BTreeSet<Vec<u8>> = lock(&self.0).docs[&doc]
            .keys()
            .map(|(_, key)| key.clone())
            .collect();
        let mut strangers = Vec::new();
        for index in from..from + count {
            let mut author = [0; 32];
            author[4..8].copy_from_slice(&index.to_be_bytes());
            for key in &keys {
                self.write(doc, AuthorId(author), key, author.to_vec());
            }
            strangers.push(AuthorId(author));
        }
        strangers
    }

    /// `endpoint`'s store now holds `hash` whole, however it came by it.
    pub fn mark_held(&self, endpoint: NodeId, hash: ContentHash) {
        lock(&self.0).held.insert((endpoint, hash));
    }

    /// Whether `endpoint`'s store holds `hash` whole.
    pub fn holds(&self, endpoint: NodeId, hash: ContentHash) -> bool {
        lock(&self.0).held.contains(&(endpoint, hash))
    }

    /// Makes every other node's fetch of content `author` wrote wait
    /// forever, so a peer that is up holds none of what `author` writes from
    /// now on.
    pub fn stall_fetches_by(&self, author: AuthorId) {
        lock(&self.0).stalled.insert(author);
    }

    /// How many fetches of what `author` wrote have waited forever.
    pub fn stalls_by(&self, author: AuthorId) -> usize {
        let net = lock(&self.0);
        net.stalls.iter().filter(|a| **a == author).count()
    }

    /// Everything `author` writes takes `each` to arrive elsewhere, the first
    /// time a node fetches it.
    pub fn slow_fetches_by(&self, author: AuthorId, each: Duration) {
        lock(&self.0).slow.insert(author, each);
    }

    /// Lets fetches of what `author` wrote through again, from the next read.
    pub fn unstall_fetches_by(&self, author: AuthorId) {
        lock(&self.0).stalled.remove(&author);
    }

    /// The node at `endpoint` connects to every other that has `doc` open.
    pub fn connects(&self, endpoint: NodeId, doc: DocId) {
        let sinks: Vec<_> = {
            let net = lock(&self.0);
            (net.nodes.iter())
                .filter(|(node, n)| **node != endpoint && n.bound && n.open.contains(&doc))
                .filter_map(|(_, n)| n.sink.clone())
                .collect()
        };
        for sink in sinks {
            sink.send(TransportEvent::Doc {
                doc,
                event: DocEvent::NeighborUp(endpoint),
            });
        }
    }

    /// `device` publishes `copy` as its head number `sequence`.
    pub fn publish_as(&self, device: &Device, doc: DocId, sequence: u64, copy: &[u8]) {
        self.write(doc, device.author, VAULT_COPY_KEY, copy.to_vec());
        let head = sign_vault_head(
            device.keys.sync_keys(),
            &doc.0,
            sequence,
            VaultHead {
                content_hash: ContentHash::of(copy).0,
                size: copy.len() as u64,
            },
        );
        self.write(doc, device.author, VAULT_HEAD_KEY, head);
    }

    /// The copy `author` currently offers in `doc`.
    pub fn copy_of(&self, doc: DocId, author: AuthorId) -> Option<Vec<u8>> {
        let net = lock(&self.0);
        let entry = net
            .docs
            .get(&doc)?
            .get(&(author, VAULT_COPY_KEY.to_vec()))?;
        net.blobs.get(&entry.hash).cloned()
    }

    /// Whether `author` offers `copy` in `doc`, with a head written after
    /// it (a publish writes the copy, then the head).
    pub fn offers(&self, doc: DocId, author: AuthorId, copy: &[u8]) -> bool {
        let net = lock(&self.0);
        let Some(entries) = net.docs.get(&doc) else {
            return false;
        };
        let (Some(c), Some(h)) = (
            entries.get(&(author, VAULT_COPY_KEY.to_vec())),
            entries.get(&(author, VAULT_HEAD_KEY.to_vec())),
        ) else {
            return false;
        };
        net.blobs.get(&c.hash).map(Vec::as_slice) == Some(copy)
            && h.timestamp_micros > c.timestamp_micros
    }

    pub fn head_of(&self, doc: DocId, author: AuthorId) -> Option<ContentHash> {
        let net = lock(&self.0);
        Some(
            net.docs
                .get(&doc)?
                .get(&(author, VAULT_HEAD_KEY.to_vec()))?
                .hash,
        )
    }

    /// `author`'s entries in `doc`, as they are now.
    pub fn written_by(&self, doc: DocId, author: AuthorId) -> Vec<Entry> {
        let net = lock(&self.0);
        let entries = net.docs.get(&doc).into_iter().flat_map(|d| d.values());
        entries.filter(|e| e.author == author).cloned().collect()
    }

    /// The content each of `author`'s entries in `doc` names.
    pub fn hashes_by(&self, doc: DocId, author: AuthorId) -> Vec<ContentHash> {
        let net = lock(&self.0);
        net.docs.get(&doc).map_or_else(Vec::new, |d| {
            d.iter()
                .filter(|((a, _), _)| *a == author)
                .map(|(_, e)| e.hash)
                .collect()
        })
    }

    pub fn entries_by(&self, doc: DocId, author: AuthorId) -> usize {
        let net = lock(&self.0);
        net.docs
            .get(&doc)
            .map_or(0, |d| d.keys().filter(|(a, _)| *a == author).count())
    }

    /// Whether `node` has `doc` open (and is up).
    pub fn is_open(&self, node: NodeId, doc: DocId) -> bool {
        lock(&self.0)
            .nodes
            .get(&node)
            .is_some_and(|n| n.bound && n.open.contains(&doc))
    }

    pub fn in_store(&self, node: NodeId, doc: DocId) -> bool {
        lock(&self.0)
            .nodes
            .get(&node)
            .is_some_and(|n| n.store.contains(&doc))
    }

    /// Puts `doc` in `node`'s store without opening it.
    pub fn store(&self, node: NodeId, doc: DocId) {
        lock(&self.0)
            .nodes
            .entry(node)
            .or_default()
            .store
            .insert(doc);
    }

    /// A doc nobody has opened.
    pub fn new_doc(&self) -> DocId {
        let mut net = lock(&self.0);
        net.next_doc += 1;
        let id = made_doc(net.next_doc);
        net.docs.entry(id).or_default();
        id
    }

    /// How many documents have been made, by any node.
    pub fn docs_made(&self) -> u64 {
        lock(&self.0).next_doc
    }

    pub fn network_changes(&self) -> u64 {
        lock(&self.0).network_changes
    }

    pub fn drops_started(&self) -> Vec<(NodeId, DocId)> {
        lock(&self.0).drops_started.clone()
    }

    pub fn opens(&self, node: NodeId, doc: DocId) -> usize {
        lock(&self.0)
            .opens
            .iter()
            .filter(|(n, d)| *n == node && *d == doc)
            .count()
    }

    /// The limit each fetch of `hash` was made with.
    pub fn fetches_of(&self, hash: ContentHash) -> Vec<u64> {
        lock(&self.0)
            .fetches
            .iter()
            .filter(|(h, _)| *h == hash)
            .map(|(_, max)| *max)
            .collect()
    }

    /// How many times `node` listed the entries under one of `doc`'s keys.
    pub fn key_lists(&self, node: NodeId, doc: DocId) -> usize {
        let net = lock(&self.0);
        net.key_lists.get(&(node, doc)).copied().unwrap_or_default()
    }

    /// How many times any node listed a document's entries.
    pub fn lists(&self) -> usize {
        lock(&self.0).lists
    }

    /// Stops (`true`) or resumes serving `content`.
    pub fn withhold(&self, content: &[u8], withheld: bool) {
        let hash = ContentHash::of(content);
        let mut net = lock(&self.0);
        if withheld {
            net.withheld.insert(hash);
        } else {
            net.withheld.remove(&hash);
        }
    }

    /// Makes every fetch of `hash` wait forever.
    pub fn hang_fetch(&self, hash: ContentHash) {
        lock(&self.0).hung.insert(hash);
    }

    /// Lets fetches of `hash` through again.
    pub fn unhang_fetch(&self, hash: ContentHash) {
        lock(&self.0).hung.remove(&hash);
    }

    /// Each listing's query and how many entries it returned.
    pub fn listed(&self) -> Vec<(EntryQuery, usize)> {
        lock(&self.0).listed.clone()
    }

    /// The endpoints each join of `doc` was to dial besides its ticket's.
    pub fn joins_of(&self, doc: DocId) -> Vec<Vec<NodeId>> {
        (lock(&self.0).joins.iter())
            .filter(|(joined, _)| *joined == doc)
            .map(|(_, also)| also.clone())
            .collect()
    }

    /// Tells every bound node its transport died.
    pub fn lose(&self, node: NodeId) {
        let sink = {
            let mut net = lock(&self.0);
            let Some(state) = net.nodes.get_mut(&node) else {
                return;
            };
            state.bound = false;
            state.open.clear();
            let sink = state.sink.clone();
            *net.losses.entry(node).or_default() += 1;
            sink
        };
        if let Some(sink) = sink {
            sink.send(TransportEvent::NodeLost);
        }
    }
}

pub struct FakeBinder {
    net: FakeNet,
    author: AuthorId,
    /// The endpoint the device is enrolled with: what a node it fetches
    /// from sees its connection authenticate as.
    endpoint: NodeId,
    pub binds: Arc<AtomicUsize>,
}

impl TransportBinder for FakeBinder {
    type Transport = FakeTransport;

    fn new_node_secret(&self) -> Result<NodeSecret, TransportError> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let mut bytes = self.author.0.to_vec();
        bytes.extend_from_slice(&n.to_be_bytes());
        Ok(NodeSecret::new(Zeroizing::new(
            blake3::hash(&bytes).as_bytes().to_vec(),
        )))
    }

    #[allow(clippy::manual_async_fn)]
    fn bind(
        &self,
        secret: NodeSecret,
        events: EventSink,
    ) -> impl Future<Output = Result<Arc<FakeTransport>, TransportError>> + Send {
        let net = self.net.clone();
        let author = self.author;
        let endpoint = self.endpoint;
        let binds = Arc::clone(&self.binds);
        async move {
            let faults = net.faults(author);
            if faults.offline.load(Ordering::SeqCst) {
                return Err(TransportError::Offline);
            }
            hang_while(&faults.hang_bind).await;
            let node = NodeId(*blake3::hash(secret.expose()).as_bytes());
            {
                let mut state = lock(&net.0);
                let entry = state.nodes.entry(node).or_default();
                entry.sink = Some(events);
                entry.bound = true;
                entry.open.clear();
                state.endpoints.insert(endpoint, node);
            }
            binds.fetch_add(1, Ordering::SeqCst);
            Ok(Arc::new(FakeTransport {
                net,
                node,
                author,
                endpoint,
                faults,
            }))
        }
    }
}

pub struct FakeTransport {
    net: FakeNet,
    node: NodeId,
    author: AuthorId,
    endpoint: NodeId,
    faults: Arc<Faults>,
}

impl FakeTransport {
    /// Spends one write of `doc`'s budget, if it has one: whether it was
    /// already spent.
    fn budget_spent(faults: &Faults, doc: DocId) -> bool {
        let mut budget = lock(&faults.fail_set_entry_in_after);
        match budget.as_mut() {
            Some((limited, left)) if *limited == doc => {
                if *left == 0 {
                    return true;
                }
                *left -= 1;
                false
            }
            _ => false,
        }
    }

    fn up(&self) -> Result<(), TransportError> {
        if self.faults.offline.load(Ordering::SeqCst) {
            return Err(TransportError::Offline);
        }
        let net = lock(&self.net.0);
        if net.nodes.get(&self.node).is_some_and(|n| n.bound) {
            Ok(())
        } else {
            Err(TransportError::NodeLost)
        }
    }

    fn open(&self, doc: DocId) {
        {
            let mut net = lock(&self.net.0);
            let state = net.nodes.entry(self.node).or_default();
            state.store.insert(doc);
            state.open.insert(doc);
        }
        self.net.first_rounds(self.node, doc);
    }
}

/// The `n`th document made on the network: its id is the public key of
/// the namespace secret [`doc_secret`] derives, as a real document's is.
pub fn made_doc(n: u64) -> DocId {
    DocId(doc_secret(n).verifying_key().to_bytes())
}

/// The namespace secret of the `n`th document made.
fn doc_secret(n: u64) -> SigningKey {
    SigningKey::from_bytes(blake3::hash(&n.to_be_bytes()).as_bytes())
}

async fn hang_while(flag: &AtomicBool) {
    while flag.load(Ordering::SeqCst) {
        tokio::time::sleep(POLL).await;
    }
}

impl Transport for FakeTransport {
    fn node_id(&self) -> NodeId {
        self.node
    }

    fn author_id(&self) -> AuthorId {
        self.author
    }

    async fn create_doc(&self) -> Result<DocId, TransportError> {
        self.up()?;
        hang_while(&self.faults.hang_pairing).await;
        let doc = self.net.new_doc();
        self.open(doc);
        Ok(doc)
    }

    async fn join_doc(&self, ticket: String, also: Vec<NodeId>) -> Result<DocId, TransportError> {
        self.up()?;
        hang_while(&self.faults.hang_pairing).await;
        let hex = ticket
            .strip_prefix(TICKET_PREFIX)
            .ok_or(TransportError::InvalidTicket)?;
        let doc = lock(&self.net.0)
            .docs
            .keys()
            .copied()
            .find(|d| hex_of(&d.0) == hex)
            .ok_or(TransportError::InvalidTicket)?;
        lock(&self.net.0).joins.push((doc, also));
        self.open(doc);
        Ok(doc)
    }

    async fn open_doc(&self, doc: DocId) -> Result<(), TransportError> {
        self.up()?;
        lock(&self.net.0).opens.push((self.node, doc));
        hang_while(&self.faults.hang_open).await;
        if self.faults.fail_open.load(Ordering::SeqCst) {
            return Err(TransportError::Failed);
        }
        self.up()?;
        let mut net = lock(&self.net.0);
        let state = net.nodes.entry(self.node).or_default();
        if !state.store.contains(&doc) {
            return Err(TransportError::DocMissing);
        }
        state.open.insert(doc);
        drop(net);
        self.net.first_rounds(self.node, doc);
        Ok(())
    }

    async fn leave_doc(&self, doc: DocId) -> Result<(), TransportError> {
        if let Some(state) = lock(&self.net.0).nodes.get_mut(&self.node) {
            state.open.remove(&doc);
        }
        Ok(())
    }

    async fn drop_doc(&self, doc: DocId) -> Result<(), TransportError> {
        self.up()?;
        lock(&self.net.0).drops_started.push((self.node, doc));
        hang_while(&self.faults.hang_drop).await;
        let mut net = lock(&self.net.0);
        if let Some(state) = net.nodes.get_mut(&self.node) {
            state.open.remove(&doc);
            state.store.remove(&doc);
        }
        if let Some(entries) = net.docs.get_mut(&doc) {
            entries.retain(|(author, _), _| *author != self.author);
        }
        Ok(())
    }

    async fn list_docs(&self) -> Result<Vec<DocId>, TransportError> {
        self.up()?;
        Ok(lock(&self.net.0)
            .nodes
            .get(&self.node)
            .map(|n| n.store.iter().copied().collect())
            .unwrap_or_default())
    }

    fn write_access(&self, ticket: &[u8]) -> Option<WriteAccess> {
        let hex = std::str::from_utf8(ticket)
            .ok()?
            .strip_prefix(TICKET_PREFIX)?;
        lock(&self.net.0)
            .docs
            .keys()
            .copied()
            .find(|d| hex_of(&d.0) == hex)
            .map(access)
    }

    async fn share_ticket(&self, doc: DocId) -> Result<String, TransportError> {
        hang_while(&self.faults.hang_share_ticket).await;
        while *lock(&self.faults.hang_share_ticket_of) == Some(doc) {
            tokio::time::sleep(POLL).await;
        }
        self.up()?;
        Ok(ticket_for(doc))
    }

    async fn list_entries(
        &self,
        doc: DocId,
        query: EntryQuery,
    ) -> Result<Vec<Entry>, TransportError> {
        hang_while(&self.faults.hang_list).await;
        self.up()?;
        let mut net = lock(&self.net.0);
        net.lists += 1;
        let entries: Vec<Entry> = net
            .docs
            .get(&doc)
            .map(|d| {
                d.values()
                    .filter(|e| {
                        query.authors.contains(&e.author) && query.keys.contains(&&e.key[..])
                    })
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        net.listed.push((query, entries.len()));
        Ok(entries)
    }

    async fn list_all_entries(
        &self,
        doc: DocId,
        writers: &Writers,
        max_entries: usize,
    ) -> Result<Vec<Entry>, TransportError> {
        hang_while(&self.faults.hang_list_all).await;
        self.up()?;
        if self.faults.flooded.load(Ordering::SeqCst) {
            return Err(TransportError::TooManyEntries);
        }
        let net = lock(&self.net.0);
        let entries: Vec<Entry> = net
            .docs
            .get(&doc)
            .map(|d| {
                d.values()
                    .filter(|e| writers.take(&e.author))
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();
        if entries.len() > max_entries {
            return Err(TransportError::TooManyEntries);
        }
        let listed = lock(&self.faults.listed_before_replaced);
        let read = lock(&self.faults.read_before_replaced);
        let as_it_was = |entry: Entry| {
            let mut before = listed.iter().chain(read.iter());
            let was = before.find(|e| e.author == entry.author && e.key == entry.key);
            was.cloned().unwrap_or(entry)
        };
        Ok(entries.into_iter().map(as_it_was).collect())
    }

    async fn list_key_entries(
        &self,
        doc: DocId,
        key: &[u8],
        pick: &EntryPick,
    ) -> Result<Picked, TransportError> {
        hang_while(&self.faults.hang_list_all).await;
        self.up()?;
        let mut net = lock(&self.net.0);
        *net.key_lists.entry((self.endpoint, doc)).or_default() += 1;
        let entries = net.docs.get(&doc).into_iter().flat_map(|d| d.values());
        let mut picking = pick.picking();
        entries
            .filter(|e| e.key == key)
            .for_each(|e| picking.offer(e.clone()));
        Ok(picking.picked())
    }

    async fn fetch(
        &self,
        doc: DocId,
        entry: EntryRef,
        hash: ContentHash,
        max_bytes: u64,
    ) -> Result<Vec<u8>, TransportError> {
        self.up()?;
        // A node's own content is in its own store, so reading it back waits
        // on nobody.
        let stalled =
            entry.author != self.author && lock(&self.net.0).stalled.contains(&entry.author);
        if stalled {
            lock(&self.net.0).stalls.push(entry.author);
        }
        if stalled || lock(&self.net.0).hung.contains(&hash) {
            // Nobody answers, until the node it began on is lost.
            let losses = |net: &NetState| net.losses.get(&self.node).copied();
            let began = losses(&lock(&self.net.0));
            loop {
                tokio::time::sleep(STALL_POLL).await;
                if losses(&lock(&self.net.0)) != began {
                    return Err(TransportError::NodeLost);
                }
            }
        }
        // As the real one does, it asks what the entry names only as it
        // begins.
        let blob = {
            let mut net = lock(&self.net.0);
            net.fetches.push((hash, max_bytes));
            let named = net
                .docs
                .get(&doc)
                .and_then(|d| d.get(&(entry.author, entry.key.clone())))
                .filter(|e| e.hash == hash)
                .map(|e| e.size);
            if named.is_some_and(|size| size > max_bytes) {
                return Err(TransportError::ContentTooLarge);
            }
            let named = named.is_some();
            net.blobs
                .get(&hash)
                .filter(|_| named && !net.withheld.contains(&hash))
                .cloned()
        };
        let slow = {
            let net = lock(&self.net.0);
            let here = entry.author == self.author || net.held.contains(&(self.endpoint, hash));
            net.slow.get(&entry.author).copied().filter(|_| !here)
        };
        if let Some(each) = slow {
            tokio::time::sleep(each).await;
        }
        let mut blob = blob.ok_or(TransportError::ContentUnavailable)?;
        if blob.len() as u64 > max_bytes {
            return Err(TransportError::ContentTooLarge);
        }
        if lock(&self.faults.corrupt).contains(&hash)
            && let Some(last) = blob.last_mut()
        {
            *last ^= 1;
        } else {
            // A store keeps only what matches its hash, and a fetch puts
            // back what it had lost.
            lock(&self.net.0).held.insert((self.endpoint, hash));
            lock(&self.faults.gone_from_store).remove(&hash);
        }
        Ok(blob)
    }

    async fn held(
        &self,
        doc: DocId,
        entry: EntryRef,
        hash: ContentHash,
        max_bytes: u64,
    ) -> Result<Option<Vec<u8>>, TransportError> {
        self.up()?;
        hang_while(&self.faults.hang_held).await;
        if lock(&self.faults.unreadable_in_store).contains(&hash) {
            return Err(TransportError::Failed);
        }
        if lock(&self.faults.gone_from_store).contains(&hash) {
            return Ok(None);
        }
        let read_before = lock(&self.faults.read_before_replaced)
            .iter()
            .any(|e| e.author == entry.author && e.key == entry.key && e.hash == hash);
        let net = lock(&self.net.0);
        let named = read_before
            || net
                .docs
                .get(&doc)
                .and_then(|d| d.get(&(entry.author, entry.key)))
                .is_some_and(|e| e.hash == hash);
        let held = net
            .blobs
            .get(&hash)
            .filter(|_| named)
            .filter(|blob| {
                net.held.contains(&(self.endpoint, hash)) && blob.len() as u64 <= max_bytes
            })
            .cloned();
        let cut_short = lock(&self.faults.cut_short_in_store).contains(&hash);
        Ok(held.map(|mut blob| {
            if cut_short {
                blob.truncate(blob.len() / 2);
            }
            blob
        }))
    }

    async fn set_entry(
        &self,
        doc: DocId,
        key: Vec<u8>,
        value: Vec<u8>,
    ) -> Result<ContentHash, TransportError> {
        hang_while(&self.faults.hang_set_entry).await;
        self.up()?;
        if self.faults.newer_entry_exists.load(Ordering::SeqCst) {
            return Err(TransportError::NewerEntryExists);
        }
        if self.faults.fail_set_entry.load(Ordering::SeqCst)
            || lock(&self.faults.fail_set_entry_in).contains(&doc)
            || Self::budget_spent(&self.faults, doc)
        {
            return Err(TransportError::Offline);
        }
        let hash = self.net.write(doc, self.author, &key, value);
        lock(&self.net.0).held.insert((self.endpoint, hash));
        Ok(hash)
    }

    async fn landed_any(&self, hash: ContentHash) -> Result<bool, TransportError> {
        self.up()?;
        Ok(lock(&self.faults.landed_in_part).contains(&hash)
            || lock(&self.net.0).held.contains(&(self.endpoint, hash)))
    }

    async fn held_by(&self, peer: NodeId, hash: ContentHash) -> Result<(), TransportError> {
        loop {
            self.up()?;
            {
                let net = lock(&self.net.0);
                let reachable = net
                    .endpoints
                    .get(&peer)
                    .and_then(|node| net.nodes.get(node))
                    .is_some_and(|n| n.bound);
                if !reachable {
                    return Err(TransportError::Offline);
                }
                if net.held.contains(&(peer, hash)) {
                    return Ok(());
                }
            }
            tokio::time::sleep(POLL).await;
        }
    }

    async fn network_change(&self) {
        lock(&self.net.0).network_changes += 1;
    }

    async fn replace_author(&self) -> Result<(), TransportError> {
        self.up()?;
        lock(&self.net.0).replaced_authors.push(self.author);
        Ok(())
    }

    async fn shutdown(&self) {
        if let Some(state) = lock(&self.net.0).nodes.get_mut(&self.node) {
            state.bound = false;
            state.open.clear();
            state.sink = None;
        }
    }
}

/// What `doc`'s ticket gives over the fake network: a secret of its own.
pub fn access(doc: DocId) -> WriteAccess {
    let secret = doc.0.map(|byte| !byte);
    WriteAccess {
        doc_id: doc.0,
        secret: secret.into(),
    }
}

/// A ticket for `doc`, as the fake transport writes them.
pub fn ticket_for(doc: DocId) -> String {
    format!("{TICKET_PREFIX}{}", hex_of(&doc.0))
}

fn hex_of(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

// ---- the host -----------------------------------------------------------

/// Vault files, by vault. A vault can be made to hang on read.
#[derive(Default)]
pub struct FakeFiles {
    files: Mutex<BTreeMap<VaultId, Vec<u8>>>,
    hanging: Mutex<BTreeSet<VaultId>>,
    pub reads: AtomicUsize,
}

impl FakeFiles {
    pub fn set(&self, vault: &VaultId, bytes: &[u8]) {
        lock(&self.files).insert(vault.clone(), bytes.to_vec());
    }

    /// The vaults it has a file for.
    pub fn vaults(&self) -> Vec<VaultId> {
        lock(&self.files).keys().cloned().collect()
    }

    pub fn get(&self, vault: &VaultId) -> Option<Vec<u8>> {
        lock(&self.files).get(vault).cloned()
    }

    pub fn hang(&self, vault: &VaultId, hang: bool) {
        let mut hanging = lock(&self.hanging);
        if hang {
            hanging.insert(vault.clone());
        } else {
            hanging.remove(vault);
        }
    }
}

impl VaultFiles for FakeFiles {
    fn read(&self, vault: &VaultId) -> Result<VaultFileSnapshot, FileError> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        // Stuck, but not for ever: a core that never gives up on it fails
        // its test instead of hanging the run.
        let give_up = std::time::Instant::now() + 2 * WAIT_LIMIT;
        while lock(&self.hanging).contains(vault) && std::time::Instant::now() < give_up {
            std::thread::sleep(POLL);
        }
        let bytes = self.get(vault).ok_or(FileError::Unavailable)?;
        Ok(VaultFileSnapshot {
            size: bytes.len() as u64,
            bytes,
            // Every file the same age: nothing may lean on it.
            mtime_ms: 0,
        })
    }
}

pub struct FakeKeys {
    pub answer: Mutex<Result<(), KeyError>>,
    pub asked: AtomicUsize,
    /// Asks wait while set.
    pub hang: AtomicBool,
    /// The vaults' keyfile key, [`index::KEYFILE_KEY`] unless a test changes
    /// it; `None` for vaults that open without a keyfile.
    pub keyfile_key: Mutex<Option<[u8; KEYFILE_KEY_BYTES]>>,
    /// Why the vaults' key factors are refused, while their keyfile key is
    /// still given.
    pub vault_key_refused: Mutex<Option<KeyError>>,
    /// The vaults' master password, [`index::PASSWORD`] unless changed.
    pub password: Mutex<Vec<u8>>,
    /// The keyfile key a client keeps aside while it takes a re-key up.
    kept_aside: Mutex<Option<[u8; KEYFILE_KEY_BYTES]>>,
    /// Vaults whose keyfile key the provider refuses, and how.
    pub keyfile_refused: Mutex<BTreeMap<VaultId, KeyError>>,
}

impl Default for FakeKeys {
    fn default() -> Self {
        Self {
            answer: Mutex::new(Ok(())),
            asked: AtomicUsize::new(0),
            hang: AtomicBool::new(false),
            keyfile_key: Mutex::new(Some(index::KEYFILE_KEY)),
            vault_key_refused: Mutex::new(None),
            password: Mutex::new(index::PASSWORD.to_vec()),
            kept_aside: Mutex::new(None),
            keyfile_refused: Mutex::new(BTreeMap::new()),
        }
    }
}

impl FakeKeys {
    pub fn set_keyfile_key(&self, key: Option<[u8; KEYFILE_KEY_BYTES]>) {
        *lock(&self.keyfile_key) = key;
    }

    /// Changes the copy to a re-key's `keyfile_key`, keeping aside the one it
    /// opened with, as a client does until the new document is joined. Asked
    /// again before then, the first one stays kept.
    pub fn change_copy(&self, keyfile_key: [u8; KEYFILE_KEY_BYTES]) {
        let held = lock(&self.keyfile_key).replace(keyfile_key);
        let mut kept_aside = lock(&self.kept_aside);
        *kept_aside = kept_aside.or(held);
    }

    pub fn kept_aside(&self) -> Option<Zeroizing<[u8; KEYFILE_KEY_BYTES]>> {
        (*lock(&self.kept_aside)).map(Zeroizing::new)
    }

    /// The new document is joined: what was kept aside is let go.
    pub fn let_go_of_kept_aside(&self) {
        *lock(&self.kept_aside) = None;
    }
}

impl VaultKeyProvider for FakeKeys {
    fn vault_key(&self, _vault: &VaultId) -> Result<VaultKey, KeyError> {
        self.asked.fetch_add(1, Ordering::SeqCst);
        while self.hang.load(Ordering::SeqCst) {
            std::thread::sleep(POLL);
        }
        (*lock(&self.answer))?;
        if let Some(refused) = *lock(&self.vault_key_refused) {
            return Err(refused);
        }
        Ok(VaultKey {
            password: Zeroizing::new(lock(&self.password).clone()),
            keyfile: None,
        })
    }

    fn keyfile_key(
        &self,
        vault: &VaultId,
    ) -> Result<Option<Zeroizing<[u8; KEYFILE_KEY_BYTES]>>, KeyError> {
        (*lock(&self.answer))?;
        if let Some(refused) = lock(&self.keyfile_refused).get(vault) {
            return Err(*refused);
        }
        Ok((*lock(&self.keyfile_key)).map(Zeroizing::new))
    }
}

/// The node secret and device keys, behind a lock a test can close.
pub struct FakeIdentity {
    secret: Mutex<Option<Vec<u8>>>,
    device: Arc<DeviceSyncKeys>,
    pub locked: AtomicBool,
    pub enrolled: AtomicBool,
}

impl FakeIdentity {
    pub fn new(device: &Device) -> Self {
        Self {
            secret: Mutex::new(None),
            device: device.sync_keys(),
            locked: AtomicBool::new(false),
            enrolled: AtomicBool::new(true),
        }
    }

    fn open(&self) -> Result<(), IdentityError> {
        if self.locked.load(Ordering::SeqCst) {
            Err(IdentityError::Locked)
        } else {
            Ok(())
        }
    }
}

impl SyncIdentityStore for FakeIdentity {
    fn load(&self) -> Result<Option<NodeSecret>, IdentityError> {
        self.open()?;
        Ok(lock(&self.secret)
            .as_ref()
            .map(|s| NodeSecret::new(Zeroizing::new(s.clone()))))
    }

    fn store(&self, secret: &NodeSecret) -> Result<(), IdentityError> {
        self.open()?;
        *lock(&self.secret) = Some(secret.expose().to_vec());
        Ok(())
    }

    fn device_keys(&self) -> Result<Option<Arc<DeviceSyncKeys>>, IdentityError> {
        self.open()?;
        Ok(self
            .enrolled
            .load(Ordering::SeqCst)
            .then(|| Arc::clone(&self.device)))
    }
}

type Hook = Box<dyn Fn() + Send + Sync>;

#[derive(Default)]
pub struct FakeObserver {
    pub changes: AtomicUsize,
    pub lines: Mutex<Vec<SyncActivity>>,
    hook: Mutex<Option<Hook>>,
}

impl FakeObserver {
    /// Runs `hook` inside every status callback.
    pub fn on_change(&self, hook: impl Fn() + Send + Sync + 'static) {
        *lock(&self.hook) = Some(Box::new(hook));
    }

    pub fn saw(&self, kind: keys_sync::ActivityKind) -> bool {
        lock(&self.lines).iter().any(|l| l.kind == kind)
    }
}

impl SyncObserver for FakeObserver {
    fn status_changed(&self, _vault: Option<VaultId>) {
        self.changes.fetch_add(1, Ordering::SeqCst);
        if let Some(hook) = lock(&self.hook).as_ref() {
            hook();
        }
    }

    fn activity(&self, activity: SyncActivity) {
        lock(&self.lines).push(activity);
    }
}

type Script = Box<dyn Fn(&[u8]) -> Result<IngestOutcome, IngestError> + Send + Sync>;

/// One adoption a [`FakeEngine`] made: the owner, the copy, the settings
/// approved, the vault file it saved, and where the save's temporary file
/// was to go.
pub type Adoption = (
    DeviceId,
    Vec<u8>,
    keys_sync::KdfCostId,
    PathBuf,
    Option<PathBuf>,
);

/// An unlocked vault. A merge adopts the peer's copy as the vault file and
/// reports it, as a real engine's save would, unless the vault has been at
/// that copy before, which changes nothing; a script can answer instead.
pub struct FakeEngine {
    vault: VaultId,
    files: Arc<FakeFiles>,
    tap: Mutex<Option<PersistenceTap>>,
    script: Mutex<Option<Script>>,
    /// Copies its mirror remembers merging, under the keyfile the vault had
    /// before: known on sight, but they don't open now.
    pub under_old_keyfile: Mutex<Vec<Vec<u8>>>,
    /// Every copy it has vouched for, so a peer offering one back is behind.
    vouched: Mutex<BTreeSet<ContentHash>>,
    /// The changes made to its mirror, and how many of them its file holds.
    changes: AtomicI64,
    saved: AtomicI64,
    /// Its file lacks something its mirror holds, though it owes no save.
    short: AtomicBool,
    pub hang_ingest: AtomicBool,
    /// Taking its tap waits while set.
    pub hang_subscribe: AtomicBool,
    /// How many times it has been asked to take a tap.
    pub subscribe_calls: AtomicUsize,
    pub closed: AtomicBool,
    pub ingested: Mutex<Vec<(DeviceId, Vec<u8>)>>,
    /// Each adoption: the device, the copy and the vault file it saved.
    pub adopted: Mutex<Vec<Adoption>>,
    /// While set, an adoption derives and the copy doesn't open.
    pub adopt_refuses_key: AtomicBool,
    /// How many adoptions it has been asked to make.
    pub adopt_calls: AtomicUsize,
    /// How an adoption's settings are judged against the vault's now, if
    /// the vault's own settings have moved: an adoption judged otherwise
    /// when raised is refused, as a real engine refuses it.
    pub judged_now: Mutex<Option<KdfBounds>>,
}

impl FakeEngine {
    pub fn new(vault: &VaultId, files: &Arc<FakeFiles>) -> Arc<Self> {
        Arc::new(Self {
            vault: vault.clone(),
            files: Arc::clone(files),
            tap: Mutex::new(None),
            script: Mutex::new(None),
            under_old_keyfile: Mutex::default(),
            vouched: Mutex::default(),
            changes: AtomicI64::new(0),
            saved: AtomicI64::new(0),
            short: AtomicBool::new(false),
            hang_ingest: AtomicBool::new(false),
            hang_subscribe: AtomicBool::new(false),
            subscribe_calls: AtomicUsize::new(0),
            closed: AtomicBool::new(false),
            ingested: Mutex::new(Vec::new()),
            adopted: Mutex::new(Vec::new()),
            adopt_refuses_key: AtomicBool::new(false),
            adopt_calls: AtomicUsize::new(0),
            judged_now: Mutex::new(None),
        })
    }

    pub fn subscribed(&self) -> bool {
        lock(&self.tap).is_some()
    }

    /// Writes the vault file, all its mirror in it, and reports it.
    pub fn save(&self, bytes: &[u8]) {
        self.save_as_of(bytes, self.changes());
    }

    /// Writes the vault file as [`Self::save`], from its mirror as it was at
    /// `point`: a save another change landed during.
    pub fn save_as_of(&self, bytes: &[u8], point: MirrorPoint) {
        self.saved.fetch_max(point.0, Ordering::SeqCst);
        self.short.store(false, Ordering::SeqCst);
        self.files.set(&self.vault, bytes);
        self.report(bytes);
    }

    /// How far its mirror has come.
    pub fn changes(&self) -> MirrorPoint {
        MirrorPoint(self.changes.load(Ordering::SeqCst))
    }

    /// An edit of the user's, not saved.
    pub fn edit(&self) {
        self.changes.fetch_add(1, Ordering::SeqCst);
    }

    /// All its mirror is in its file, saved by another process sharing the
    /// mirror: nothing is reported.
    pub fn saved_unreported(&self) {
        self.saved.store(self.changes().0, Ordering::SeqCst);
    }

    /// Replaces its mirror with what another app put in the vault file.
    pub fn replace(&self, bytes: &[u8]) {
        self.files.set(&self.vault, bytes);
        self.report_as(bytes, MirrorHeld::Replaced);
    }

    /// Meets a file another app put in the vault's place that lacks part of
    /// its mirror, and leaves it there.
    pub fn meet_short(&self, bytes: &[u8]) {
        self.files.set(&self.vault, bytes);
        self.short.store(true, Ordering::SeqCst);
        self.report_as(bytes, MirrorHeld::Short);
    }

    /// Reports the file, with how much of its mirror was saved to it.
    fn report(&self, bytes: &[u8]) {
        let saved = MirrorPoint(self.saved.load(Ordering::SeqCst));
        self.report_as(bytes, MirrorHeld::UpTo(saved));
    }

    fn report_as(&self, bytes: &[u8], held: MirrorHeld) {
        lock(&self.vouched).insert(ContentHash::of(bytes));
        if let Some(tap) = lock(&self.tap).as_ref() {
            tap.vouched(
                Vouched {
                    hash: ContentHash::of(bytes),
                    mtime_ms: 0,
                    size: bytes.len() as u64,
                },
                held,
            );
        }
    }

    pub fn script(
        &self,
        f: impl Fn(&[u8]) -> Result<IngestOutcome, IngestError> + Send + Sync + 'static,
    ) {
        *lock(&self.script) = Some(Box::new(f));
    }

    pub fn ingest_count(&self) -> usize {
        lock(&self.ingested).len()
    }
}

impl FakeEngine {
    /// `outcome`, with whether the file has yet to hold the mirror.
    fn ingested_as(&self, outcome: IngestOutcome) -> Ingested {
        let at = self.changes();
        Ingested {
            outcome,
            owed: (at.0 > self.saved.load(Ordering::SeqCst) || self.short.load(Ordering::SeqCst))
                .then_some(at),
        }
    }
}

impl VaultEngine for FakeEngine {
    fn subscribe_persistence(&self, tap: PersistenceTap) {
        self.subscribe_calls.fetch_add(1, Ordering::SeqCst);
        while self.hang_subscribe.load(Ordering::SeqCst) {
            std::thread::sleep(POLL);
        }
        *lock(&self.tap) = Some(tap);
        // The file the engine opened at unlock is one it read from disk.
        if let Some(bytes) = self.files.get(&self.vault) {
            self.report(&bytes);
        }
    }

    fn ingest_peer(
        &self,
        owner: DeviceId,
        copy: &Path,
        _key: &VaultKey,
        must_open: bool,
    ) -> Result<Ingested, IngestError> {
        let bytes =
            std::fs::read(copy).map_err(|_| IngestError::Failed(keys_sync::FailureCode(1)))?;
        while self.hang_ingest.load(Ordering::SeqCst) {
            std::thread::sleep(POLL);
        }
        if self.closed.load(Ordering::SeqCst) {
            return Err(IngestError::Closed);
        }
        let remembered = lock(&self.under_old_keyfile).contains(&bytes);
        let outcome = if remembered && must_open {
            Err(IngestError::VaultKeyRefused)
        } else if remembered {
            Ok(IngestOutcome::NoChange)
        } else if let Some(script) = lock(&self.script).as_ref() {
            let outcome = script(&bytes);
            if matches!(
                outcome,
                Ok(IngestOutcome::Merged | IngestOutcome::ParkedConflicts)
            ) {
                // The script says what the merge did; a test saves it.
                self.edit();
            }
            outcome
        } else if self.files.get(&self.vault).as_deref() == Some(bytes.as_slice())
            || lock(&self.vouched).contains(&ContentHash::of(&bytes))
        {
            // A real merge of a copy this vault has already moved on from
            // changes nothing: taking it as the file would undo later saves.
            Ok(IngestOutcome::NoChange)
        } else {
            self.save(&bytes);
            Ok(IngestOutcome::Merged)
        };
        // Counted once its effects are in place.
        lock(&self.ingested).push((owner, bytes));
        outcome.map(|outcome| self.ingested_as(outcome))
    }

    /// Takes the copy as the vault file, as a real adoption's save would.
    fn adopt_peer_kdf(
        &self,
        owner: DeviceId,
        copy: &Path,
        approved: keys_sync::KdfCostId,
        judged: &KdfBounds,
        _key: &VaultKey,
        vault_file: &Path,
        save_temp_dir: Option<&Path>,
    ) -> Result<Ingested, IngestError> {
        let bytes =
            std::fs::read(copy).map_err(|_| IngestError::Failed(keys_sync::FailureCode(1)))?;
        if self.closed.load(Ordering::SeqCst) {
            return Err(IngestError::Closed);
        }
        self.adopt_calls.fetch_add(1, Ordering::SeqCst);
        if let Some(now) = lock(&self.judged_now).clone().filter(|now| now != judged) {
            return Err(IngestError::KdfChange(keys_sync::PeerKdf {
                proposed: "Argon2id".to_owned(),
                bounds: now,
                cost: approved,
            }));
        }
        if self.adopt_refuses_key.load(Ordering::SeqCst) {
            return Err(IngestError::VaultKeyRefused);
        }
        self.save(&bytes);
        lock(&self.adopted).push((
            owner,
            bytes,
            approved,
            vault_file.to_path_buf(),
            save_temp_dir.map(Path::to_path_buf),
        ));
        Ok(self.ingested_as(IngestOutcome::Merged))
    }
}

// ---- one device running the core ---------------------------------------

/// One device running the core, with everything it was started with, so
/// it can be restarted as the same device.
pub struct Peer {
    pub device: Arc<Device>,
    pub net: FakeNet,
    pub dirs: Arc<TempDir>,
    pub files: Arc<FakeFiles>,
    pub keys: Arc<FakeKeys>,
    pub identity: Arc<FakeIdentity>,
    pub observer: Arc<FakeObserver>,
    pub binds: Arc<AtomicUsize>,
    pub tunables: Tunables,
    pub service: Arc<SyncService<FakeBinder>>,
}

/// What survives a relaunch.
struct Parts {
    device: Arc<Device>,
    net: FakeNet,
    dirs: Arc<TempDir>,
    files: Arc<FakeFiles>,
    keys: Arc<FakeKeys>,
    identity: Arc<FakeIdentity>,
    binds: Arc<AtomicUsize>,
}

impl Parts {
    fn new(net: &FakeNet, device: &Arc<Device>, identity: Arc<FakeIdentity>) -> Self {
        Self {
            device: Arc::clone(device),
            net: net.clone(),
            dirs: Arc::new(TempDir::new().expect("temp dir")),
            files: Arc::new(FakeFiles::default()),
            keys: Arc::new(FakeKeys::default()),
            identity,
            binds: Arc::new(AtomicUsize::new(0)),
        }
    }
}

impl Peer {
    pub fn start(net: &FakeNet, device: &Arc<Device>) -> Self {
        let identity = Arc::new(FakeIdentity::new(device));
        Self::start_with(net, device, identity)
    }

    pub fn start_with(net: &FakeNet, device: &Arc<Device>, identity: Arc<FakeIdentity>) -> Self {
        Self::build(Parts::new(net, device, identity), tunables())
    }

    pub fn start_tuned(net: &FakeNet, device: &Arc<Device>, tunables: Tunables) -> Self {
        let identity = Arc::new(FakeIdentity::new(device));
        Self::build(Parts::new(net, device, identity), tunables)
    }

    fn build(parts: Parts, tunables: Tunables) -> Self {
        let mut config = SyncConfig::new(
            parts.dirs.path().join("state"),
            parts.dirs.path().join("tmp"),
        );
        config.tunables = tunables.clone();
        let observer = Arc::new(FakeObserver::default());
        let host = SyncHost {
            files: Arc::clone(&parts.files) as _,
            keys: Arc::clone(&parts.keys) as _,
            identity: Arc::clone(&parts.identity) as _,
            observer: Arc::clone(&observer) as _,
        };
        let binder = FakeBinder {
            net: parts.net.clone(),
            author: parts.device.author,
            endpoint: NodeId(parts.device.enrolment.endpoint_id()),
            binds: Arc::clone(&parts.binds),
        };
        let service = Arc::new(SyncService::start(config, host, binder));
        Self {
            device: parts.device,
            net: parts.net,
            dirs: parts.dirs,
            files: parts.files,
            keys: parts.keys,
            identity: parts.identity,
            observer,
            binds: parts.binds,
            tunables,
            service,
        }
    }

    /// A fresh core for the same device, store and state directory, as
    /// after a relaunch. Call [`SyncService::shutdown`] (or crash) first.
    pub fn relaunch(&self) -> Self {
        self.relaunch_tuned(self.tunables.clone())
    }

    /// [`Self::relaunch`] with other tunables.
    pub fn relaunch_tuned(&self, tunables: Tunables) -> Self {
        let parts = Parts {
            device: Arc::clone(&self.device),
            net: self.net.clone(),
            dirs: Arc::clone(&self.dirs),
            files: Arc::clone(&self.files),
            keys: Arc::clone(&self.keys),
            identity: Arc::clone(&self.identity),
            binds: Arc::clone(&self.binds),
        };
        Self::build(parts, tunables)
    }

    pub fn status(&self, vault: &VaultId) -> VaultSyncStatus {
        self.service.status(vault)
    }

    /// What a wait that timed out reports: the node, each vault this
    /// device has a file for, the account, and the activity seen.
    pub fn diagnosis(&self) -> String {
        let vaults: Vec<_> = self
            .files
            .vaults()
            .into_iter()
            .map(|vault| (self.status(&vault), vault))
            .collect();
        format!(
            "node {:?}; vaults {vaults:?}; account {:?}; activity {:?}",
            self.service.node_status(),
            self.service.account_status(),
            lock(&self.observer.lines),
        )
    }

    pub fn faults(&self) -> Arc<Faults> {
        self.net.faults(self.device.author)
    }

    pub fn node(&self) -> Option<NodeId> {
        match self.service.node_status().phase {
            keys_sync::NodePhase::Bound { node } => Some(node),
            _ => None,
        }
    }

    pub fn state_dir(&self) -> std::path::PathBuf {
        self.dirs.path().join("state")
    }

    /// Attaches an engine for `vault` and waits until it reports.
    pub async fn unlock(&self, vault: &VaultId) -> Arc<FakeEngine> {
        let engine = FakeEngine::new(vault, &self.files);
        self.attach(vault, &engine).await;
        engine
    }

    /// Attaches an engine made (and set up) beforehand, once subscribed.
    pub async fn attach(&self, vault: &VaultId, engine: &Arc<FakeEngine>) {
        self.service
            .attach_engine(vault.clone(), Arc::clone(engine) as Arc<dyn VaultEngine>);
        until("the engine to subscribe", || engine.subscribed()).await;
    }

    /// Waits until `vault` is running.
    pub async fn running(&self, vault: &VaultId) {
        until("the vault to run", || {
            matches!(self.status(vault).phase, keys_sync::Phase::Running { .. })
        })
        .await;
    }

    /// Waits until this device offers `copy` in `doc`, its head written
    /// after it.
    pub async fn offers(&self, doc: DocId, copy: &[u8]) {
        let deadline = tokio::time::Instant::now() + WAIT_LIMIT;
        while !self.net.offers(doc, self.device.author, copy) {
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for {:?} to publish; {}",
                String::from_utf8_lossy(copy),
                self.diagnosis(),
            );
            tokio::time::sleep(POLL).await;
        }
    }
}

// ---- the account's fleet document ----------------------------------------

pub fn config(account: &Account, key: &Arc<FleetKey>, doc: DocId) -> AccountConfig {
    AccountConfig {
        identity: account.identity(),
        recovery: account.recovery(),
        fleet_key: Arc::clone(key),
        doc,
    }
}

pub fn fleet_key() -> Arc<FleetKey> {
    Arc::new(FleetKey::generate().expect("rng"))
}

/// Waits until `peer`'s fleet read lists `count` devices.
pub async fn devices_seen(peer: &Peer, count: usize) {
    until("the fleet to list the devices", || {
        peer.service
            .account_status()
            .read
            .is_some_and(|r| r.view.devices.len() == count)
    })
    .await;
}

/// `peer` writes `device`'s enrolment to the fleet document.
pub async fn enrol(peer: &Peer, device: &Device) {
    peer.service
        .write_fleet(FleetRecord::Enrolment(device.enrolment.clone()))
        .await
        .expect("enrolment written");
}

/// Two devices of one account, both reading its fleet document.
pub struct Pair {
    pub account: Account,
    pub key: Arc<FleetKey>,
    pub fleet: DocId,
    pub da: Arc<Device>,
    pub db: Arc<Device>,
    pub a: Peer,
    pub b: Peer,
}

pub async fn pair(net: &FakeNet, tuned: Tunables) -> Pair {
    let account = Account::new();
    let (da, db) = (account.device(), account.device());
    let a = Peer::start_tuned(net, &da, tuned.clone());
    let b = Peer::start_tuned(net, &db, tuned);
    for p in [&a, &b] {
        p.service.set_desired(Vec::new()).await.expect("desired");
    }
    let key = fleet_key();
    let fleet = a.service.create_fleet().await.expect("fleet");
    a.service
        .set_account(Some(config(&account, &key, fleet)))
        .await
        .expect("account");
    enrol(&a, &da).await;
    // No ticket goes before the account's first read.
    devices_seen(&a, 1).await;
    let ticket = a.service.share_fleet().await.expect("ticket");
    assert_eq!(b.service.join_fleet(ticket).await, Ok(fleet));
    b.service
        .set_account(Some(config(&account, &key, fleet)))
        .await
        .expect("account");
    enrol(&b, &db).await;
    devices_seen(&a, 2).await;
    devices_seen(&b, 2).await;
    Pair {
        account,
        key,
        fleet,
        da,
        db,
        a,
        b,
    }
}

/// `peer` goes to the background while a call that `hang` holds is under
/// way on the node the next foreground binds, and that call then ends
/// because the node was shut down: the node stays down until the
/// foreground, whatever the call was. For an open, `opened` names the
/// document, and the call is under way once that node has begun opening
/// it; otherwise once the node has been bound a while.
pub async fn cut_short_by_the_background(
    peer: &Peer,
    hang: &AtomicBool,
    opened: Option<(&FakeNet, DocId)>,
    case: &str,
) {
    // The node's id comes from the stored secret, so each bind has the same.
    let node = peer.node().expect("bound");
    let opens = |(net, doc): (&FakeNet, DocId)| net.opens(node, doc);
    let before = opened.map(opens);
    peer.service.hint(keys_sync::SyncHint::AppBackground);
    until("the node to be shut down", || peer.node().is_none()).await;
    hang.store(true, Ordering::SeqCst);
    peer.service.hint(keys_sync::SyncHint::AppForeground);
    until("the node to bind", || peer.node().is_some()).await;
    match opened {
        Some(open) => until(&format!("{case} to begin"), || Some(opens(open)) > before).await,
        None => tokio::time::sleep(SETTLE).await,
    }
    peer.service.hint(keys_sync::SyncHint::AppBackground);
    until("the node to be shut down again", || peer.node().is_none()).await;
    hang.store(false, Ordering::SeqCst);
    tokio::time::sleep(SETTLE * 2).await;
    assert!(
        peer.node().is_none(),
        "{case} cut short by the background bound a node while the app was in it"
    );
    peer.service.hint(keys_sync::SyncHint::AppForeground);
    until("the node to bind at the foreground", || {
        peer.node().is_some()
    })
    .await;
}

/// `v` syncing between both devices on a document a created, each told so
/// by its client, which then names it in the account as `fleet_vault`.
///
/// The two sync before the lists name the id: until the account indexes
/// it, a vault named by an id publishes nothing and shares no ticket.
pub async fn syncing(p: &Pair, v: &VaultId, fleet_vault: Option<[u8; 16]>) -> DocId {
    syncing_beside(p, v, fleet_vault, &[]).await
}

/// As [`syncing`], with both lists also syncing `beside`.
pub async fn also_syncing(p: &Pair, v: &VaultId, beside: &[VaultSyncWanted]) -> DocId {
    syncing_beside(p, v, None, beside).await
}

async fn syncing_beside(
    p: &Pair,
    v: &VaultId,
    fleet_vault: Option<[u8; 16]>,
    beside: &[VaultSyncWanted],
) -> DocId {
    let listed = |doc, fleet_vault| {
        let mut list = beside.to_vec();
        list.push(VaultSyncWanted {
            fleet_vault,
            ..wanted(v, Some(doc))
        });
        list
    };
    p.a.files.set(v, b"one");
    let _engine = p.a.unlock(v).await;
    let doc = p.a.service.create_doc(v.clone()).await.expect("create");
    p.a.service
        .set_desired(listed(doc, None))
        .await
        .expect("desired");
    p.a.offers(doc, b"one").await;
    let ticket = p.a.service.share_ticket(v.clone()).await.expect("ticket");
    p.b.files.set(v, b"one");
    let engine_b = p.b.unlock(v).await;
    p.b.service.join(v.clone(), ticket).await.expect("join");
    p.b.service
        .set_desired(listed(doc, None))
        .await
        .expect("desired");
    until("b to merge a's copy", || engine_b.ingest_count() == 1).await;
    if fleet_vault.is_some() {
        for peer in [&p.a, &p.b] {
            peer.service
                .set_desired(listed(doc, fleet_vault))
                .await
                .expect("desired");
        }
    }
    doc
}

/// What replaces the keys of an account whose backup key was set up once:
/// its recovery key `secret` (one generation past that), or without it the
/// account's keys.
#[allow(dead_code)] // Not every test file replaces with the code.
pub fn replaced_by(with_code: bool, secret: Arc<RecoverySecret>) -> keys_sync::KeysReplacedBy {
    const FIRST_CODE_GENERATION: u32 = 1;
    if !with_code {
        return keys_sync::KeysReplacedBy::AccountKeys;
    }
    keys_sync::KeysReplacedBy::Code(keys_sync::ByCode {
        secret,
        generation: FIRST_CODE_GENERATION,
    })
}
