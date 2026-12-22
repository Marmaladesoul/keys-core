//! One round for one running vault: pull the peers' copies that are due,
//! then ask the publish question.
//!
//! A round runs as a task of its own, with a snapshot of what it needs, and
//! reports back; the actor applies the report only if the vault's session
//! is still the one the round started in. Rounds for one vault never
//! overlap.
//!
//! # Pulling
//!
//! A vault document holds, per device, a head record under
//! [`VAULT_HEAD_KEY`] and the copy it names under [`VAULT_COPY_KEY`], both
//! under the device's author. A round reads only heads whose author the
//! account's roster binds to a device (a stranger's entries are never
//! fetched), checks each head is signed by that very device for this
//! document and newer than the last one merged from it, and only then
//! fetches the copy, by the hash the head names and within the size it
//! names. The vault's key is asked for only after that, just before the
//! merge, and dropped straight after it. One device's failure is that
//! device's alone: the round carries on with the next.
//!
//! # Publishing
//!
//! A publish is owed when the file the engine last vouched for is neither
//! this device's own head in the document nor any peer's current copy. The
//! own head is the head entry this device last wrote, recognised by its
//! content hash, so an entry someone else wrote under this device's author
//! isn't mistaken for it. A document this device joined publishes nothing
//! until a copy from another device has merged. To publish, the round reads
//! the file once, hashes that buffer and publishes that same buffer only if
//! it is the vouched file; otherwise it waits for an unlock to vouch again.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use keys_account::vault_head::{VAULT_COPY_KEY, VAULT_HEAD_BYTES, VAULT_HEAD_KEY};
use keys_account::{HeadIgnored, HeadRefused, Roster, VaultHead, accept_vault_head, head_to_fetch};
use keys_pairing::DeviceSyncKeys;
use tokio::sync::oneshot;

use crate::activity::ActivityKind;
use crate::budget::DeriveBudget;
use crate::config::{Clock, Tunables};
use crate::engine::{IngestError, IngestOutcome, KdfBounds, KdfCostId, PeerKdf, VaultEngine};
use crate::foreign::{Called, Gate, Trait};
use crate::host::{FileError, KeyError, SyncHost};
use crate::ids::{AuthorId, ContentHash, DeviceId, DocId, VaultId};
use crate::keyfile::KeyfileKeys;
use crate::redact;
use crate::service::VerbError;
use crate::state_file::{OwnHead, Proof, VaultRecord};
use crate::status::{
    FileProblem, MAX_KDF_CHANGES_PER_VAULT, MergeFailure, PeerKdfChange, PublishStatus,
    RefusalKind, SyncProblem,
};
use crate::transport::{Entry, EntryQuery, EntryRef, Transport, TransportError};

/// Which of a vault's problems a problem is: each key holds at most one, so
/// a device has one problem at a time (its latest).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum ProblemKey {
    SendingPaused,
    RoundsFailing(crate::ids::NodeId),
    Owner(DeviceId),
    VaultKey,
    VaultFile,
}

/// Why a head entry is set aside until its author writes a new one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Settled {
    /// Refused for what it is; a new head is the only thing that changes it.
    Refused,
    /// It failed to merge; an unlock tries it again too.
    Failed,
}

/// What a vault remembers between rounds, in memory only.
#[derive(Debug, Clone, Default)]
pub(crate) struct RoundMemo {
    /// Head entries set aside, per author, by their content hash.
    pub(crate) settled: BTreeMap<AuthorId, (ContentHash, Settled)>,
    /// Copies waiting for the user to approve their KDF settings, per
    /// device.
    pub(crate) kdf_pending: BTreeMap<DeviceId, PendingKdf>,
    /// Heads that merged with parked conflicts since the last unlock, per
    /// device, by sequence.
    pub(crate) parked: BTreeMap<DeviceId, u64>,
    pub(crate) budgets: BTreeMap<DeviceId, DeriveBudget>,
    /// A vouched file whose bytes on disk turned out different: nothing is
    /// read for it again until it is vouched again or a hint says the file
    /// may have changed.
    pub(crate) publish_mismatch: Option<ContentHash>,
    /// The copy each device's last accepted head names, for each head
    /// merged since this device started: what it has merged from that
    /// device. Kept in memory only: a head accepted before a restart may
    /// have been merged into a file the engine never saved, so it isn't
    /// claimed again until that device's next head is merged.
    pub(crate) merged_copies: BTreeMap<DeviceId, ContentHash>,
    /// Peers' copies the latest round that listed the document found due
    /// while no engine was attached, for a first copy
    /// ([`crate::first_copy`]). Each round that lists the document replaces
    /// them, and an engine attaching drops them.
    pub(crate) due: Vec<DueCopy>,
}

/// A peer's copy a round found due while no engine was attached: its
/// signed head was accepted, and the document offers the copy it names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct DueCopy {
    pub(crate) author: AuthorId,
    pub(crate) device: DeviceId,
    /// The head's sequence: a signing-time counter, so roughly comparable
    /// across devices.
    pub(crate) sequence: u64,
    pub(crate) copy: ContentHash,
    pub(crate) size: u64,
}

impl RoundMemo {
    /// An unlock (an engine attached): copies that failed or parked
    /// conflicts are worth trying again, and no copy is due for a first
    /// copy.
    pub(crate) fn unlocked(&mut self) {
        self.settled.retain(|_, (_, why)| *why == Settled::Refused);
        self.parked.clear();
        self.due.clear();
    }
}

/// A peer's copy whose KDF settings wait for the user, kept in the core's
/// temp directory so adopting it does only local work.
#[derive(Debug, Clone)]
pub(crate) struct PendingKdf {
    pub(crate) change: PeerKdfChange,
    pub(crate) cost: KdfCostId,
    /// How the settings were judged against the vault's when the change was
    /// raised; adopting refuses if they would be judged otherwise now.
    pub(crate) bounds: KdfBounds,
    /// The author and head entry that offered it, and the head's sequence.
    pub(crate) author: AuthorId,
    pub(crate) head_entry: ContentHash,
    pub(crate) sequence: u64,
    /// The copy, deleted once nothing waits on it.
    pub(crate) copy: Arc<KeptCopy>,
}

/// A file in the core's temp directory, deleted when dropped.
#[derive(Debug)]
pub(crate) struct KeptCopy(PathBuf);

impl Drop for KeptCopy {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

/// The answer to a [`KdfDecision`].
pub(crate) type DecisionReply<R> = oneshot::Sender<Result<R, VerbError>>;

/// What the user decided about a pending KDF change.
#[derive(Debug)]
pub(crate) enum KdfVerdict {
    Adopt {
        vault_file: PathBuf,
        reply: DecisionReply<IngestOutcome>,
    },
    Decline {
        reply: DecisionReply<()>,
    },
}

impl KdfVerdict {
    pub(crate) fn fail(self, error: VerbError) {
        match self {
            Self::Adopt { reply, .. } => {
                let _ = reply.send(Err(error));
            }
            Self::Decline { reply } => {
                let _ = reply.send(Err(error));
            }
        }
    }
}

/// The answer to a decision, sent once the round's report is applied and
/// the status that follows from it published, so a caller that re-reads
/// status on the answer sees the decision taken.
#[derive(Debug)]
pub(crate) enum DecisionAnswer {
    Adopt(
        DecisionReply<IngestOutcome>,
        Result<IngestOutcome, VerbError>,
    ),
    Decline(DecisionReply<()>, Result<(), VerbError>),
}

impl DecisionAnswer {
    pub(crate) fn send(self) {
        match self {
            Self::Adopt(reply, answer) => {
                let _ = reply.send(answer);
            }
            Self::Decline(reply, answer) => {
                let _ = reply.send(answer);
            }
        }
    }
}

/// A decision about the change `owner`'s copy `hash` proposes, carried out
/// by the vault's next round.
#[derive(Debug)]
pub(crate) struct KdfDecision {
    pub(crate) owner: DeviceId,
    pub(crate) hash: ContentHash,
    pub(crate) verdict: KdfVerdict,
}

/// What the account's latest fleet read says of the document a round
/// would publish to. Derived each round, never stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum IndexSays {
    /// Nothing against it: the read indexes the vault there, or the list
    /// names it by no id.
    Publish,
    /// The read indexes the vault, by the id the list names it by, on
    /// another document: a re-key moved it on, and the old document, which
    /// a removed device may still read, gets nothing more.
    MovedOn,
    /// The list names the vault by an id in the account, and there is no
    /// read of the account since it was named, no account is named, the
    /// account is moving to a new fleet document, or the latest read missed
    /// entries and doesn't index the vault on this document: a read may
    /// show it moved on.
    Unread,
    /// The list names the vault by an id in the account, and the latest
    /// read, complete, doesn't index that id at all (a move wrote the vault
    /// off, say): the document, which a removed device may still read, gets
    /// nothing more.
    NotIndexed,
}

impl IndexSays {
    /// What a round reports instead of publishing, or `None` to go on.
    fn holds(self) -> Option<PublishStatus> {
        match self {
            Self::Publish => None,
            Self::MovedOn => Some(PublishStatus::MovedOn),
            Self::Unread => Some(PublishStatus::AwaitingFleetRead),
            Self::NotIndexed => Some(PublishStatus::NotIndexed),
        }
    }
}

/// What a round needs, taken from the actor when it starts.
pub(crate) struct RoundInput<T: Transport> {
    pub(crate) vault: VaultId,
    pub(crate) doc: DocId,
    pub(crate) transport: Arc<T>,
    pub(crate) device: Arc<DeviceSyncKeys>,
    pub(crate) roster: Option<Arc<Roster>>,
    pub(crate) engine: Option<Arc<dyn VaultEngine>>,
    pub(crate) record: VaultRecord,
    /// The account's latest fleet read signs this document as a vault's at
    /// its current epoch: it may be published to, as a document this device
    /// created may.
    pub(crate) standing: bool,
    /// What the account's latest fleet read says of publishing to `doc`.
    pub(crate) index: IndexSays,
    pub(crate) memo: RoundMemo,
    /// A merge changed the vault and the engine hasn't saved since.
    pub(crate) hold_publish: bool,
    /// The file the engine last reported, kept by its persistence tap the
    /// moment it reports: read just before a merge, it says which file
    /// predates that merge.
    pub(crate) latest_vouch: Arc<Mutex<Option<ContentHash>>>,
    pub(crate) host: SyncHost,
    pub(crate) tunables: Tunables,
    pub(crate) clock: Arc<dyn Clock>,
    pub(crate) gate: Gate,
    pub(crate) temp_dir: PathBuf,
    /// Says a merge is starting, for status.
    pub(crate) merging: Box<dyn Fn() + Send + Sync>,
    /// What the user decided about pending KDF changes, carried out first.
    pub(crate) decisions: Vec<KdfDecision>,
}

/// A line of activity a round asks the actor to emit.
#[derive(Debug, Clone)]
pub(crate) struct Line {
    pub(crate) kind: ActivityKind,
    pub(crate) peer: Option<String>,
    pub(crate) hash: Option<String>,
    pub(crate) count: Option<u64>,
}

/// What a round set out to do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RoundKind {
    /// List, merge and publish.
    Full,
    /// Carry out the user's KDF decisions and nothing else: nothing is
    /// listed, fetched or published, so the report says nothing about
    /// pending heads or publishing.
    DecisionsOnly,
}

/// What a round found and did.
#[derive(Debug)]
pub(crate) struct RoundReport {
    pub(crate) memo: RoundMemo,
    /// Heads whose copies merged, per device: the new last accepted.
    pub(crate) accepted: BTreeMap<DeviceId, u64>,
    /// A peer's copy merged: the document has proved itself.
    pub(crate) proved: bool,
    pub(crate) merged_at_ms: Option<u64>,
    pub(crate) raised: Vec<(ProblemKey, SyncProblem)>,
    pub(crate) cleared: Vec<ProblemKey>,
    /// Peers' copies waiting for an unlock.
    pub(crate) pending_heads: u32,
    /// This device's head, if the round wrote a new one.
    pub(crate) own_head: Option<OwnHead>,
    pub(crate) publish: PublishStatus,
    pub(crate) lines: Vec<Line>,
    /// A merge changed the vault (or may have), so the vouched file
    /// predates it.
    pub(crate) changed_by_merge: bool,
    /// The file the engine had last vouched for when the last merge that
    /// changed the vault began: only a file other than this one can be the
    /// merge's save.
    pub(crate) held: Option<ContentHash>,
    /// Set when the only merge that may have changed the vault timed out:
    /// its thread says here, once it returns, whether it did.
    pub(crate) late: Option<LateMerge>,
    /// Copies were left for the next round.
    pub(crate) more: bool,
    pub(crate) kind: RoundKind,
    /// The transport failed in a way that ends the round early; `publish`
    /// then says nothing.
    pub(crate) failed: Option<TransportError>,
    /// KDF settings the user declined, per device, to keep.
    pub(crate) declined: BTreeMap<DeviceId, KdfCostId>,
    /// Devices one of whose copies merged: a decline of theirs is moot.
    pub(crate) undeclined: BTreeSet<DeviceId>,
    /// Answers to the round's decisions, for the actor to send.
    pub(crate) answers: Vec<DecisionAnswer>,
}

impl RoundReport {
    fn new(memo: RoundMemo) -> Self {
        Self {
            memo,
            accepted: BTreeMap::new(),
            proved: false,
            merged_at_ms: None,
            raised: Vec::new(),
            cleared: Vec::new(),
            pending_heads: 0,
            own_head: None,
            publish: PublishStatus::Current,
            lines: Vec::new(),
            changed_by_merge: false,
            held: None,
            late: None,
            more: false,
            kind: RoundKind::Full,
            failed: None,
            declined: BTreeMap::new(),
            undeclined: BTreeSet::new(),
            answers: Vec::new(),
        }
    }

    /// A copy of `device`'s at `sequence` merged (or parked its conflicts):
    /// the vault is proved, the device's problems and any decline of its
    /// KDF settings are moot, and the copy is accepted or parked.
    fn merged(
        &mut self,
        author: AuthorId,
        device: DeviceId,
        sequence: u64,
        copy: ContentHash,
        outcome: IngestOutcome,
        now_ms: u64,
    ) {
        self.undeclined.insert(device);
        self.declined.remove(&device);
        self.proved = true;
        self.merged_at_ms = Some(now_ms);
        self.clear(ProblemKey::Owner(device));
        self.memo.settled.remove(&author);
        if matches!(
            outcome,
            IngestOutcome::ParkedConflicts | IngestOutcome::ConflictsHeld
        ) {
            self.memo.parked.insert(device, sequence);
        } else {
            self.accepted.insert(device, sequence);
            self.memo.merged_copies.insert(device, copy);
        }
    }

    fn raise(&mut self, key: ProblemKey, problem: SyncProblem) {
        self.cleared.retain(|k| *k != key);
        self.raised.retain(|(k, _)| *k != key);
        self.raised.push((key, problem));
    }

    fn clear(&mut self, key: ProblemKey) {
        self.raised.retain(|(k, _)| *k != key);
        if !self.cleared.contains(&key) {
            self.cleared.push(key);
        }
    }

    fn line(&mut self, kind: ActivityKind, peer: Option<&[u8]>, hash: Option<&ContentHash>) {
        self.lines.push(Line {
            kind,
            peer: peer.map(redact::id_prefix),
            hash: hash.map(|h| redact::id_prefix(&h.0)),
            count: None,
        });
    }

    fn refuse(&mut self, author: AuthorId, entry: ContentHash, owner: DeviceId, kind: RefusalKind) {
        self.memo.settled.insert(author, (entry, Settled::Refused));
        self.raise(
            ProblemKey::Owner(owner),
            SyncProblem::PeerCopyRefused { owner, kind },
        );
        self.line(ActivityKind::CopyRefused(kind), Some(&owner.0), None);
    }

    /// A fetch of the device's head or copy failed. Nothing is settled, so
    /// the next round asks again; the problem says why nothing merged.
    fn not_served(&mut self, owner: DeviceId) {
        self.raise(
            ProblemKey::Owner(owner),
            SyncProblem::MergeFailed {
                owner,
                reason: MergeFailure::NotServed,
            },
        );
    }

    fn fail(
        &mut self,
        author: AuthorId,
        entry: ContentHash,
        owner: DeviceId,
        reason: MergeFailure,
    ) {
        self.memo.settled.insert(author, (entry, Settled::Failed));
        self.raise(
            ProblemKey::Owner(owner),
            SyncProblem::MergeFailed { owner, reason },
        );
        self.line(ActivityKind::MergeFailed(reason), Some(&owner.0), None);
    }
}

/// A transport call with the round's deadline.
pub(crate) async fn bounded<R>(
    tunables: &Tunables,
    call: impl Future<Output = Result<R, TransportError>>,
) -> Result<R, TransportError> {
    tokio::time::timeout(tunables.transport_call_timeout, call)
        .await
        .unwrap_or(Err(TransportError::Failed))
}

/// The keys a round reads: each device's head and the copy it names.
const LISTED_KEYS: &[&[u8]] = &[VAULT_HEAD_KEY, VAULT_COPY_KEY];

/// The authors a round lists: this node's own and each the roster binds to
/// a device. Nobody else's entries are ever read, so a listing is bounded
/// by the roster, whatever a document's writers add.
fn listed_authors(roster: Option<&Roster>, own_author: AuthorId) -> Vec<AuthorId> {
    let mut authors: Vec<AuthorId> = roster
        .into_iter()
        .flat_map(Roster::devices)
        .map(|d| AuthorId(d.author_id()))
        .chain([own_author])
        .collect();
    authors.sort_unstable();
    authors.dedup();
    authors
}

/// Whether the roster still binds `author` to `device`.
pub(crate) fn still_bound(roster: Option<&Roster>, author: AuthorId, device: DeviceId) -> bool {
    roster
        .and_then(|r| r.device_by_author(&author.0))
        .is_some_and(|bound| DeviceId(bound.device_id()) == device)
}

/// Runs one round.
pub(crate) async fn run<T: Transport>(mut input: RoundInput<T>) -> RoundReport {
    let mut report = RoundReport::new(input.memo.clone());
    // A change waits only while its device is the roster's: one revoked
    // since it was shown can't be adopted, and drops its kept copy.
    report
        .memo
        .kdf_pending
        .retain(|device, pending| still_bound(input.roster.as_deref(), pending.author, *device));
    let decisions = std::mem::take(&mut input.decisions);
    if !decisions.is_empty() {
        // The user's answers are waited on (an adoption from inside the
        // client's file-write funnel), so a round with decisions does only
        // them and reports at once; the rest of the round follows.
        for decision in decisions {
            decide(&input, decision, &mut report).await;
        }
        report.kind = RoundKind::DecisionsOnly;
        report.more = true;
        return report;
    }
    let own_author = input.transport.author_id();
    let query = EntryQuery {
        authors: listed_authors(input.roster.as_deref(), own_author),
        keys: LISTED_KEYS,
    };
    let entries = match bounded(
        &input.tunables,
        input.transport.list_entries(input.doc, query),
    )
    .await
    {
        Ok(entries) => entries,
        Err(e) => {
            report.failed = Some(e);
            return report;
        }
    };
    let mut peer_copies = BTreeSet::new();
    // A round that fails part-way keeps what the last one found due, not
    // the part of it this one reached.
    let due_before = std::mem::take(&mut report.memo.due);
    pull(&input, &entries, own_author, &mut peer_copies, &mut report).await;
    if report.failed.is_none() {
        publish(&input, &entries, own_author, &peer_copies, &mut report).await;
    } else {
        report.memo.due = due_before;
    }
    report
}

/// Carries out the user's decision about one pending KDF change. Only the
/// exact copy the user was shown can be adopted: the change must still be
/// waiting for that hash, and the copy kept for it must still hash to it.
async fn decide<T: Transport>(
    input: &RoundInput<T>,
    decision: KdfDecision,
    report: &mut RoundReport,
) {
    let KdfDecision {
        owner,
        hash,
        verdict,
    } = decision;
    let Some(pending) = report
        .memo
        .kdf_pending
        .get(&owner)
        .filter(|p| p.change.hash == hash)
        .cloned()
    else {
        report.answers.push(match verdict {
            KdfVerdict::Adopt { reply, .. } => {
                DecisionAnswer::Adopt(reply, Err(VerbError::NoSuchKdfChange))
            }
            KdfVerdict::Decline { reply } => {
                DecisionAnswer::Decline(reply, Err(VerbError::NoSuchKdfChange))
            }
        });
        return;
    };
    match verdict {
        KdfVerdict::Decline { reply } => {
            report.memo.kdf_pending.remove(&owner);
            report.declined.insert(owner, pending.cost);
            report.undeclined.remove(&owner);
            report.refuse(
                pending.author,
                pending.head_entry,
                owner,
                RefusalKind::KdfDeclined,
            );
            report.line(ActivityKind::KdfDeclined, Some(&owner.0), Some(&hash));
            report.answers.push(DecisionAnswer::Decline(reply, Ok(())));
        }
        KdfVerdict::Adopt { vault_file, reply } => {
            let answer = adopt(input, &pending, vault_file, report).await;
            report.answers.push(DecisionAnswer::Adopt(reply, answer));
        }
    }
}

async fn adopt<T: Transport>(
    input: &RoundInput<T>,
    pending: &PendingKdf,
    vault_file: PathBuf,
    report: &mut RoundReport,
) -> Result<IngestOutcome, VerbError> {
    let t = &input.tunables;
    let owner = pending.change.owner;
    let Some(engine) = input.engine.clone() else {
        return Err(VerbError::VaultLocked);
    };
    let unchanged =
        fs::read(&pending.copy.0).is_ok_and(|bytes| ContentHash::of(&bytes) == pending.change.hash);
    if !unchanged {
        // The next round fetches the copy again and asks again.
        report.memo.kdf_pending.remove(&owner);
        return Err(VerbError::NoSuchKdfChange);
    }
    let keys = Arc::clone(&input.host.keys);
    let vault = input.vault.clone();
    let Called::Done(Ok(key)) = input
        .gate
        .call(
            Some(&input.vault),
            Trait::Keys,
            t.foreign_call_timeout,
            move || keys.vault_key(&vault),
        )
        .await
    else {
        return Err(VerbError::KeyUnavailable);
    };
    let copy = pending.copy.0.clone();
    let approved = pending.cost;
    let judged = pending.bounds.clone();
    let outcome = input
        .gate
        .call(
            Some(&input.vault),
            Trait::Engine,
            t.ingest_timeout,
            move || {
                let outcome =
                    engine.adopt_peer_kdf(owner, &copy, approved, &judged, &key, &vault_file);
                drop(key);
                outcome
            },
        )
        .await;
    let refused = |report: &mut RoundReport, kind: RefusalKind| {
        report.memo.kdf_pending.remove(&owner);
        report.refuse(pending.author, pending.head_entry, owner, kind);
        Err(VerbError::AdoptRefused(kind))
    };
    // The copy ran the derive and didn't open (or never finished): it waits
    // for the user from now on, so a copy that passes the own-device test
    // can't make this device derive for it again unasked.
    let failed = |report: &mut RoundReport, failure: MergeFailure| {
        if let Some(waiting) = report.memo.kdf_pending.get_mut(&owner) {
            waiting.change.adopt_without_asking = false;
        }
        Err(VerbError::AdoptFailed(failure))
    };
    match outcome {
        Called::Done(Ok(outcome)) => {
            report.memo.kdf_pending.remove(&owner);
            report.merged(
                pending.author,
                owner,
                pending.sequence,
                pending.change.hash,
                outcome,
                input.clock.now_ms(),
            );
            report.line(
                ActivityKind::KdfAdopted,
                Some(&owner.0),
                Some(&pending.change.hash),
            );
            Ok(outcome)
        }
        Called::Done(Err(IngestError::VaultIdentityMismatch)) => {
            refused(report, RefusalKind::VaultIdentityMismatch)
        }
        Called::Done(Err(IngestError::TestVaultMarkerMismatch)) => {
            refused(report, RefusalKind::TestVaultMarkerMismatch)
        }
        // The copy now demands settings other than the ones shown (only
        // possible if the copy isn't the one the user saw), or the vault's
        // own settings have changed so they'd be judged otherwise (another
        // adoption, or a change made here): the next round raises it again,
        // judged afresh.
        Called::Done(Err(IngestError::KdfChange(_))) => {
            report.memo.kdf_pending.remove(&owner);
            Err(VerbError::NoSuchKdfChange)
        }
        Called::Done(Err(IngestError::Closed)) => Err(VerbError::VaultLocked),
        Called::Done(Err(IngestError::VaultKeyRefused)) => {
            failed(report, MergeFailure::WrongKeyForCopy)
        }
        Called::Done(Err(IngestError::Failed(code))) => failed(report, MergeFailure::Engine(code)),
        // Another engine call held the vault, so nothing derived.
        Called::Busy => Err(VerbError::VaultBusy),
        Called::TimedOut => failed(report, MergeFailure::TimedOut),
        Called::Panicked => failed(report, MergeFailure::Crashed),
    }
}

/// This device's own copy in the document, if the entries under its author
/// are still the ones it last wrote.
fn own_copy(record: &VaultRecord, entries: &[Entry], own_author: AuthorId) -> Option<ContentHash> {
    let own = record.own_head?;
    let holds = |key: &[u8], hash: ContentHash| {
        entries
            .iter()
            .any(|e| e.author == own_author && e.key == key && e.hash == hash)
    };
    (holds(VAULT_HEAD_KEY, own.head_entry) && holds(VAULT_COPY_KEY, own.copy)).then_some(own.copy)
}

#[allow(clippy::too_many_lines)]
async fn pull<T: Transport>(
    input: &RoundInput<T>,
    entries: &[Entry],
    own_author: AuthorId,
    peer_copies: &mut BTreeSet<ContentHash>,
    report: &mut RoundReport,
) {
    // Without the account's roster no author is anyone's, so nothing is
    // fetched.
    let Some(roster) = input.roster.as_deref() else {
        return;
    };
    let t = &input.tunables;
    let mut heads: Vec<&Entry> = entries
        .iter()
        .filter(|e| e.key == VAULT_HEAD_KEY && e.author != own_author)
        .collect();
    heads.sort_by_key(|e| e.author);
    let mut copies_fetched = 0usize;
    for head_entry in heads {
        let author = head_entry.author;
        if report
            .memo
            .settled
            .get(&author)
            .is_some_and(|(hash, _)| *hash == head_entry.hash)
        {
            continue;
        }
        let device = match head_to_fetch(roster, &author.0, &head_entry.key, head_entry.size) {
            Ok(device) => DeviceId(device),
            // A stranger's entry is never fetched, and isn't anyone's problem.
            Err(HeadIgnored::UnboundAuthor | HeadIgnored::NotAHead) => continue,
            Err(HeadIgnored::TooLarge) => {
                if let Some(bound) = roster.device_by_author(&author.0) {
                    report.refuse(
                        author,
                        head_entry.hash,
                        DeviceId(bound.device_id()),
                        RefusalKind::TooLarge,
                    );
                }
                continue;
            }
        };
        let bytes = match bounded(
            t,
            input.transport.fetch(
                input.doc,
                EntryRef {
                    author,
                    key: VAULT_HEAD_KEY.to_vec(),
                },
                head_entry.hash,
                u64::try_from(VAULT_HEAD_BYTES).unwrap_or(u64::MAX),
            ),
        )
        .await
        {
            Ok(bytes) => bytes,
            Err(TransportError::NodeLost) => {
                report.failed = Some(TransportError::NodeLost);
                return;
            }
            Err(TransportError::ContentTooLarge) => {
                report.refuse(author, head_entry.hash, device, RefusalKind::TooLarge);
                continue;
            }
            Err(_) => {
                report.not_served(device);
                continue;
            }
        };
        let head = match accept_vault_head(
            roster,
            &input.doc.0,
            &author.0,
            &bytes,
            None,
            t.max_copy_bytes,
        ) {
            Ok(head) => head,
            Err(HeadRefused::NotItsDevice) => {
                report.refuse(author, head_entry.hash, device, RefusalKind::AuthorMismatch);
                continue;
            }
            Err(HeadRefused::CopyTooLarge) => {
                report.refuse(author, head_entry.hash, device, RefusalKind::TooLarge);
                continue;
            }
            Err(_) => {
                report.refuse(author, head_entry.hash, device, RefusalKind::Malformed);
                continue;
            }
        };
        let copy_hash = ContentHash(head.head.content_hash);
        // What this round accepted already (an adoption) counts too.
        let last = input
            .record
            .accepted
            .get(&device)
            .copied()
            .max(report.accepted.get(&device).copied());
        if last.is_none_or(|last| head.sequence >= last) {
            // The device's current copy; an older head put back isn't.
            peer_copies.insert(copy_hash);
        }
        if last.is_some_and(|last| head.sequence <= last)
            || report.memo.parked.get(&device) == Some(&head.sequence)
        {
            // Merged already (or an older head put back).
            continue;
        }
        match report.memo.kdf_pending.get(&device) {
            Some(pending) if pending.change.hash == copy_hash => continue,
            Some(_) => {
                // The device has written a new copy since: the old approval
                // question is moot.
                report.memo.kdf_pending.remove(&device);
            }
            None => {}
        }
        let offered = entries
            .iter()
            .any(|e| e.author == author && e.key == VAULT_COPY_KEY && e.hash == copy_hash);
        let Some(engine) = input.engine.as_ref() else {
            // Counted only once its copy is offered, as with an engine.
            if offered {
                report.pending_heads += 1;
                report.memo.due.push(DueCopy {
                    author,
                    device,
                    sequence: head.sequence,
                    copy: copy_hash,
                    size: head.head.size,
                });
            }
            continue;
        };
        if !offered {
            // The head arrived before its copy: the next round looks again.
            continue;
        }
        copies_fetched += 1;
        if copies_fetched > t.max_copies_per_round {
            // The rest wait for the next round.
            report.more = true;
            break;
        }
        // A device out of merges isn't fetched from either: the budget
        // bounds what its copies cost in all, not only in derives.
        let now = tokio::time::Instant::now();
        if !report
            .memo
            .budgets
            .entry(device)
            .or_insert_with(|| DeriveBudget::new(t, now))
            .available(t, now)
        {
            report.raise(
                ProblemKey::Owner(device),
                SyncProblem::PeerCopyRefused {
                    owner: device,
                    kind: RefusalKind::Repeated,
                },
            );
            continue;
        }
        let copy = match bounded(
            t,
            input.transport.fetch(
                input.doc,
                EntryRef {
                    author,
                    key: VAULT_COPY_KEY.to_vec(),
                },
                copy_hash,
                head.head.size.min(t.max_copy_bytes),
            ),
        )
        .await
        {
            Ok(copy) => copy,
            Err(TransportError::NodeLost) => {
                report.failed = Some(TransportError::NodeLost);
                return;
            }
            Err(TransportError::ContentTooLarge) => {
                report.refuse(author, head_entry.hash, device, RefusalKind::TooLarge);
                continue;
            }
            Err(_) => {
                report.not_served(device);
                continue;
            }
        };
        if u64::try_from(copy.len()).ok() != Some(head.head.size)
            || ContentHash::of(&copy) != copy_hash
        {
            // The device's head named this copy: fetching it cost what a
            // copy costs.
            charge(report, t, device);
            report.fail(author, head_entry.hash, device, MergeFailure::CopyMismatch);
            continue;
        }
        if !merge(
            input,
            engine,
            author,
            head_entry.hash,
            device,
            &head,
            &copy,
            report,
        )
        .await
        {
            return;
        }
    }
}

/// What a merge that timed out did in the end: `None` until its thread
/// returns, then whether it changed the vault.
pub(crate) type LateMerge = Arc<Mutex<Option<bool>>>;

/// Takes one merge from the device's budget.
fn charge(report: &mut RoundReport, t: &Tunables, device: DeviceId) {
    let now = tokio::time::Instant::now();
    report
        .memo
        .budgets
        .entry(device)
        .or_insert_with(|| DeriveBudget::new(t, now))
        .take(t, now);
}

/// Merges one fetched copy. `false` ends the pull: the key or the engine
/// isn't available now.
#[allow(clippy::too_many_arguments)]
async fn merge<T: Transport>(
    input: &RoundInput<T>,
    engine: &Arc<dyn VaultEngine>,
    author: AuthorId,
    head_entry: ContentHash,
    device: DeviceId,
    head: &keys_account::AcceptedHead,
    copy: &[u8],
    report: &mut RoundReport,
) -> bool {
    let t = &input.tunables;
    let Ok(path) = write_temp(&input.temp_dir, &input.vault, copy) else {
        report.fail(author, head_entry, device, MergeFailure::TempFile);
        return true;
    };
    // Deleted when the merge is done with it, unless the copy waits for
    // the user's answer on its KDF settings.
    let mut kept = Some(KeptCopy(path.clone()));
    // Asked for only now, after every check on the copy, and dropped as soon
    // as the merge returns.
    let keys = Arc::clone(&input.host.keys);
    let vault = input.vault.clone();
    let key = match input
        .gate
        .call(
            Some(&input.vault),
            Trait::Keys,
            t.foreign_call_timeout,
            move || keys.vault_key(&vault),
        )
        .await
    {
        Called::Done(Ok(key)) => {
            report.clear(ProblemKey::VaultKey);
            key
        }
        Called::Done(Err(KeyError::NotFound | KeyError::Failed(_))) => {
            report.raise(ProblemKey::VaultKey, SyncProblem::VaultKeyUnavailable);
            report.pending_heads += 1;
            return false;
        }
        Called::Done(Err(KeyError::Locked))
        | Called::Busy
        | Called::TimedOut
        | Called::Panicked => {
            report.pending_heads += 1;
            return false;
        }
    };
    // A file vouched for from here on counts as the merge's save: the
    // client's save funnel runs alongside the engine, so a save finishing
    // while the merge runs may hold it, and holding on it could keep the
    // merged file from ever being published. One vouched for before here
    // can't hold it.
    let before = input
        .latest_vouch
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .or(input.record.vouched.map(|v| v.hash));
    (input.merging)();
    let engine = Arc::clone(engine);
    let merged_path = path.clone();
    let late = LateMerge::default();
    let finished = Arc::clone(&late);
    let outcome = input
        .gate
        .call(
            Some(&input.vault),
            Trait::Engine,
            t.ingest_timeout,
            move || {
                let outcome = engine.ingest_peer(device, &merged_path, &key);
                drop(key);
                *finished.lock().unwrap_or_else(PoisonError::into_inner) = Some(matches!(
                    outcome,
                    Ok(IngestOutcome::Merged | IngestOutcome::ParkedConflicts)
                ));
                outcome
            },
        )
        .await;
    // Charged only once the engine has taken the copy: nothing this device
    // failed at itself (its key store locked, its engine still busy with an
    // earlier merge, its vault locked as the merge ran) costs the peer
    // anything.
    if !matches!(
        outcome,
        Called::Busy | Called::Done(Err(IngestError::Closed))
    ) {
        charge(report, t, device);
    }
    let timed_out = matches!(outcome, Called::TimedOut);
    let changes = timed_out
        || matches!(
            outcome,
            Called::Done(Ok(IngestOutcome::Merged | IngestOutcome::ParkedConflicts))
        );
    if changes {
        // A merge that timed out may yet change the vault; whether it did
        // is known once its thread returns. One earlier in the round that
        // changed it already holds publishing for its save.
        report.late = (timed_out && !report.changed_by_merge).then_some(late);
        report.changed_by_merge = true;
        report.held = before;
    }
    ingested(
        outcome,
        &Offered {
            author,
            head_entry,
            device,
            head,
            declined: input.record.declined.get(&device).copied(),
        },
        &mut kept,
        input.clock.now_ms(),
        report,
    )
}

/// Who offered the copy a merge took, and what the user said about its
/// device's KDF settings before.
struct Offered<'a> {
    author: AuthorId,
    head_entry: ContentHash,
    device: DeviceId,
    head: &'a keys_account::AcceptedHead,
    declined: Option<KdfCostId>,
}

/// Applies a merge's outcome to the report. `false` ends the pull. A copy
/// left waiting for the user's answer on its KDF settings takes `kept`.
fn ingested(
    outcome: Called<Result<IngestOutcome, IngestError>>,
    offered: &Offered<'_>,
    kept: &mut Option<KeptCopy>,
    now_ms: u64,
    report: &mut RoundReport,
) -> bool {
    let &Offered {
        author,
        head_entry,
        device,
        head,
        ..
    } = offered;
    match outcome {
        Called::Done(Ok(outcome)) => {
            let copy_hash = ContentHash(head.head.content_hash);
            report.merged(author, device, head.sequence, copy_hash, outcome, now_ms);
            let kind = match outcome {
                IngestOutcome::Merged => ActivityKind::Merged,
                IngestOutcome::NoChange => ActivityKind::MergedNoChange,
                IngestOutcome::ParkedConflicts | IngestOutcome::ConflictsHeld => {
                    ActivityKind::ConflictsParked
                }
            };
            report.line(kind, Some(&device.0), Some(&copy_hash));
            true
        }
        Called::Done(Err(IngestError::KdfChange(peer))) => {
            kdf_changed(peer, offered, kept, report);
            true
        }
        Called::Done(Err(IngestError::VaultIdentityMismatch)) => {
            report.refuse(
                author,
                head_entry,
                device,
                RefusalKind::VaultIdentityMismatch,
            );
            true
        }
        Called::Done(Err(IngestError::TestVaultMarkerMismatch)) => {
            report.refuse(
                author,
                head_entry,
                device,
                RefusalKind::TestVaultMarkerMismatch,
            );
            true
        }
        // About the copy, never about the vault's key.
        Called::Done(Err(IngestError::VaultKeyRefused)) => {
            report.fail(author, head_entry, device, MergeFailure::WrongKeyForCopy);
            true
        }
        Called::Done(Err(IngestError::Failed(code))) => {
            report.fail(author, head_entry, device, MergeFailure::Engine(code));
            true
        }
        Called::Panicked => {
            report.fail(author, head_entry, device, MergeFailure::Crashed);
            true
        }
        Called::TimedOut => {
            report.raise(
                ProblemKey::Owner(device),
                SyncProblem::MergeFailed {
                    owner: device,
                    reason: MergeFailure::TimedOut,
                },
            );
            false
        }
        // Locked while it ran, or a merge for this vault is still going.
        Called::Done(Err(IngestError::Closed)) | Called::Busy => {
            report.pending_heads += 1;
            false
        }
    }
}

/// A copy demanding other KDF settings: refused if they're out of bounds or
/// were declined, otherwise kept for the user's answer, or for the client
/// to adopt without asking.
fn kdf_changed(
    peer: PeerKdf,
    offered: &Offered<'_>,
    kept: &mut Option<KeptCopy>,
    report: &mut RoundReport,
) {
    let &Offered {
        author,
        head_entry,
        device,
        head,
        declined,
    } = offered;
    let (weakens, exceeds_constrained) = match peer.bounds {
        KdfBounds::AboveCeiling | KdfBounds::BelowFloor => {
            report.refuse(author, head_entry, device, RefusalKind::KdfOutOfBounds);
            return;
        }
        KdfBounds::Within { .. } if declined == Some(peer.cost) => {
            report.refuse(author, head_entry, device, RefusalKind::KdfDeclined);
            return;
        }
        KdfBounds::Within {
            weakens,
            exceeds_constrained,
            ..
        } => (weakens, exceeds_constrained),
    };
    // A full list leaves the copy unasked; the device's derive budget
    // bounds what asking again costs.
    let full = report.memo.kdf_pending.len() >= MAX_KDF_CHANGES_PER_VAULT
        && !report.memo.kdf_pending.contains_key(&device);
    let Some(copy) = kept.take().filter(|_| !full) else {
        return;
    };
    let copy_hash = ContentHash(head.head.content_hash);
    report.memo.kdf_pending.insert(
        device,
        PendingKdf {
            change: PeerKdfChange {
                owner: device,
                hash: copy_hash,
                proposed: peer.proposed,
                weakens,
                exceeds_constrained,
                adopt_without_asking: peer.bounds.adopts_without_asking(),
            },
            cost: peer.cost,
            bounds: peer.bounds,
            author,
            head_entry,
            sequence: head.sequence,
            copy: Arc::new(copy),
        },
    );
    report.line(
        ActivityKind::KdfChangePending,
        Some(&device.0),
        Some(&copy_hash),
    );
}

/// What this device waits for before it may publish to the document, if
/// anything: nothing once it created it, the client established it or a
/// peer's copy from it merged (this round's merge included), or, unless it
/// was joined for a switch-on, where the account's index gives it standing.
fn publish_wait(proof: Proof, standing: bool, merged_this_round: bool) -> Option<PublishStatus> {
    if merged_this_round {
        return None;
    }
    match proof {
        Proof::Proved => None,
        Proof::Unproved => (!standing).then_some(PublishStatus::AwaitingFirstMerge),
        Proof::AwaitingCopy => Some(PublishStatus::AwaitingSwitchOnCopy),
    }
}

async fn publish<T: Transport>(
    input: &RoundInput<T>,
    entries: &[Entry],
    own_author: AuthorId,
    peer_copies: &BTreeSet<ContentHash>,
    report: &mut RoundReport,
) {
    let t = &input.tunables;
    if let Some(held) = input.index.holds() {
        report.publish = held;
        return;
    }
    if let Some(wait) = publish_wait(input.record.proof, input.standing, report.proved) {
        report.publish = wait;
        return;
    }
    if input.hold_publish || report.changed_by_merge {
        // The vouched file predates a merge: wait for the engine's save.
        report.publish = PublishStatus::Owed;
        return;
    }
    let Some(vouched) = input.record.vouched else {
        report.publish = PublishStatus::WaitingForUnlock;
        return;
    };
    if own_copy(&input.record, entries, own_author) == Some(vouched.hash)
        || peer_copies.contains(&vouched.hash)
    {
        report.publish = PublishStatus::Current;
        report.clear(ProblemKey::SendingPaused);
        return;
    }
    if report.memo.publish_mismatch == Some(vouched.hash) {
        report.publish = PublishStatus::WaitingForUnlock;
        return;
    }
    report.publish = PublishStatus::Owed;
    if !has_keyfile(input, report).await {
        return;
    }
    let Some(bytes) = read_vault_file(input, report).await else {
        return;
    };
    // The bytes checked are the bytes sent.
    if ContentHash::of(&bytes) != vouched.hash {
        report.memo.publish_mismatch = Some(vouched.hash);
        report.publish = PublishStatus::WaitingForUnlock;
        return;
    }
    let size = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    let written = bounded(
        t,
        input
            .transport
            .set_entry(input.doc, VAULT_COPY_KEY.to_vec(), bytes),
    )
    .await;
    let copy = match written {
        Ok(hash) if hash == vouched.hash => hash,
        Ok(_) => return,
        Err(e) => return publish_failed(e, report),
    };
    let previous = input.record.own_head.map(|own| own.sequence);
    let Some(sequence) = keys_account::next_sequence(previous, input.clock.now_micros()) else {
        report.raise(ProblemKey::SendingPaused, SyncProblem::SendingPaused);
        return;
    };
    let record = keys_account::sign_vault_head(
        &input.device,
        &input.doc.0,
        sequence,
        VaultHead {
            content_hash: copy.0,
            size,
        },
    );
    match bounded(
        t,
        input
            .transport
            .set_entry(input.doc, VAULT_HEAD_KEY.to_vec(), record),
    )
    .await
    {
        Ok(head_entry) => {
            report.own_head = Some(OwnHead {
                sequence,
                head_entry,
                copy,
            });
            report.publish = PublishStatus::Current;
            report.clear(ProblemKey::SendingPaused);
            report.lines.push(Line {
                kind: ActivityKind::Published,
                peer: None,
                hash: Some(redact::id_prefix(&copy.0)),
                count: Some(size),
            });
        }
        Err(e) => publish_failed(e, report),
    }
}

/// Whether the vault opens with a keyfile, so its copy may be published.
/// One that opens without is reported so; where the key provider can't say
/// now, the publish stays owed.
async fn has_keyfile<T: Transport>(input: &RoundInput<T>, report: &mut RoundReport) -> bool {
    let keyfiles = KeyfileKeys {
        keys: Arc::clone(&input.host.keys),
        gate: input.gate.clone(),
        timeout: input.tunables.foreign_call_timeout,
    };
    match keyfiles.of(&input.vault).await {
        Ok(keyfile) => {
            // A merge that couldn't have the vault's key still can't.
            if !report
                .raised
                .iter()
                .any(|(k, _)| *k == ProblemKey::VaultKey)
            {
                report.clear(ProblemKey::VaultKey);
            }
            if keyfile.is_none() {
                report.publish = PublishStatus::KeyfileRequired;
            }
            keyfile.is_some()
        }
        Err(VerbError::KeyFactorsUnusable) => {
            report.raise(ProblemKey::VaultKey, SyncProblem::VaultKeyUnavailable);
            false
        }
        Err(_) => false,
    }
}

/// Reads the vault file once, raising a problem if it can't be read.
async fn read_vault_file<T: Transport>(
    input: &RoundInput<T>,
    report: &mut RoundReport,
) -> Option<Vec<u8>> {
    let files = Arc::clone(&input.host.files);
    let vault = input.vault.clone();
    let reason = match input
        .gate
        .call(
            Some(&input.vault),
            Trait::Files,
            input.tunables.foreign_call_timeout,
            move || files.read(&vault),
        )
        .await
    {
        Called::Done(Ok(snapshot)) => {
            report.clear(ProblemKey::VaultFile);
            return Some(snapshot.bytes);
        }
        Called::Done(Err(FileError::Unavailable)) => FileProblem::Unavailable,
        Called::Done(Err(FileError::Denied)) => FileProblem::Denied,
        Called::Done(Err(FileError::Failed(code))) => FileProblem::Failed(code),
        Called::Busy | Called::TimedOut | Called::Panicked => FileProblem::TimedOut,
    };
    report.raise(
        ProblemKey::VaultFile,
        SyncProblem::VaultFileUnavailable { reason },
    );
    None
}

fn publish_failed(error: TransportError, report: &mut RoundReport) {
    match error {
        TransportError::NewerEntryExists => {
            report.raise(ProblemKey::SendingPaused, SyncProblem::SendingPaused);
        }
        TransportError::NodeLost => report.failed = Some(error),
        _ => {}
    }
}

/// The suffix of every file the core writes to its temp directory.
pub(crate) const TEMP_SUFFIX: &str = ".keys-sync-copy";

/// Writes a peer's copy to the temp directory, owner-only.
fn write_temp(temp_dir: &Path, vault: &VaultId, bytes: &[u8]) -> std::io::Result<PathBuf> {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    crate::state_file::create_private_dir(temp_dir)?;
    let path = temp_dir.join(format!(
        "{}-{}-{}{TEMP_SUFFIX}",
        redact::vault_token(vault),
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&path)?;
    let written = file.write_all(bytes).and_then(|()| file.sync_all());
    if let Err(e) = written {
        let _ = fs::remove_file(&path);
        return Err(e);
    }
    Ok(path)
}

/// Deletes the core's temp files: all of them, or one vault's.
pub(crate) fn sweep_temp(temp_dir: &Path, vault: Option<&VaultId>) {
    let Ok(dir) = fs::read_dir(temp_dir) else {
        return;
    };
    let prefix = vault.map(|v| format!("{}-", redact::vault_token(v)));
    for entry in dir.flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        if name.ends_with(TEMP_SUFFIX) && prefix.as_deref().is_none_or(|p| name.starts_with(p)) {
            let _ = fs::remove_file(entry.path());
        }
    }
}
