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
//! account's roster binds to a device, or that of another account that
//! writes the vault ([`VaultReaders`]; a stranger's entries are never
//! fetched), checks each head is signed by that very device for this
//! document and newer than the last one merged from it, and only then
//! fetches the copy, by the hash the head names and within the size it
//! names. The vault's key is asked for only after that, just before the
//! merge, and dropped straight after it. One device's failure is that
//! device's alone: the round carries on with the next.
//!
//! Another account can list new devices whenever it likes, and leave what
//! they write unserved. So what is limited per device for the account's own
//! is limited per [`Source`] here: another account's devices share one
//! budget of merges, one question to the user and one turn. Each account is
//! read on its own, against its own list alone and after this device's own
//! devices have been read and its own copy published. Its turn ends at the
//! first of its entries nobody serves, and nothing more is started once it
//! has taken as long as one fetch may, so what a turn can cost doesn't grow
//! with what the account lists. An account whose turn took long then rests
//! for several times as long, while the vault's rounds go on without it. The
//! device that kept it waiting isn't asked for the same head again for longer
//! still, unless it connects again, so an account with one that never answers
//! is read from its others meanwhile. A device that writes a new head each time
//! is asked each time, and each time costs its own account a rest.
//!
//! # Publishing
//!
//! A publish is owed when the file the engine last vouched for is neither
//! this device's own head in the document nor the current copy of another
//! of the account's devices. (Another account's copy doesn't count: a third
//! account that writes the vault may not read it.) The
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

use keys_account::fleet::{EpochBinding, EpochChecks};
use keys_account::vault_head::{VAULT_COPY_KEY, VAULT_HEAD_BYTES, VAULT_HEAD_KEY};
use keys_account::{
    AccountIdentity, HeadIgnored, HeadRefused, MAX_OTHER_ACCOUNTS, Roster, VaultHead, VaultReaders,
    accept_vault_head, head_to_fetch,
};
use keys_pairing::DeviceSyncKeys;
use keys_pairing::hybrid::{KeyId, KeyRole};
use tokio::sync::oneshot;
use tokio::time::Instant;

use crate::activity::ActivityKind;
use crate::budget::Budget;
use crate::config::{Clock, OTHERS_REST_FACTOR, OTHERS_UNSERVED_WAIT_MAX, Tunables};
use crate::engine::{
    IngestError, IngestOutcome, Ingested, KdfBounds, KdfCostId, MirrorPoint, PeerKdf, VaultEngine,
};
use crate::foreign::{Called, Gate, Trait};
use crate::host::{FileError, KeyError, SyncHost};
use crate::ids::{AuthorId, ContentHash, DeviceId, DocId, NodeId, VaultId};
use crate::keyfile::KeyfileKeys;
use crate::redact;
use crate::service::VerbError;
use crate::state_file::{MAX_DECLINED_PER_ACCOUNT, OwnHead, Proof, VaultRecord};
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
    RoundsFailing(NodeId),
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
    /// Another account's, with KDF settings the user had declined: read
    /// again should the user ask to be asked again.
    Declined(KdfCostId),
}

/// Who answers for a device's copies: what a limit is counted against.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Source {
    /// One of the account's own devices, for itself.
    Device(DeviceId),
    /// Another account, for all the devices it lists: it can list a new one
    /// whenever it likes, so a limit on each would bound nothing.
    Account(Box<AccountIdentity>),
}

impl Source {
    /// Whether it still answers for `device`, as `readers` lists it.
    pub(crate) fn answers_for(&self, device: &DeviceId, readers: &VaultReaders) -> bool {
        match self {
            Self::Device(own) => own == device && readers.is_own(&device.into()),
            Self::Account(account) => {
                !readers.is_own(&device.into())
                    && readers.others().get(account).is_some_and(|roster| {
                        roster
                            .devices()
                            .iter()
                            .any(|d| d.device_id() == keys_account::fleet::DeviceId::from(device))
                    })
            }
        }
    }
}

/// How many accounts no longer on a vault's list still have what they spent
/// remembered: as many as can be on it.
const MAX_ABSENT_ACCOUNTS: usize = MAX_OTHER_ACCOUNTS;

/// What a vault remembers between rounds, in memory only.
#[derive(Debug, Clone, Default)]
pub(crate) struct RoundMemo {
    /// Head entries set aside, per device, by their content hash.
    pub(crate) settled: BTreeMap<DeviceId, (ContentHash, Settled)>,
    /// Other accounts' devices whose head or copy nobody served. Each ends
    /// its account's turn, so they are read after the account's others, the
    /// one that has waited longest first: one that is never served doesn't
    /// keep the rest from being asked for.
    unserved: BTreeMap<DeviceId, Unserved>,
    /// Other accounts whose last turn took long, by when they are read
    /// again.
    resting: BTreeMap<AccountIdentity, Instant>,
    /// Copies waiting for the user to approve their KDF settings, per
    /// device.
    pub(crate) kdf_pending: BTreeMap<DeviceId, PendingKdf>,
    /// Heads that merged with parked conflicts since the last unlock, per
    /// device, by sequence.
    pub(crate) parked: BTreeMap<DeviceId, u64>,
    pub(crate) budgets: BTreeMap<Source, Budget>,
    /// A vouched file whose bytes on disk turned out different: nothing is
    /// read for it again until it is vouched again or a hint says the file
    /// may have changed.
    pub(crate) publish_mismatch: Option<ContentHash>,
    /// Peers' copies the latest round that listed the document found due
    /// while no engine was attached, for a first copy
    /// ([`crate::first_copy`]). Each round that lists the document replaces
    /// them, and an engine attaching drops them.
    pub(crate) due: Vec<DueCopy>,
}

/// Another account's device whose head or copy nobody served.
#[derive(Debug, Clone, Copy)]
struct Unserved {
    /// The node it writes from.
    node: Option<NodeId>,
    /// The head entry it was read for. A new one is asked for at once.
    head_entry: ContentHash,
    /// When it was last asked for.
    asked_at: Instant,
    /// How many times in a row asking took long.
    long_asks: u32,
    /// Where asking took long, when it is asked for again.
    /// [`RoundMemo::waits_ended`] takes it once it comes.
    wait_ends: Option<Instant>,
}

/// A peer's copy a round found due while no engine was attached: its
/// signed head was accepted, and the document offers the copy it names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DueCopy {
    pub(crate) author: AuthorId,
    pub(crate) device: DeviceId,
    pub(crate) source: Source,
    /// The head's sequence: a signing-time counter, so roughly comparable
    /// across devices.
    pub(crate) sequence: u64,
    /// The node the device writes from.
    pub(crate) writer: Option<NodeId>,
    pub(crate) copy: ContentHash,
    pub(crate) size: u64,
}

impl RoundMemo {
    /// An unlock (an engine attached): copies that failed or parked
    /// conflicts are worth trying again, and no copy is due for a first
    /// copy.
    pub(crate) fn unlocked(&mut self) {
        self.settled.retain(|_, (_, why)| *why != Settled::Failed);
        self.parked.clear();
        self.due.clear();
    }

    /// Whether `account` is still resting at `now`.
    fn is_resting(&self, account: &AccountIdentity, now: Instant) -> bool {
        self.resting.get(account).is_some_and(|until| now < *until)
    }

    /// Nobody served what `device`'s head entry `head_entry` names, asked for
    /// from `asked_at` to `gave_up`. If that took long, the same isn't asked
    /// for again until well after the account's rest, longer each time in a
    /// row, so that its other devices get turns that aren't spent on it.
    fn not_served(
        &mut self,
        device: DeviceId,
        node: Option<NodeId>,
        head_entry: ContentHash,
        asked_at: Instant,
        gave_up: Instant,
        t: &Tunables,
    ) {
        let took = gave_up - asked_at;
        let before = self.unserved.get(&device);
        let long_asks = if took < t.others_turn_free {
            0
        } else {
            1 + before
                .filter(|before| before.head_entry == head_entry)
                .map_or(0, |before| before.long_asks)
        };
        let wait_ends = (long_asks > 0).then(|| {
            let times_the_rest = 2u32.saturating_pow(long_asks);
            let wait = (took * OTHERS_REST_FACTOR).saturating_mul(times_the_rest);
            gave_up + wait.min(OTHERS_UNSERVED_WAIT_MAX)
        });
        self.unserved.insert(
            device,
            Unserved {
                node,
                head_entry,
                asked_at,
                long_asks,
                wait_ends,
            },
        );
    }

    /// Whether what `device`'s head entry `head_entry` names isn't to be
    /// asked for yet.
    fn is_waiting(&self, device: &DeviceId, head_entry: ContentHash, now: Instant) -> bool {
        self.unserved.get(device).is_some_and(|unserved| {
            unserved.head_entry == head_entry && unserved.wait_ends.is_some_and(|at| now < at)
        })
    }

    /// `node` has connected again. What a device there didn't serve may have
    /// been out of reach with it, so it is asked for at its account's next
    /// turn. Should that take long too, the wait after it is longer still.
    pub(crate) fn came_back(&mut self, node: NodeId) {
        for unserved in self.unserved.values_mut() {
            if unserved.node == Some(node) {
                unserved.wait_ends = None;
            }
        }
    }

    /// When accounts' rests and devices' waits end.
    pub(crate) fn wait_ends(&self) -> impl Iterator<Item = Instant> {
        let devices = self.unserved.values().filter_map(|u| u.wait_ends);
        self.resting.values().copied().chain(devices)
    }

    /// Whether an account's rest or a device's wait has ended by `now`, each
    /// said once: there is something to read that wasn't read before.
    pub(crate) fn waits_ended(&mut self, now: Instant) -> bool {
        let resting = self.resting.len();
        self.resting.retain(|_, until| now < *until);
        let mut ended = self.resting.len() < resting;
        for unserved in self.unserved.values_mut() {
            ended |= unserved.wait_ends.take_if(|at| *at <= now).is_some();
        }
        ended
    }

    /// `account`'s turn ran from `began` to `ended`: one that took long is
    /// followed by a rest in proportion.
    fn turn_taken(
        &mut self,
        account: &AccountIdentity,
        began: Instant,
        ended: Instant,
        t: &Tunables,
    ) {
        let took = ended - began;
        if took >= t.others_turn_free {
            self.resting
                .insert(*account, ended + took * OTHERS_REST_FACTOR);
        } else {
            self.resting.remove(account);
        }
    }

    /// Drops what is kept of devices and accounts `readers` no longer
    /// names, so an account listing new devices for ever grows nothing. What
    /// an account has spent outlasts its place on the list
    /// ([`Self::keep_absent`]). A KDF change waits only while whoever answered for it when it was asked
    /// still does: one from a device revoked since can't be adopted, and one
    /// whose device has left the account is asked afresh, as another's.
    fn keep_only(&mut self, readers: &VaultReaders, now: Instant, t: &Tunables) {
        self.settled
            .retain(|device, _| readers.names(&device.into()));
        self.unserved
            .retain(|device, _| readers.names(&device.into()));
        self.parked
            .retain(|device, _| readers.names(&device.into()));
        self.budgets.retain(|source, _| match source {
            Source::Device(device) => readers.is_own(&device.into()),
            Source::Account(_) => true,
        });
        self.keep_absent(readers, now, t);
        self.kdf_pending.retain(|device, pending| {
            readers.binds(&pending.author.0, &device.into())
                && pending.source.answers_for(device, readers)
        });
    }

    /// Of the accounts `readers` no longer lists, keeps the budget and rest
    /// of those that have some of it still to wait out, the longest first
    /// and [`MAX_ABSENT_ACCOUNTS`] at most. Otherwise one that dropped off
    /// the list for a round would come back with a fresh budget and no rest.
    fn keep_absent(&mut self, readers: &VaultReaders, now: Instant, t: &Tunables) {
        let mut like_new_at: BTreeMap<Box<AccountIdentity>, Instant> = BTreeMap::new();
        let budgets = self.budgets.iter().filter_map(|(source, budget)| {
            let Source::Account(account) = source else {
                return None;
            };
            Some((account.clone(), budget.full_at(t.derive_rate())))
        });
        let rests = self
            .resting
            .iter()
            .map(|(account, until)| (Box::new(*account), *until));
        for (account, at) in budgets.chain(rests) {
            if readers.others().get(&account).is_none() {
                let latest = like_new_at.entry(account).or_insert(at);
                *latest = at.max(*latest);
            }
        }
        let mut absent: Vec<_> = like_new_at.into_iter().collect();
        absent.sort_by_key(|(_, at)| std::cmp::Reverse(*at));
        for (n, (account, at)) in absent.into_iter().enumerate() {
            if at <= now || n >= MAX_ABSENT_ACCOUNTS {
                self.resting.remove(&*account);
                self.budgets.remove(&Source::Account(account));
            }
        }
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
    /// Who answers for the device that offered it.
    pub(crate) source: Source,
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

/// Where an adoption saves the vault.
#[derive(Debug)]
pub(crate) struct AdoptionSave {
    pub(crate) vault_file: PathBuf,
    /// Where the save's temporary file goes; beside the vault if not said.
    pub(crate) temp_dir: Option<PathBuf>,
}

/// What the user decided about a pending KDF change.
#[derive(Debug)]
pub(crate) enum KdfVerdict {
    Adopt {
        save: Box<AdoptionSave>,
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
    pub(crate) fn holds(self) -> Option<PublishStatus> {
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
    /// Whose copies are read: `None` until the account's own devices are
    /// known.
    pub(crate) readers: Option<VaultReaders>,
    pub(crate) engine: Option<Arc<dyn VaultEngine>>,
    pub(crate) record: VaultRecord,
    /// The devices whose last accepted copy is merged again, if they still
    /// offer it.
    pub(crate) merge_again: BTreeSet<DeviceId>,
    /// A re-key's keyfile was handed over on the user's word while the vault
    /// was on this document, so no copy from it shows the document holds the
    /// vault.
    pub(crate) handed_over: bool,
    /// The account's latest fleet read signs this document as a vault's at
    /// its current epoch: it may be published to, as a document this device
    /// created may.
    pub(crate) standing: bool,
    /// What to report instead of publishing, if the account's latest fleet
    /// read ([`IndexSays`]) says not to.
    pub(crate) holds: Option<PublishStatus>,
    /// What to report instead of publishing another file, unless the vault is
    /// known to open here with the account's password.
    pub(crate) password_holds: Option<PublishStatus>,
    /// The epoch that read indexes a vault at on `doc`, unless the read stops
    /// it being published to.
    pub(crate) epoch: Option<CommittedEpoch>,
    pub(crate) memo: RoundMemo,
    /// A merge changed the vault and the engine hasn't saved since.
    pub(crate) hold_publish: bool,
    /// Which attach `engine` came with.
    pub(crate) attachment: Option<u64>,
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

/// A vault's epoch in the account's index, with what the account says its
/// keys must match.
#[derive(Debug, Clone, Copy)]
pub(crate) struct CommittedEpoch {
    pub(crate) binding: EpochBinding,
    pub(crate) checks: EpochChecks,
}

/// Whether a round's merges count now: always, but for a vault awaiting a
/// copy ([`Proof::AwaitingCopy`]). A merge ends that wait, so none runs
/// unless the account indexes the vault on this document at an epoch that
/// commits to the keyfile the vault has. The commitment is bound to the
/// document and the epoch, so it can't be made without the keyfile, though
/// one made before can be shown again.
async fn merges_count<T: Transport>(input: &RoundInput<T>) -> bool {
    if input.record.proof != Proof::AwaitingCopy {
        return true;
    }
    let Some(epoch) = input.epoch else {
        return false;
    };
    let keys = KeyfileKeys {
        keys: Arc::clone(&input.host.keys),
        gate: input.gate.clone(),
        timeout: input.tunables.foreign_call_timeout,
    };
    matches!(
        keys.of(&input.vault).await,
        Ok(Some(key)) if epoch.binding.commits_to(&key, &epoch.checks)
    )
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

/// A merge that ran, for what it shows once the vault file holds it: that
/// the document holds the vault, and, where it settled its copy, that the
/// copy needn't be read again.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Merge {
    pub(crate) device: DeviceId,
    /// The head's sequence and the copy it names, unless the copy left a
    /// conflict: it is read again after an unlock.
    pub(crate) settled: Option<(u64, ContentHash)>,
    /// As [`Ingested::owed`].
    pub(crate) owed: Option<MirrorPoint>,
}

/// What a round found and did.
#[derive(Debug)]
pub(crate) struct RoundReport {
    pub(crate) memo: RoundMemo,
    /// The merges that ran, in order.
    pub(crate) merges: Vec<Merge>,
    /// The present copies of the account's own devices that this round left
    /// unread as merged already: each device, its head's sequence and the
    /// copy it names.
    pub(crate) present: Vec<(DeviceId, u64, ContentHash)>,
    /// The attach whose engine ran them.
    pub(crate) attachment: Option<u64>,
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
    /// KDF settings the user declined, by who answers for the device that
    /// offered them, to keep.
    pub(crate) declined: BTreeMap<Source, KdfCostId>,
    /// Devices one of whose copies merged: a decline of theirs is moot, if
    /// they are the account's own. Another account's stands: it could merge
    /// one copy to have its next asked about again.
    pub(crate) undeclined: BTreeSet<DeviceId>,
    /// Answers to the round's decisions, for the actor to send.
    pub(crate) answers: Vec<DecisionAnswer>,
}

impl RoundReport {
    fn new(memo: RoundMemo) -> Self {
        Self {
            memo,
            merges: Vec::new(),
            present: Vec::new(),
            attachment: None,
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
    /// the device's problems and any decline of its KDF settings are moot,
    /// and the merge is kept for what it shows ([`Merge`]).
    fn merged(
        &mut self,
        device: DeviceId,
        sequence: u64,
        copy: ContentHash,
        Ingested { outcome, owed }: Ingested,
        now_ms: u64,
    ) {
        self.undeclined.insert(device);
        self.declined.remove(&Source::Device(device));
        self.merged_at_ms = Some(now_ms);
        self.clear(ProblemKey::Owner(device));
        self.memo.settled.remove(&device);
        let parked = matches!(
            outcome,
            IngestOutcome::ParkedConflicts | IngestOutcome::ConflictsHeld
        );
        if parked {
            self.memo.parked.insert(device, sequence);
        }
        self.merges.push(Merge {
            device,
            settled: (!parked).then_some((sequence, copy)),
            owed,
        });
    }

    /// The last head of `device`'s whose copy this round merged and settled.
    fn last_merged(&self, device: DeviceId) -> Option<u64> {
        self.merges
            .iter()
            .filter(|merge| merge.device == device)
            .filter_map(|merge| merge.settled)
            .map(|(sequence, _)| sequence)
            .max()
    }

    /// Whether a merge this round made, already in the vault file, shows
    /// the document holds the vault.
    fn proved(&self) -> bool {
        self.merges.iter().any(|merge| merge.owed.is_none())
    }

    /// `copy` is there for a first copy. A device two accounts list is due
    /// once.
    fn due(&mut self, copy: DueCopy) {
        if self.memo.due.iter().all(|due| due.device != copy.device) {
            self.pending_heads += 1;
            self.memo.due.push(copy);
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

    fn refuse(&mut self, entry: ContentHash, owner: DeviceId, kind: RefusalKind) {
        self.memo.settled.insert(owner, (entry, Settled::Refused));
        self.raise(
            ProblemKey::Owner(owner),
            SyncProblem::PeerCopyRefused { owner, kind },
        );
        self.line(ActivityKind::CopyRefused(kind), Some(&owner.0), None);
    }

    /// Refuses `owner`'s copy for KDF settings the user declined from
    /// `source`.
    fn refuse_declined(
        &mut self,
        entry: ContentHash,
        owner: DeviceId,
        source: &Source,
        cost: KdfCostId,
    ) {
        self.refuse(entry, owner, RefusalKind::KdfDeclined);
        if let Source::Account(_) = source {
            let why = Settled::Declined(cost);
            self.memo.settled.insert(owner, (entry, why));
        }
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

    fn fail(&mut self, entry: ContentHash, owner: DeviceId, reason: MergeFailure) {
        self.memo.settled.insert(owner, (entry, Settled::Failed));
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

/// The authors a round lists: this node's own and each bound to a device
/// whose copies are read. Nobody else's entries are ever read, so a listing
/// is bounded by the rosters, whatever a document's writers add.
fn listed_authors(readers: Option<&VaultReaders>, own_author: AuthorId) -> Vec<AuthorId> {
    let mut authors: Vec<AuthorId> = readers
        .into_iter()
        .flat_map(VaultReaders::authors)
        .map(AuthorId)
        .chain([own_author])
        .collect();
    authors.sort_unstable();
    authors.dedup();
    authors
}

/// Runs one round.
pub(crate) async fn run<T: Transport>(mut input: RoundInput<T>) -> RoundReport {
    let mut report = RoundReport::new(input.memo.clone());
    report.attachment = input.attachment;
    match &input.readers {
        Some(readers) => report
            .memo
            .keep_only(readers, Instant::now(), &input.tunables),
        // Nobody is read, so nothing asked can be adopted.
        None => report.memo.kdf_pending.clear(),
    }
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
        authors: listed_authors(input.readers.as_ref(), own_author),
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
    // With no engine nothing merges: copies are only found, for a first one.
    let reads = input.engine.is_none() || merges_count(&input).await;
    let read_on = match &input.readers {
        Some(readers) if reads => {
            let from = Reading {
                readers,
                roster: readers.own(),
                account: None,
            };
            pull(&input, &entries, from, &mut peer_copies, &mut report).await
        }
        // Without the account's roster no author is anyone's, so nothing is
        // fetched.
        Some(_) | None => ReadOn::No,
    };
    if report.failed.is_none() {
        publish(&input, &entries, own_author, &peer_copies, &mut report).await;
    }
    if report.failed.is_none()
        && read_on == ReadOn::Yes
        && let Some(readers) = &input.readers
        && !readers.others().is_empty()
    {
        pull_others(
            &input,
            &entries,
            readers,
            &due_before,
            &mut peer_copies,
            &mut report,
        )
        .await;
        // One of theirs that merged may be the copy this device waited for
        // before publishing, or have changed the vault since the publish
        // question was asked. Otherwise the answer stands.
        let waited = matches!(
            report.publish,
            PublishStatus::AwaitingFirstMerge | PublishStatus::AwaitingSwitchOnCopy
        );
        if report.failed.is_none() && (waited || report.changed_by_merge) {
            publish(&input, &entries, own_author, &peer_copies, &mut report).await;
        }
    }
    if report.failed.is_some() {
        report.memo.due = due_before;
    }
    report
}

/// Whose devices a pull reads.
#[derive(Clone, Copy)]
struct Reading<'a> {
    readers: &'a VaultReaders,
    /// The account's list of its devices: the only one its authors and
    /// signatures are checked against.
    roster: &'a Roster,
    /// Which other account it is, or `None` for this one.
    account: Option<&'a AccountIdentity>,
}

impl Reading<'_> {
    /// Who answers for `device`'s copies.
    fn source(&self, device: DeviceId) -> Source {
        self.account.map_or(Source::Device(device), |account| {
            Source::Account(Box::new(*account))
        })
    }

    /// The KDF settings `device`'s copies aren't asked about again with: those
    /// the user declined from it, where it is one of the account's, or else
    /// from its account, which could go on asking from another device.
    fn declined(&self, record: &VaultRecord, device: DeviceId) -> Declined {
        match self.source(device) {
            Source::Device(own) => {
                Declined::These(record.declined.get(&own).copied().into_iter().collect())
            }
            Source::Account(account) => match record.declined_from.get(&account_id(&account)) {
                Some(costs) if costs.len() >= MAX_DECLINED_PER_ACCOUNT => Declined::All,
                costs => Declined::These(costs.cloned().unwrap_or_default()),
            },
        }
    }

    /// The device whose heads under `author` are read here. Another
    /// account's claim to one of this account's own authors or devices is
    /// nothing: those are read as its own, or not at all.
    fn device_writing_under(&self, author: AuthorId) -> Option<DeviceId> {
        let device = self.roster.device_by_author(&author.0)?.device_id();
        let claims_ours = self.account.is_some()
            && (self.readers.is_own_author(&author.0) || self.readers.is_own(&device));
        (!claims_ours).then_some(DeviceId::from(device))
    }

    /// The node `author`'s device enrolled with.
    fn node_writing_under(&self, author: AuthorId) -> Option<NodeId> {
        let device = self.roster.device_by_author(&author.0)?;
        Some(NodeId(device.endpoint_id()))
    }
}

/// Which KDF settings a device's copies aren't asked about again with.
enum Declined {
    These(BTreeSet<KdfCostId>),
    /// Any but the vault's own: the user has declined as many from its
    /// account as are kept ([`MAX_DECLINED_PER_ACCOUNT`]), and an account
    /// could propose others for ever.
    All,
}

impl Declined {
    fn covers(&self, cost: &KdfCostId) -> bool {
        match self {
            Self::These(costs) => costs.contains(cost),
            Self::All => true,
        }
    }
}

/// The id another account's declined KDF settings are kept under.
pub(crate) fn account_id(account: &AccountIdentity) -> KeyId {
    KeyId::of_signing_key(KeyRole::AccountIdentity, account)
}

/// Whether the round goes on to read more copies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReadOn {
    Yes,
    /// The node is gone, or the vault's key or engine isn't available now,
    /// so no other copy could be merged either.
    No,
}

/// Reads each of the other accounts' devices' copies, an account at a time.
/// `due_before` is what the last round found due for a first copy, which
/// still stands for an account that is resting.
async fn pull_others<T: Transport>(
    input: &RoundInput<T>,
    entries: &[Entry],
    readers: &VaultReaders,
    due_before: &[DueCopy],
    peer_copies: &mut BTreeSet<ContentHash>,
    report: &mut RoundReport,
) {
    for (account, roster) in readers.others().iter() {
        let from = Reading {
            readers,
            roster,
            account: Some(account),
        };
        let began = Instant::now();
        if report.memo.is_resting(account, began) {
            if input.engine.is_none() {
                for due in due_before {
                    if matches!(&due.source, Source::Account(of) if **of == *account) {
                        report.due(due.clone());
                    }
                }
            }
            continue;
        }
        let read_on = pull(input, entries, from, peer_copies, report).await;
        let ended = Instant::now();
        report
            .memo
            .turn_taken(account, began, ended, &input.tunables);
        if read_on == ReadOn::No {
            return;
        }
    }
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
            report.undeclined.remove(&owner);
            report.refuse_declined(pending.head_entry, owner, &pending.source, pending.cost);
            report.declined.insert(pending.source, pending.cost);
            report.line(ActivityKind::KdfDeclined, Some(&owner.0), Some(&hash));
            report.answers.push(DecisionAnswer::Decline(reply, Ok(())));
        }
        KdfVerdict::Adopt { save, reply } => {
            let answer = if merges_count(input).await {
                adopt(input, &pending, save, report).await
            } else {
                Err(VerbError::MovedOn)
            };
            report.answers.push(DecisionAnswer::Adopt(reply, answer));
        }
    }
}

async fn adopt<T: Transport>(
    input: &RoundInput<T>,
    pending: &PendingKdf,
    save: Box<AdoptionSave>,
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
                let outcome = engine.adopt_peer_kdf(
                    owner,
                    &copy,
                    approved,
                    &judged,
                    &key,
                    &save.vault_file,
                    save.temp_dir.as_deref(),
                );
                drop(key);
                outcome
            },
        )
        .await;
    let refused = |report: &mut RoundReport, kind: RefusalKind| {
        report.memo.kdf_pending.remove(&owner);
        report.refuse(pending.head_entry, owner, kind);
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
            Ok(outcome.outcome)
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
        // The adoption gave up under a mirror that kept moving: nothing was
        // written, so it's transient like a busy engine — retry next round.
        Called::Done(Err(IngestError::MirrorMoved)) | Called::Busy => Err(VerbError::VaultBusy),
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

/// Reads the copies of the devices `from` lists.
#[allow(clippy::too_many_lines)]
async fn pull<T: Transport>(
    input: &RoundInput<T>,
    entries: &[Entry],
    from: Reading<'_>,
    peer_copies: &mut BTreeSet<ContentHash>,
    report: &mut RoundReport,
) -> ReadOn {
    let t = &input.tunables;
    let own_author = input.transport.author_id();
    // A stranger's entry is never fetched, and isn't anyone's problem.
    let mut heads: Vec<(DeviceId, &Entry)> = entries
        .iter()
        .filter(|e| e.key == VAULT_HEAD_KEY && e.author != own_author)
        .filter_map(|e| {
            let device = from.device_writing_under(e.author)?;
            Some((device, e))
        })
        .collect();
    // Those never found unserved first: nothing sorts before a time.
    heads.sort_by_key(|(device, e)| {
        let asked_at = report.memo.unserved.get(device).map(|u| u.asked_at);
        (asked_at, e.author)
    });
    let turn_ends = Instant::now() + t.transport_call_timeout;
    let mut copies_fetched = 0usize;
    for (device, head_entry) in heads {
        if from.account.is_some() && Instant::now() >= turn_ends {
            // What it had to say so far is kept, so the next round's turn
            // gets further.
            report.more = true;
            break;
        }
        let author = head_entry.author;
        let writer = from.node_writing_under(author);
        let settled = report.memo.settled.get(&device);
        let set_aside = settled.is_some_and(|(hash, why)| {
            *hash == head_entry.hash
                && match why {
                    Settled::Refused | Settled::Failed => true,
                    Settled::Declined(cost) => from.declined(&input.record, device).covers(cost),
                }
        });
        if set_aside {
            continue;
        }
        let asked_at = Instant::now();
        if report.memo.is_waiting(&device, head_entry.hash, asked_at) {
            continue;
        }
        match head_to_fetch(from.roster, &author.0, &head_entry.key, head_entry.size) {
            Ok(_) => {}
            Err(HeadIgnored::UnboundAuthor | HeadIgnored::NotAHead) => continue,
            Err(HeadIgnored::TooLarge) => {
                report.refuse(head_entry.hash, device, RefusalKind::TooLarge);
                continue;
            }
        }
        let bytes = match bounded(
            t,
            input.transport.fetch(
                input.doc,
                EntryRef {
                    author,
                    key: VAULT_HEAD_KEY.to_vec(),
                    writer,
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
                return ReadOn::No;
            }
            Err(TransportError::ContentTooLarge) => {
                report.refuse(head_entry.hash, device, RefusalKind::TooLarge);
                continue;
            }
            Err(_) => {
                report.not_served(device);
                if from.account.is_some() {
                    let gave_up = Instant::now();
                    report
                        .memo
                        .not_served(device, writer, head_entry.hash, asked_at, gave_up, t);
                    return ReadOn::Yes;
                }
                continue;
            }
        };
        let head = match accept_vault_head(
            from.roster,
            &input.doc.0,
            &author.0,
            &bytes,
            None,
            t.max_copy_bytes,
        ) {
            Ok(head) => head,
            Err(HeadRefused::NotItsDevice) => {
                report.refuse(head_entry.hash, device, RefusalKind::AuthorMismatch);
                continue;
            }
            Err(HeadRefused::CopyTooLarge) => {
                report.refuse(head_entry.hash, device, RefusalKind::TooLarge);
                continue;
            }
            Err(_) => {
                report.refuse(head_entry.hash, device, RefusalKind::Malformed);
                continue;
            }
        };
        let source = from.source(device);
        let copy_hash = ContentHash(head.head.content_hash);
        // What this round accepted already (an adoption) counts too.
        let merged = report.last_merged(device);
        let last = input.record.accepted.get(&device).copied().max(merged);
        let again = merged.is_none() && input.merge_again.contains(&device);
        if from.account.is_none() && last.is_none_or(|last| head.sequence >= last) {
            // The device's current copy; an older head put back isn't.
            peer_copies.insert(copy_hash);
        }
        if last.is_some_and(|last| head.sequence < last || (head.sequence == last && !again))
            || report.memo.parked.get(&device) == Some(&head.sequence)
        {
            // Merged already (or an older head put back).
            if from.account.is_none() && last == Some(head.sequence) {
                report.present.push((device, head.sequence, copy_hash));
            }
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
                report.due(DueCopy {
                    author,
                    device,
                    source,
                    sequence: head.sequence,
                    writer,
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
            // The rest of this account's wait for the next round.
            report.more = true;
            break;
        }
        // A source out of merges isn't fetched from either: the budget
        // bounds what its copies cost in all, not only in derives.
        if !has_merge_left(report, t, &source) {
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
                    writer,
                },
                copy_hash,
                head.head.size.min(t.max_copy_bytes),
            ),
        )
        .await
        {
            Ok(copy) => {
                report.memo.unserved.remove(&device);
                copy
            }
            Err(TransportError::NodeLost) => {
                report.failed = Some(TransportError::NodeLost);
                return ReadOn::No;
            }
            Err(TransportError::ContentTooLarge) => {
                report.refuse(head_entry.hash, device, RefusalKind::TooLarge);
                continue;
            }
            Err(_) => {
                report.not_served(device);
                if from.account.is_some() {
                    let gave_up = Instant::now();
                    report
                        .memo
                        .not_served(device, writer, head_entry.hash, asked_at, gave_up, t);
                    return ReadOn::Yes;
                }
                continue;
            }
        };
        if u64::try_from(copy.len()).ok() != Some(head.head.size)
            || ContentHash::of(&copy) != copy_hash
        {
            // The device's head named this copy: fetching it cost what a
            // copy costs.
            charge(report, t, &source);
            report.fail(head_entry.hash, device, MergeFailure::CopyMismatch);
            continue;
        }
        let offered = Offered {
            author,
            head_entry: head_entry.hash,
            device,
            source,
            head: &head,
            declined: from.declined(&input.record, device),
            again: last == Some(head.sequence),
        };
        if merge(input, engine, &offered, &copy, report).await == ReadOn::No {
            return ReadOn::No;
        }
    }
    ReadOn::Yes
}

/// What a merge that timed out did in the end: `None` until its thread
/// returns, then whether it changed the vault.
pub(crate) type LateMerge = Arc<Mutex<Option<bool>>>;

/// Whether `source` has a merge left in its budget.
fn has_merge_left(report: &mut RoundReport, t: &Tunables, source: &Source) -> bool {
    let now = Instant::now();
    budget(report, t, source, now).available(t.derive_rate(), now)
}

/// Takes one merge from `source`'s budget.
fn charge(report: &mut RoundReport, t: &Tunables, source: &Source) {
    let now = Instant::now();
    budget(report, t, source, now).take(t.derive_rate(), now);
}

fn budget<'r>(
    report: &'r mut RoundReport,
    t: &Tunables,
    source: &Source,
    now: Instant,
) -> &'r mut Budget {
    report
        .memo
        .budgets
        .entry(source.clone())
        .or_insert_with(|| Budget::new(t.derive_rate(), now))
}

/// Merges one fetched copy.
async fn merge<T: Transport>(
    input: &RoundInput<T>,
    engine: &Arc<dyn VaultEngine>,
    offered: &Offered<'_>,
    copy: &[u8],
    report: &mut RoundReport,
) -> ReadOn {
    let t = &input.tunables;
    let &Offered {
        head_entry,
        device,
        ref source,
        ..
    } = offered;
    let Ok(path) = write_temp(&input.temp_dir, &input.vault, copy) else {
        report.fail(head_entry, device, MergeFailure::TempFile);
        return ReadOn::Yes;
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
            return ReadOn::No;
        }
        Called::Done(Err(KeyError::Locked))
        | Called::Busy
        | Called::TimedOut
        | Called::Panicked => {
            report.pending_heads += 1;
            return ReadOn::No;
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
    // What ends the wait has to open under the keyfile the vault has now. A
    // copy merged under the one before shows nothing of who made this one.
    let must_open = input.record.proof == Proof::AwaitingCopy;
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
                let outcome = engine.ingest_peer(device, &merged_path, &key, must_open);
                drop(key);
                *finished.lock().unwrap_or_else(PoisonError::into_inner) = Some(matches!(
                    outcome,
                    Ok(Ingested {
                        outcome: IngestOutcome::Merged | IngestOutcome::ParkedConflicts,
                        ..
                    })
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
        Called::Busy | Called::Done(Err(IngestError::Closed | IngestError::MirrorMoved))
    ) {
        charge(report, t, source);
    }
    let timed_out = matches!(outcome, Called::TimedOut);
    let changes = timed_out
        || matches!(
            outcome,
            Called::Done(Ok(Ingested {
                outcome: IngestOutcome::Merged | IngestOutcome::ParkedConflicts,
                ..
            }))
        );
    if changes {
        // A merge that timed out may yet change the vault; whether it did
        // is known once its thread returns. One earlier in the round that
        // changed it already holds publishing for its save.
        report.late = (timed_out && !report.changed_by_merge).then_some(late);
        report.changed_by_merge = true;
        report.held = before;
    }
    ingested(outcome, offered, &mut kept, input.clock.now_ms(), report)
}

/// Who offered the copy a merge took, and what the user said about its
/// device's KDF settings before.
struct Offered<'a> {
    author: AuthorId,
    head_entry: ContentHash,
    device: DeviceId,
    source: Source,
    head: &'a keys_account::AcceptedHead,
    declined: Declined,
    /// This very copy merged before, and is read again only because the
    /// vault's file was replaced since.
    again: bool,
}

/// Applies a merge's outcome to the report. A copy left waiting for the
/// user's answer on its KDF settings takes `kept`.
fn ingested(
    outcome: Called<Result<Ingested, IngestError>>,
    offered: &Offered<'_>,
    kept: &mut Option<KeptCopy>,
    now_ms: u64,
    report: &mut RoundReport,
) -> ReadOn {
    let &Offered {
        head_entry,
        device,
        head,
        ..
    } = offered;
    match outcome {
        Called::Done(Ok(ingested)) => {
            let copy_hash = ContentHash(head.head.content_hash);
            report.merged(device, head.sequence, copy_hash, ingested, now_ms);
            let kind = match ingested.outcome {
                IngestOutcome::Merged => ActivityKind::Merged,
                IngestOutcome::NoChange => ActivityKind::MergedNoChange,
                IngestOutcome::ParkedConflicts | IngestOutcome::ConflictsHeld => {
                    ActivityKind::ConflictsParked
                }
            };
            report.line(kind, Some(&device.0), Some(&copy_hash));
            ReadOn::Yes
        }
        Called::Done(Err(IngestError::KdfChange(peer))) => {
            kdf_changed(peer, offered, kept, report);
            ReadOn::Yes
        }
        Called::Done(Err(IngestError::VaultIdentityMismatch)) => {
            report.refuse(head_entry, device, RefusalKind::VaultIdentityMismatch);
            ReadOn::Yes
        }
        Called::Done(Err(IngestError::TestVaultMarkerMismatch)) => {
            report.refuse(head_entry, device, RefusalKind::TestVaultMarkerMismatch);
            ReadOn::Yes
        }
        // About the copy, never about the vault's key.
        Called::Done(Err(IngestError::VaultKeyRefused)) => {
            report.fail(head_entry, device, MergeFailure::WrongKeyForCopy);
            ReadOn::Yes
        }
        Called::Done(Err(IngestError::Failed(code))) => {
            report.fail(head_entry, device, MergeFailure::Engine(code));
            ReadOn::Yes
        }
        Called::Panicked => {
            report.fail(head_entry, device, MergeFailure::Crashed);
            ReadOn::Yes
        }
        Called::TimedOut => {
            report.raise(
                ProblemKey::Owner(device),
                SyncProblem::MergeFailed {
                    owner: device,
                    reason: MergeFailure::TimedOut,
                },
            );
            ReadOn::No
        }
        // Locked while it ran, a merge for this vault is still going, or the
        // merge gave up under a mirror that kept moving: all transient, so the
        // head is left pending for a later round rather than failed.
        Called::Done(Err(IngestError::Closed | IngestError::MirrorMoved)) | Called::Busy => {
            report.pending_heads += 1;
            ReadOn::No
        }
    }
}

/// A copy demanding other KDF settings: refused if they're out of bounds or
/// were declined, otherwise kept for the user's answer, or, from one of the
/// account's own devices, for the client to adopt without asking. Never
/// without asking for a copy read again because the vault's file was
/// replaced: the copy says nothing new, and the file's settings may be ones
/// the user has chosen since.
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
        ref source,
        head,
        ref declined,
        again,
        ..
    } = offered;
    let (weakens, exceeds_constrained) = match peer.bounds {
        KdfBounds::AboveCeiling | KdfBounds::BelowFloor => {
            report.refuse(head_entry, device, RefusalKind::KdfOutOfBounds);
            return;
        }
        KdfBounds::Within { .. } if declined.covers(&peer.cost) => {
            report.refuse_declined(head_entry, device, source, peer.cost);
            return;
        }
        KdfBounds::Within {
            weakens,
            exceeds_constrained,
            ..
        } => (weakens, exceeds_constrained),
    };
    // Left unasked where there is no room; the source's budget bounds what
    // asking again costs. Another account asks one thing at a time, and the
    // account's own devices share places of their own, so none keeps
    // anyone else's question out.
    let own_device = matches!(source, Source::Device(_));
    let pending = &mut report.memo.kdf_pending;
    let asking = pending
        .iter()
        .filter(|(other, waiting)| {
            **other != device
                && if own_device {
                    matches!(waiting.source, Source::Device(_))
                } else {
                    waiting.source == *source
                }
        })
        .count();
    let most = if own_device {
        MAX_KDF_CHANGES_PER_VAULT
    } else {
        1
    };
    let full = asking >= most;
    let Some(copy) = kept.take().filter(|_| !full) else {
        return;
    };
    let copy_hash = ContentHash(head.head.content_hash);
    pending.insert(
        device,
        PendingKdf {
            change: PeerKdfChange {
                owner: device,
                hash: copy_hash,
                proposed: peer.proposed,
                weakens,
                exceeds_constrained,
                adopt_without_asking: own_device && !again && peer.bounds.adopts_without_asking(),
            },
            cost: peer.cost,
            bounds: peer.bounds,
            author,
            head_entry,
            sequence: head.sequence,
            source: source.clone(),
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
    if let Some(held) = input.holds {
        report.publish = held;
        return;
    }
    let proof = input.record.proof;
    let shows_nothing = input.handed_over && proof == Proof::AwaitingCopy;
    let merged = report.proved() && !shows_nothing;
    if let Some(wait) = publish_wait(proof, input.standing, merged) {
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
    // A file that is a peer's copy byte for byte is published once all the
    // same, so the document holds a copy from every device that has taken
    // part: a device that joins it waits for a copy from another device, and
    // the one it finds there may be its own.
    let own = own_copy(&input.record, entries, own_author);
    if own == Some(vouched.hash) || (own.is_some() && peer_copies.contains(&vouched.hash)) {
        report.publish = PublishStatus::Current;
        report.clear(ProblemKey::SendingPaused);
        return;
    }
    if let Some(held) = input.password_holds {
        report.publish = held;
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

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[test]
    fn an_account_rests_in_proportion_to_a_long_turn_only() {
        let t = Tunables {
            others_turn_free: Duration::from_secs(10),
            ..Tunables::default()
        };
        let account = [7; keys_pairing::keys::SIGNING_PUBLIC_KEY_BYTES];
        let began = Instant::now();
        let after = |secs| began + Duration::from_secs(secs);
        let mut memo = RoundMemo::default();
        memo.turn_taken(&account, began, after(9), &t);
        assert!(!memo.is_resting(&account, after(9)));

        memo.turn_taken(&account, began, after(90), &t);
        let rested = 90 + 90 * u64::from(OTHERS_REST_FACTOR);
        assert!(memo.is_resting(&account, after(rested - 1)));
        assert!(!memo.is_resting(&account, after(rested)));
        assert!(
            !memo.is_resting(
                &[8; keys_pairing::keys::SIGNING_PUBLIC_KEY_BYTES],
                after(91)
            ),
            "nobody else does"
        );
    }

    #[test]
    fn a_device_that_keeps_a_fetch_waiting_waits_past_its_accounts_rest() {
        let t = Tunables {
            others_turn_free: Duration::from_secs(10),
            ..Tunables::default()
        };
        let (device, head) = (DeviceId([7; 32]), ContentHash([1; 32]));
        let node = Some(NodeId([7; 32]));
        let asked = Instant::now();
        let after = |secs| asked + Duration::from_secs(secs);
        let mut memo = RoundMemo::default();
        memo.not_served(device, node, head, asked, after(1), &t);
        assert!(!memo.is_waiting(&device, head, after(1)), "it cost little");

        memo.not_served(device, node, head, asked, after(90), &t);
        memo.turn_taken(&account(8), asked, after(90), &t);
        let rest = 90 * u64::from(OTHERS_REST_FACTOR);
        assert!(memo.is_waiting(&device, head, after(90 + 2 * rest - 1)));
        assert!(!memo.is_waiting(&device, head, after(90 + 2 * rest)));
        let new_head = ContentHash([2; 32]);
        assert!(!memo.is_waiting(&device, new_head, after(91)));

        // Each end is said once.
        assert_eq!(memo.wait_ends().min(), Some(after(90 + rest)));
        assert!(!memo.waits_ended(after(91)));
        assert!(memo.waits_ended(after(90 + rest)));
        assert!(!memo.waits_ended(after(90 + rest)));
        assert!(memo.waits_ended(after(90 + 2 * rest)));
        assert_eq!(memo.wait_ends().min(), None);

        // Longer each time in a row, up to a limit.
        for _ in 0..40 {
            memo.not_served(device, node, head, asked, after(90), &t);
        }
        let longest = after(90) + OTHERS_UNSERVED_WAIT_MAX;
        assert_eq!(memo.wait_ends().max(), Some(longest));

        // Until it connects again, which starts nothing over.
        memo.came_back(NodeId([8; 32]));
        assert!(memo.is_waiting(&device, head, after(91)), "another did");
        memo.came_back(NodeId([7; 32]));
        assert!(!memo.is_waiting(&device, head, after(91)));
        memo.not_served(device, node, head, asked, after(90), &t);
        assert_eq!(memo.wait_ends().max(), Some(longest));
    }

    fn account(n: u8) -> AccountIdentity {
        [n; keys_pairing::keys::SIGNING_PUBLIC_KEY_BYTES]
    }

    #[test]
    fn what_accounts_off_the_list_spent_is_kept_until_it_is_made_good() {
        let t = Tunables::default();
        let start = Instant::now();
        let nobody = VaultReaders::new(
            Arc::new(Roster::open(&account(u8::MAX), []).expect("no devices")),
            Arc::new(keys_account::OtherAccounts::default()),
        );
        let mut memo = RoundMemo::default();
        let mut spent = Budget::new(t.derive_rate(), start);
        assert!(spent.take(t.derive_rate(), start));
        let source = Source::Account(Box::new(account(0)));
        memo.budgets.insert(source, spent);
        memo.keep_only(&nobody, start, &t);
        assert_eq!(memo.budgets.len(), 1);
        memo.keep_only(&nobody, start + t.derive_refill, &t);
        assert_eq!(memo.budgets.len(), 0, "it is what a new one is");

        // Past the cap, those with least left to wait go.
        let most = u8::try_from(MAX_ABSENT_ACCOUNTS + 2).unwrap();
        for n in 1..=most {
            let until = start + Duration::from_secs(n.into());
            memo.resting.insert(account(n), until);
        }
        memo.keep_only(&nobody, start, &t);
        let kept: Vec<_> = memo.resting.keys().copied().collect();
        let longest: Vec<_> = (3..=most).map(account).collect();
        assert_eq!(kept, longest);
    }
}
